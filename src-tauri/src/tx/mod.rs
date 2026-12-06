use crate::error::AppError;
use crate::ssh::{CommandOutput, SshManager};
use serde::Serialize;
use std::future::Future;
use std::pin::Pin;
use tracing::{error, info, warn};

pub trait RemoteTransport: Send + Sync {
    fn read_text<'a>(
        &'a self,
        path: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<String>, AppError>> + Send + 'a>>;

    fn write_atomic<'a>(
        &'a self,
        path: &'a str,
        data: &'a [u8],
        mode: Option<u32>,
    ) -> Pin<Box<dyn Future<Output = Result<(), AppError>> + Send + 'a>>;

    fn remove_file<'a>(
        &'a self,
        path: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), AppError>> + Send + 'a>>;

    fn exec<'a>(
        &'a self,
        cmd: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<CommandOutput, AppError>> + Send + 'a>>;
}

impl RemoteTransport for SshManager {
    fn read_text<'a>(
        &'a self,
        path: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<String>, AppError>> + Send + 'a>> {
        Box::pin(async move {
            // 先用 test -f 判断是否存在，避免把“文件不存在”和“读取权限/传输错误”混淆
            let quoted = crate::ssh::shell_quote(path)?;
            let exists_out = self
                .exec_readonly(&format!("[ -f {quoted} ] && echo 1 || echo 0"))
                .await?;
            if exists_out.stdout.trim() != "1" {
                return Ok(None);
            }
            let content = self.sftp_read_text(path, 1024 * 1024).await?;
            Ok(Some(content))
        })
    }

    fn write_atomic<'a>(
        &'a self,
        path: &'a str,
        data: &'a [u8],
        mode: Option<u32>,
    ) -> Pin<Box<dyn Future<Output = Result<(), AppError>> + Send + 'a>> {
        Box::pin(async move { self.sftp_write_atomic(path, data, mode).await })
    }

    fn remove_file<'a>(
        &'a self,
        path: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), AppError>> + Send + 'a>> {
        Box::pin(async move { self.sftp_remove_file(path).await })
    }

    fn exec<'a>(
        &'a self,
        cmd: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<CommandOutput, AppError>> + Send + 'a>> {
        Box::pin(async move { self.exec_command(cmd, None).await })
    }
}

#[derive(Debug, Clone)]
pub struct StagedFile {
    pub path: String,
    pub content: Vec<u8>,
    pub mode: Option<u32>,
    pub validate_json: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransactionReport {
    pub tx_id: String,
    pub backup_dir: String,
    pub files_written: Vec<String>,
    pub check_passed: bool,
    pub services_restarted: Vec<String>,
}

pub struct ConfigTransaction {
    tx_id: String,
    staged: Vec<StagedFile>,
    run_singbox_check: bool,
    daemon_reload: bool,
    restart_services: Vec<String>,
    create_remote_backup: bool,
}

impl ConfigTransaction {
    pub fn new() -> Self {
        let tx_id = chrono::Local::now().format("%Y%m%d-%H%M%S-%3f").to_string();
        Self {
            tx_id,
            staged: Vec::new(),
            run_singbox_check: true,
            daemon_reload: false,
            restart_services: Vec::new(),
            create_remote_backup: true,
        }
    }

    pub fn stage_text(
        mut self,
        path: impl Into<String>,
        content: impl Into<String>,
        mode: Option<u32>,
        validate_json: bool,
    ) -> Self {
        let s = content.into();
        self.staged.push(StagedFile {
            path: path.into(),
            content: s.into_bytes(),
            mode,
            validate_json,
        });
        self
    }

    pub fn with_singbox_check(mut self, enabled: bool) -> Self {
        self.run_singbox_check = enabled;
        self
    }

    pub fn with_daemon_reload(mut self, enabled: bool) -> Self {
        self.daemon_reload = enabled;
        self
    }

    pub fn restart_service(mut self, service: impl Into<String>) -> Self {
        let svc = service.into();
        if !self.restart_services.contains(&svc) {
            self.restart_services.push(svc);
        }
        self
    }

    /// 本地语法校验 -> 远程快照与备份 -> SFTP 原子写入 -> sing-box check -> 服务重启与健康确认 -> 失败自动回滚
    pub async fn commit<T: RemoteTransport>(
        self,
        transport: &T,
    ) -> Result<TransactionReport, AppError> {
        // 1. 本地检查 JSON 语法
        for file in &self.staged {
            if file.validate_json {
                serde_json::from_slice::<serde_json::Value>(&file.content).map_err(|e| {
                    AppError::Validation(format!("本地 JSON 校验失败 ({}): {e}", file.path))
                })?;
            }
        }

        // 2. 下载原始快照
        let mut snapshots: Vec<(String, Option<String>, Option<u32>)> = Vec::new();
        for file in &self.staged {
            let orig = transport.read_text(&file.path).await?;
            snapshots.push((file.path.clone(), orig, file.mode));
        }

        // 3. 写入远程时间戳备份目录
        let backup_dir = format!("/etc/sing-box/backups/{}", self.tx_id);
        if self.create_remote_backup {
            for (path, orig_opt, mode) in &snapshots {
                if let Some(orig) = orig_opt {
                    let fname = path.rsplit('/').next().unwrap_or("file.bak");
                    let bak_path = format!("{backup_dir}/{fname}");
                    transport
                        .write_atomic(&bak_path, orig.as_bytes(), *mode)
                        .await?;
                }
            }
        }

        // 4. 原子写入新文件
        let mut written = Vec::new();
        for file in &self.staged {
            if let Err(err) = transport
                .write_atomic(&file.path, &file.content, file.mode)
                .await
            {
                error!("事务 {} 写入 {} 失败，开始回滚: {}", self.tx_id, file.path, err);
                let _ = rollback_snapshots(transport, &snapshots, self.daemon_reload, &[]).await;
                return Err(AppError::Config(format!(
                    "写入 {} 失败（已回滚）: {}",
                    file.path, err
                )));
            }
            written.push(file.path.clone());
        }

        // 5. 执行 sing-box check
        if self.run_singbox_check {
            let check_out = transport
                .exec("/etc/sing-box/sing-box check -C /etc/sing-box/conf 2>&1")
                .await?;
            if check_out.exit_code != Some(0) {
                warn!(
                    "事务 {} sing-box check 失败，正在回滚: {}",
                    self.tx_id, check_out.stdout
                );
                rollback_snapshots(transport, &snapshots, self.daemon_reload, &[]).await?;
                return Err(AppError::Config(format!(
                    "sing-box 配置校验失败，已自动回滚至修改前状态: {}",
                    check_out.stdout.trim()
                )));
            }
        }

        // 6. systemd daemon-reload（如果修改了 unit）
        if self.daemon_reload {
            let reload = transport.exec("systemctl daemon-reload").await?;
            if reload.exit_code != Some(0) {
                rollback_snapshots(transport, &snapshots, true, &[]).await?;
                return Err(AppError::Config(format!(
                    "systemctl daemon-reload 失败，已回滚: {}",
                    reload.stderr.trim()
                )));
            }
        }

        // 7. 重启目标服务并校验运行状态
        let mut restarted = Vec::new();
        for svc in &self.restart_services {
            if !matches!(svc.as_str(), "sing-box" | "argo") {
                return Err(AppError::Validation(format!("不允许控制非白名单服务: {svc}")));
            }
            let restart_out = transport
                .exec(&format!("systemctl restart {svc}"))
                .await?;
            if restart_out.exit_code != Some(0) {
                warn!("事务 {} 重启 {} 失败，正在回滚", self.tx_id, svc);
                rollback_snapshots(transport, &snapshots, self.daemon_reload, &self.restart_services)
                    .await?;
                return Err(AppError::Config(format!(
                    "重启 {svc} 失败，已自动回滚配置: {}",
                    restart_out.stderr.trim()
                )));
            }

            let active_out = transport
                .exec(&format!(
                    "for i in 1 2 3; do s=$(systemctl is-active {svc} 2>/dev/null || true); [ \"$s\" = \"active\" ] && echo active && exit 0; sleep 1; done; systemctl is-active {svc} 2>/dev/null || true"
                ))
                .await?;
            if active_out.stdout.trim() != "active" {
                warn!(
                    "事务 {} 重启 {} 后未处于 active ({})，正在回滚",
                    self.tx_id,
                    svc,
                    active_out.stdout.trim()
                );
                rollback_snapshots(transport, &snapshots, self.daemon_reload, &self.restart_services)
                    .await?;
                return Err(AppError::Config(format!(
                    "{svc} 重启后未能保持运行（状态: {}），已自动回滚",
                    active_out.stdout.trim()
                )));
            }
            restarted.push(svc.clone());
        }

        info!(
            "配置事务 {} 提交成功，写入 {} 个文件，重启 {:?}",
            self.tx_id,
            written.len(),
            restarted
        );

        Ok(TransactionReport {
            tx_id: self.tx_id,
            backup_dir,
            files_written: written,
            check_passed: self.run_singbox_check,
            services_restarted: restarted,
        })
    }
}

async fn rollback_snapshots<T: RemoteTransport>(
    transport: &T,
    snapshots: &[(String, Option<String>, Option<u32>)],
    daemon_reload: bool,
    restart_services: &[String],
) -> Result<(), AppError> {
    for (path, orig_opt, mode) in snapshots {
        match orig_opt {
            Some(orig) => {
                transport
                    .write_atomic(path, orig.as_bytes(), *mode)
                    .await?;
            }
            None => {
                let _ = transport.remove_file(path).await;
            }
        }
    }
    if daemon_reload {
        let _ = transport.exec("systemctl daemon-reload").await;
    }
    for svc in restart_services {
        let _ = transport.exec(&format!("systemctl restart {svc}")).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct MockTransport {
        files: Mutex<HashMap<String, String>>,
        fail_check: bool,
        fail_restart: bool,
    }

    impl MockTransport {
        fn new(initial: Vec<(&str, &str)>) -> Self {
            let mut map = HashMap::new();
            for (k, v) in initial {
                map.insert(k.to_string(), v.to_string());
            }
            Self {
                files: Mutex::new(map),
                fail_check: false,
                fail_restart: false,
            }
        }
    }

    impl RemoteTransport for MockTransport {
        fn read_text<'a>(
            &'a self,
            path: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Option<String>, AppError>> + Send + 'a>> {
            Box::pin(async move {
                Ok(self.files.lock().unwrap().get(path).cloned())
            })
        }

        fn write_atomic<'a>(
            &'a self,
            path: &'a str,
            data: &'a [u8],
            _mode: Option<u32>,
        ) -> Pin<Box<dyn Future<Output = Result<(), AppError>> + Send + 'a>> {
            Box::pin(async move {
                self.files
                    .lock()
                    .unwrap()
                    .insert(path.to_string(), String::from_utf8_lossy(data).to_string());
                Ok(())
            })
        }

        fn remove_file<'a>(
            &'a self,
            path: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), AppError>> + Send + 'a>> {
            Box::pin(async move {
                self.files.lock().unwrap().remove(path);
                Ok(())
            })
        }

        fn exec<'a>(
            &'a self,
            cmd: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<CommandOutput, AppError>> + Send + 'a>> {
            Box::pin(async move {
                if cmd.contains("sing-box check") {
                    return Ok(CommandOutput {
                        stdout: if self.fail_check {
                            "invalid inbound config".into()
                        } else {
                            String::new()
                        },
                        stderr: String::new(),
                        exit_code: Some(if self.fail_check { 1 } else { 0 }),
                    });
                }
                if cmd.starts_with("systemctl restart") {
                    return Ok(CommandOutput {
                        stdout: String::new(),
                        stderr: if self.fail_restart {
                            "Job failed".into()
                        } else {
                            String::new()
                        },
                        exit_code: Some(if self.fail_restart { 1 } else { 0 }),
                    });
                }
                if cmd.contains("systemctl is-active") {
                    return Ok(CommandOutput {
                        stdout: "active\n".into(),
                        stderr: String::new(),
                        exit_code: Some(0),
                    });
                }
                Ok(CommandOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: Some(0),
                })
            })
        }
    }

    #[tokio::test]
    async fn transaction_commits_creates_backup_and_restarts() {
        let mock = MockTransport::new(vec![
            ("/etc/sing-box/conf/inbounds.json", r#"{"inbounds":[]}"#),
            ("/etc/sing-box/url.txt", "vless://old"),
        ]);

        let report = ConfigTransaction::new()
            .stage_text("/etc/sing-box/conf/inbounds.json", r#"{"inbounds":[{"port":1234}]}"#, None, true)
            .stage_text("/etc/sing-box/url.txt", "vless://new", None, false)
            .restart_service("sing-box")
            .commit(&mock)
            .await
            .expect("commit should succeed");

        assert_eq!(report.files_written.len(), 2);
        assert_eq!(report.services_restarted, vec!["sing-box"]);
        let files = mock.files.lock().unwrap();
        assert_eq!(files.get("/etc/sing-box/url.txt").unwrap(), "vless://new");
        assert!(files.contains_key(&format!("{}/inbounds.json", report.backup_dir)));
    }

    #[tokio::test]
    async fn transaction_rolls_back_when_singbox_check_fails() {
        let mut mock = MockTransport::new(vec![
            ("/etc/sing-box/conf/inbounds.json", r#"{"inbounds":[{"port":1000}]}"#),
            ("/etc/sing-box/url.txt", "vless://original"),
        ]);
        mock.fail_check = true;

        let err = ConfigTransaction::new()
            .stage_text("/etc/sing-box/conf/inbounds.json", r#"{"inbounds":[{"port":9999}]}"#, None, true)
            .stage_text("/etc/sing-box/url.txt", "vless://broken", None, false)
            .restart_service("sing-box")
            .commit(&mock)
            .await
            .unwrap_err();

        assert!(err.to_string().contains("已自动回滚"));
        let files = mock.files.lock().unwrap();
        assert_eq!(files.get("/etc/sing-box/url.txt").unwrap(), "vless://original");
        assert_eq!(
            files.get("/etc/sing-box/conf/inbounds.json").unwrap(),
            r#"{"inbounds":[{"port":1000}]}"#
        );
    }

    #[tokio::test]
    async fn transaction_rejects_invalid_json_before_touching_remote() {
        let mock = MockTransport::new(vec![("/etc/sing-box/conf/inbounds.json", r#"{"inbounds":[]}"#)]);
        let err = ConfigTransaction::new()
            .stage_text("/etc/sing-box/conf/inbounds.json", "{not-json", None, true)
            .commit(&mock)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)));
        assert_eq!(
            mock.files.lock().unwrap().get("/etc/sing-box/conf/inbounds.json").unwrap(),
            r#"{"inbounds":[]}"#
        );
    }
}
