use crate::config::{AuthType, ConfigStore, ServerProfileView};
use crate::error::AppError;
use russh::client;
use russh::keys::{load_secret_key, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use serde::Serialize;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tracing::{info, warn};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyCheckOutcome {
    Matched,
    Unknown {
        key_type: String,
        fingerprint: String,
    },
    Mismatch {
        key_type: String,
        fingerprint: String,
        expected: String,
    },
}

#[derive(Debug, Clone)]
struct HostKeyChallenge {
    key_type: String,
    fingerprint: String,
    expected_fingerprint: Option<String>,
    is_mismatch: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionStatus {
    pub connected: bool,
    pub profile_id: Option<String>,
    pub profile_name: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub host_fingerprint: Option<String>,
    pub connected_at: Option<String>,
}

impl Default for ConnectionStatus {
    fn default() -> Self {
        Self {
            connected: false,
            profile_id: None,
            profile_name: None,
            host: None,
            port: None,
            username: None,
            host_fingerprint: None,
            connected_at: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteDirEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: Option<u64>,
}

/// 纯函数校验服务器主机密钥指纹，方便单元测试覆盖
pub fn verify_host_fingerprint(
    expected_fingerprint: &str,
    actual_key_type: &str,
    actual_fingerprint: &str,
) -> HostKeyCheckOutcome {
    let expected = expected_fingerprint.trim();
    if expected.is_empty() {
        HostKeyCheckOutcome::Unknown {
            key_type: actual_key_type.to_string(),
            fingerprint: actual_fingerprint.to_string(),
        }
    } else if expected == actual_fingerprint {
        HostKeyCheckOutcome::Matched
    } else {
        HostKeyCheckOutcome::Mismatch {
            key_type: actual_key_type.to_string(),
            fingerprint: actual_fingerprint.to_string(),
            expected: expected.to_string(),
        }
    }
}

struct SshClientHandler {
    expected_fingerprint: String,
    challenge: Arc<StdMutex<Option<HostKeyChallenge>>>,
    accepted_fingerprint: Arc<StdMutex<Option<String>>>,
}

impl client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pub_key = server_public_key.public_key();
        let key_type = pub_key.algorithm().to_string();
        let fingerprint = pub_key.fingerprint(HashAlg::Sha256).to_string();

        match verify_host_fingerprint(&self.expected_fingerprint, &key_type, &fingerprint) {
            HostKeyCheckOutcome::Matched => {
                if let Ok(mut guard) = self.accepted_fingerprint.lock() {
                    *guard = Some(fingerprint);
                }
                Ok(true)
            }
            HostKeyCheckOutcome::Unknown {
                key_type,
                fingerprint,
            } => {
                if let Ok(mut guard) = self.challenge.lock() {
                    *guard = Some(HostKeyChallenge {
                        key_type,
                        fingerprint,
                        expected_fingerprint: None,
                        is_mismatch: false,
                    });
                }
                Ok(false)
            }
            HostKeyCheckOutcome::Mismatch {
                key_type,
                fingerprint,
                expected,
            } => {
                if let Ok(mut guard) = self.challenge.lock() {
                    *guard = Some(HostKeyChallenge {
                        key_type,
                        fingerprint,
                        expected_fingerprint: Some(expected),
                        is_mismatch: true,
                    });
                }
                Ok(false)
            }
        }
    }
}

struct ActiveSession {
    profile: ServerProfileView,
    handle: client::Handle<SshClientHandler>,
    host_fingerprint: String,
    connected_at: String,
}

pub struct SshManager {
    session: Mutex<Option<ActiveSession>>,
}

impl SshManager {
    pub fn new() -> Self {
        Self {
            session: Mutex::new(None),
        }
    }

    pub async fn status(&self) -> ConnectionStatus {
        let guard = self.session.lock().await;
        match &*guard {
            Some(active) if !active.handle.is_closed() => ConnectionStatus {
                connected: true,
                profile_id: Some(active.profile.id.clone()),
                profile_name: Some(active.profile.name.clone()),
                host: Some(active.profile.host.clone()),
                port: Some(active.profile.port),
                username: Some(active.profile.username.clone()),
                host_fingerprint: Some(active.host_fingerprint.clone()),
                connected_at: Some(active.connected_at.clone()),
            },
            _ => ConnectionStatus::default(),
        }
    }

    pub async fn disconnect(&self) -> Result<(), AppError> {
        let mut guard = self.session.lock().await;
        if let Some(active) = guard.take() {
            let _ = active
                .handle
                .disconnect(Disconnect::ByApplication, "User disconnected", "en")
                .await;
            info!("已断开 SSH 连接: {}", active.profile.id);
        }
        Ok(())
    }

    pub async fn connect_profile(
        &self,
        store: &ConfigStore,
        profile_id: &str,
        override_password: Option<String>,
        override_passphrase: Option<String>,
    ) -> Result<ConnectionStatus, AppError> {
        let creds = store.resolve_credentials(profile_id)?;
        let profile = creds.profile;

        let password = override_password
            .filter(|s| !s.is_empty())
            .or(creds.password);
        let passphrase = override_passphrase
            .filter(|s| !s.is_empty())
            .or(creds.passphrase);

        // 先断开旧连接
        self.disconnect().await?;

        info!(
            "开始连接 SSH 服务器 profile={} target={}:{} user={}",
            profile.id, profile.host, profile.port, profile.username
        );

        let challenge_slot = Arc::new(StdMutex::new(None));
        let accepted_slot = Arc::new(StdMutex::new(None));

        let handler = SshClientHandler {
            expected_fingerprint: profile.host_fingerprint.clone(),
            challenge: Arc::clone(&challenge_slot),
            accepted_fingerprint: Arc::clone(&accepted_slot),
        };

        let config = Arc::new(client::Config {
            inactivity_timeout: Some(Duration::from_secs(120)),
            keepalive_interval: Some(Duration::from_secs(15)),
            keepalive_max: 3,
            nodelay: true,
            ..Default::default()
        });

        let addr = format!("{}:{}", profile.host, profile.port);
        let mut handle = match tokio::time::timeout(
            Duration::from_secs(15),
            client::connect(config, addr.as_str(), handler),
        )
        .await
        {
            Ok(Ok(handle)) => handle,
            Ok(Err(err)) => {
                if let Ok(mut guard) = challenge_slot.lock() {
                    if let Some(ch) = guard.take() {
                        warn!(
                            "主机密钥验证拦截 profile={} mismatch={} fingerprint={}",
                            profile.id, ch.is_mismatch, ch.fingerprint
                        );
                        return Err(AppError::HostKeyUntrusted {
                            profile_id: profile.id.clone(),
                            host: profile.host.clone(),
                            port: profile.port,
                            key_type: ch.key_type,
                            fingerprint: ch.fingerprint,
                            expected_fingerprint: ch.expected_fingerprint,
                            is_mismatch: ch.is_mismatch,
                        });
                    }
                }
                return Err(AppError::Ssh(format!("连接握手失败: {err}")));
            }
            Err(_) => {
                return Err(AppError::Ssh("连接超时（15秒）".into()));
            }
        };

        match profile.auth_type {
            AuthType::Password => {
                let pw = password.ok_or_else(|| {
                    AppError::Validation("未保存密码，请在连接前输入 SSH 密码".into())
                })?;
                let auth_res = handle
                    .authenticate_password(profile.username.as_str(), pw.as_str())
                    .await
                    .map_err(|e| AppError::Ssh(format!("密码认证通信异常: {e}")))?;
                if !auth_res.success() {
                    let _ = handle
                        .disconnect(Disconnect::ByApplication, "Auth failed", "en")
                        .await;
                    return Err(AppError::Ssh("SSH 密码认证失败，请检查用户名或密码".into()));
                }
            }
            AuthType::PrivateKey => {
                let key_path = profile.private_key_path.trim();
                if key_path.is_empty() {
                    return Err(AppError::Validation("私钥文件路径为空".into()));
                }
                let key_pair = load_secret_key(key_path, passphrase.as_deref()).map_err(|e| {
                    AppError::Ssh(format!("读取或解密私钥失败: {e}"))
                })?;
                let rsa_hash = handle
                    .best_supported_rsa_hash()
                    .await
                    .map_err(|e| AppError::Ssh(format!("协商 RSA 签名算法失败: {e}")))?
                    .flatten();
                let auth_res = handle
                    .authenticate_publickey(
                        profile.username.as_str(),
                        PrivateKeyWithHashAlg::new(Arc::new(key_pair), rsa_hash),
                    )
                    .await
                    .map_err(|e| AppError::Ssh(format!("私钥认证通信异常: {e}")))?;
                if !auth_res.success() {
                    let _ = handle
                        .disconnect(Disconnect::ByApplication, "Auth failed", "en")
                        .await;
                    return Err(AppError::Ssh("SSH 私钥认证失败，请确认公钥已授权".into()));
                }
            }
        }

        let actual_fp = accepted_slot
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| profile.host_fingerprint.clone());
        let connected_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

        let status = ConnectionStatus {
            connected: true,
            profile_id: Some(profile.id.clone()),
            profile_name: Some(profile.name.clone()),
            host: Some(profile.host.clone()),
            port: Some(profile.port),
            username: Some(profile.username.clone()),
            host_fingerprint: Some(actual_fp.clone()),
            connected_at: Some(connected_at.clone()),
        };

        {
            let mut guard = self.session.lock().await;
            *guard = Some(ActiveSession {
                profile: profile.clone(),
                handle,
                host_fingerprint: actual_fp,
                connected_at,
            });
        }

        let _ = store.set_last_profile(&profile.id);
        info!("SSH 连接成功: profile={}", profile.id);
        Ok(status)
    }

    /// 执行只读远程命令（Phase 1/2 严格限制只用于只读探测）
    pub async fn exec_readonly(&self, command: &str) -> Result<CommandOutput, AppError> {
        self.exec_command(command, None).await
    }

    /// 执行受控远程命令，可选通过 stdin 传入数据（避免敏感参数出现在命令行）
    pub async fn exec_command(
        &self,
        command: &str,
        stdin_data: Option<&[u8]>,
    ) -> Result<CommandOutput, AppError> {
        let mut channel = {
            let guard = self.session.lock().await;
            let active = guard
                .as_ref()
                .ok_or_else(|| AppError::Ssh("当前未连接任何 VPS".into()))?;
            if active.handle.is_closed() {
                return Err(AppError::Ssh("SSH 会话已断开，请重新连接".into()));
            }
            active
                .handle
                .channel_open_session()
                .await
                .map_err(|e| AppError::Ssh(format!("打开 SSH 通道失败: {e}")))?
        };

        channel
            .exec(true, command)
            .await
            .map_err(|e| AppError::Ssh(format!("执行远程命令失败: {e}")))?;

        if let Some(input) = stdin_data {
            if !input.is_empty() {
                channel
                    .data(input)
                    .await
                    .map_err(|e| AppError::Ssh(format!("发送标准输入失败: {e}")))?;
            }
            let _ = channel.eof().await;
        }

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code = None;

        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext } => {
                    if ext == 1 {
                        stderr.extend_from_slice(&data);
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    exit_code = Some(exit_status);
                }
                _ => {}
            }
        }

        Ok(CommandOutput {
            stdout: String::from_utf8_lossy(&stdout).to_string(),
            stderr: String::from_utf8_lossy(&stderr).to_string(),
            exit_code,
        })
    }

    async fn open_sftp(&self) -> Result<SftpSession, AppError> {
        let channel = {
            let guard = self.session.lock().await;
            let active = guard
                .as_ref()
                .ok_or_else(|| AppError::Ssh("当前未连接任何 VPS".into()))?;
            if active.handle.is_closed() {
                return Err(AppError::Ssh("SSH 会话已断开，请重新连接".into()));
            }
            active
                .handle
                .channel_open_session()
                .await
                .map_err(|e| AppError::Sftp(format!("打开 SFTP 通道失败: {e}")))?
        };

        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| AppError::Sftp(format!("请求 SFTP 子系统失败: {e}")))?;

        SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| AppError::Sftp(format!("初始化 SFTP 会话失败: {e}")))
    }

    pub async fn sftp_list_dir(&self, remote_path: &str) -> Result<Vec<RemoteDirEntry>, AppError> {
        let path = remote_path.trim();
        if path.is_empty() {
            return Err(AppError::Validation("远程路径不能为空".into()));
        }
        let sftp = self.open_sftp().await?;
        let entries = sftp
            .read_dir(path)
            .await
            .map_err(|e| AppError::Sftp(format!("读取目录 '{path}' 失败: {e}")))?;

        let mut list = Vec::new();
        for entry in entries {
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let meta = entry.metadata();
            list.push(RemoteDirEntry {
                name,
                is_dir: meta.is_dir(),
                size: meta.size,
            });
        }
        list.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        Ok(list)
    }

    pub async fn sftp_read_text(&self, remote_path: &str, max_bytes: usize) -> Result<String, AppError> {
        let path = remote_path.trim();
        if path.is_empty() {
            return Err(AppError::Validation("远程文件路径不能为空".into()));
        }
        let sftp = self.open_sftp().await?;
        let mut file = sftp
            .open_with_flags(path, OpenFlags::READ)
            .await
            .map_err(|e| AppError::Sftp(format!("打开远程文件 '{path}' 失败: {e}")))?;

        let mut buf = Vec::new();
        let mut limited = (&mut file).take(max_bytes as u64);
        limited
            .read_to_end(&mut buf)
            .await
            .map_err(|e| AppError::Sftp(format!("读取远程文件 '{path}' 失败: {e}")))?;

        Ok(String::from_utf8_lossy(&buf).to_string())
    }

    pub async fn sftp_mkdir_p(&self, remote_dir: &str) -> Result<(), AppError> {
        let quoted = shell_quote(remote_dir.trim())?;
        let out = self
            .exec_command(&format!("mkdir -p {quoted}"), None)
            .await?;
        if out.exit_code != Some(0) {
            return Err(AppError::Sftp(format!(
                "创建远程目录 '{remote_dir}' 失败: {}",
                out.stderr.trim()
            )));
        }
        Ok(())
    }

    /// 通过 SFTP 写入临时文件并用 POSIX `mv -f` 原子替换目标文件
    pub async fn sftp_write_atomic(
        &self,
        remote_path: &str,
        data: &[u8],
        mode: Option<u32>,
    ) -> Result<(), AppError> {
        let path = remote_path.trim();
        if path.is_empty() || !path.starts_with('/') {
            return Err(AppError::Validation("远程写入路径必须为非空绝对路径".into()));
        }
        if let Some((parent, _)) = path.rsplit_once('/') {
            if !parent.is_empty() {
                self.sftp_mkdir_p(parent).await?;
            }
        }

        let tmp_path = format!(
            "{}.tmp.{}",
            path,
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );

        let sftp = self.open_sftp().await?;
        let mut file = sftp
            .open_with_flags(
                tmp_path.as_str(),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
            )
            .await
            .map_err(|e| AppError::Sftp(format!("创建临时文件 '{tmp_path}' 失败: {e}")))?;

        file.write_all(data)
            .await
            .map_err(|e| AppError::Sftp(format!("写入临时文件 '{tmp_path}' 失败: {e}")))?;
        file.flush()
            .await
            .map_err(|e| AppError::Sftp(format!("刷新临时文件 '{tmp_path}' 失败: {e}")))?;
        file.shutdown()
            .await
            .map_err(|e| AppError::Sftp(format!("关闭临时文件 '{tmp_path}' 失败: {e}")))?;

        if let Some(m) = mode {
            let q_tmp = shell_quote(&tmp_path)?;
            let out = self
                .exec_command(&format!("chmod {:o} {}", m, q_tmp), None)
                .await?;
            if out.exit_code != Some(0) {
                let _ = self.sftp_remove_file(&tmp_path).await;
                return Err(AppError::Sftp(format!(
                    "设置权限失败: {}",
                    out.stderr.trim()
                )));
            }
        }

        let q_tmp = shell_quote(&tmp_path)?;
        let q_dst = shell_quote(path)?;
        let mv_out = self
            .exec_command(&format!("mv -f {q_tmp} {q_dst}"), None)
            .await?;
        if mv_out.exit_code != Some(0) {
            let _ = self.sftp_remove_file(&tmp_path).await;
            return Err(AppError::Sftp(format!(
                "原子替换 '{path}' 失败: {}",
                mv_out.stderr.trim()
            )));
        }

        Ok(())
    }

    pub async fn sftp_remove_file(&self, remote_path: &str) -> Result<(), AppError> {
        let path = remote_path.trim();
        if path.is_empty() {
            return Err(AppError::Validation("远程文件路径不能为空".into()));
        }
        let sftp = self.open_sftp().await?;
        sftp.remove_file(path)
            .await
            .map_err(|e| AppError::Sftp(format!("删除远程文件 '{path}' 失败: {e}")))
    }
}

pub fn shell_quote(arg: &str) -> Result<String, AppError> {
    if arg.contains('\0') {
        return Err(AppError::Validation("参数包含非法空字符".into()));
    }
    let escaped = arg.replace('\'', "'\"'\"'");
    Ok(format!("'{escaped}'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_key_verification_handles_unknown_match_and_mismatch() {
        let fp1 = "SHA256:abc123";
        let fp2 = "SHA256:xyz999";

        assert_eq!(
            verify_host_fingerprint("", "ssh-ed25519", fp1),
            HostKeyCheckOutcome::Unknown {
                key_type: "ssh-ed25519".into(),
                fingerprint: fp1.into(),
            }
        );

        assert_eq!(
            verify_host_fingerprint(fp1, "ssh-ed25519", fp1),
            HostKeyCheckOutcome::Matched
        );

        assert_eq!(
            verify_host_fingerprint(fp1, "ssh-ed25519", fp2),
            HostKeyCheckOutcome::Mismatch {
                key_type: "ssh-ed25519".into(),
                fingerprint: fp2.into(),
                expected: fp1.into(),
            }
        );
    }
}
