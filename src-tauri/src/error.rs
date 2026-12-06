use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("配置错误: {0}")]
    Config(String),

    #[error("凭据加解密错误: {0}")]
    Crypto(String),

    #[error("Host Key 未确认: {fingerprint}")]
    HostKeyUntrusted {
        profile_id: String,
        host: String,
        port: u16,
        key_type: String,
        fingerprint: String,
        expected_fingerprint: Option<String>,
        is_mismatch: bool,
    },

    #[error("SSH 连接错误: {0}")]
    Ssh(String),

    #[error("SFTP 操作错误: {0}")]
    Sftp(String),

    #[error("输入校验错误: {0}")]
    Validation(String),

    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorPayload {
    pub code: &'static str,
    pub message: String,
    pub details: Option<serde_json::Value>,
}

impl Serialize for AppError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let payload = match self {
            AppError::Config(msg) => ErrorPayload {
                code: "CONFIG_ERROR",
                message: msg.clone(),
                details: None,
            },
            AppError::Crypto(msg) => ErrorPayload {
                code: "CRYPTO_ERROR",
                message: msg.clone(),
                details: None,
            },
            AppError::HostKeyUntrusted {
                profile_id,
                host,
                port,
                key_type,
                fingerprint,
                expected_fingerprint,
                is_mismatch,
            } => ErrorPayload {
                code: if *is_mismatch {
                    "HOST_KEY_MISMATCH"
                } else {
                    "HOST_KEY_UNKNOWN"
                },
                message: if *is_mismatch {
                    format!(
                        "服务器 {}:{} 的主机密钥指纹发生变化！当前: {}，已记录: {}",
                        host,
                        port,
                        fingerprint,
                        expected_fingerprint.as_deref().unwrap_or("无")
                    )
                } else {
                    format!("首次连接 {}:{}，请确认主机密钥指纹: {}", host, port, fingerprint)
                },
                details: Some(serde_json::json!({
                    "profileId": profile_id,
                    "host": host,
                    "port": port,
                    "keyType": key_type,
                    "fingerprint": fingerprint,
                    "expectedFingerprint": expected_fingerprint,
                    "isMismatch": is_mismatch,
                })),
            },
            AppError::Ssh(msg) => ErrorPayload {
                code: "SSH_ERROR",
                message: msg.clone(),
                details: None,
            },
            AppError::Sftp(msg) => ErrorPayload {
                code: "SFTP_ERROR",
                message: msg.clone(),
                details: None,
            },
            AppError::Validation(msg) => ErrorPayload {
                code: "VALIDATION_ERROR",
                message: msg.clone(),
                details: None,
            },
            AppError::Io(err) => ErrorPayload {
                code: "IO_ERROR",
                message: err.to_string(),
                details: None,
            },
        };
        payload.serialize(serializer)
    }
}
