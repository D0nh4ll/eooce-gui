use crate::dpapi::{decrypt_secret, encrypt_secret};
use crate::error::AppError;
use ini::Ini;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_EOOCE_REPO: &str = "https://github.com/eooce/Sing-box";
pub const PINNED_EOOCE_COMMIT: &str = "b1c3e10be74818902f8d2e961f662d839eda9439";
pub const ADAPTER_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthType {
    Password,
    PrivateKey,
}

impl AuthType {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthType::Password => "password",
            AuthType::PrivateKey => "private_key",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "private_key" | "privatekey" | "key" => AuthType::PrivateKey,
            _ => AuthType::Password,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplicationSettings {
    pub version: String,
    pub auto_connect: bool,
    pub last_profile: String,
}

impl Default for ApplicationSettings {
    fn default() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION").to_string(),
            auto_connect: true,
            last_profile: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EooceBaseline {
    pub repository: String,
    pub pinned_commit: String,
    pub adapter_version: u32,
}

impl Default for EooceBaseline {
    fn default() -> Self {
        Self {
            repository: DEFAULT_EOOCE_REPO.to_string(),
            pinned_commit: PINNED_EOOCE_COMMIT.to_string(),
            adapter_version: ADAPTER_VERSION,
        }
    }
}

/// 返回给前端的服务器配置视图（绝不包含明文密码或密文）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerProfileView {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_type: AuthType,
    pub has_saved_password: bool,
    pub private_key_path: String,
    pub has_saved_passphrase: bool,
    pub host_fingerprint: String,
    pub auto_connect: bool,
}

/// 前端提交保存的服务器配置
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveServerProfileInput {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_type: AuthType,
    /// None 表示保持原有密码不变；Some("") 表示清空；Some(val) 表示加密写入新密码
    pub password: Option<String>,
    pub private_key_path: String,
    pub passphrase: Option<String>,
    pub host_fingerprint: Option<String>,
    pub auto_connect: bool,
}

#[derive(Debug, Clone)]
pub struct ResolvedCredentials {
    pub profile: ServerProfileView,
    pub password: Option<String>,
    pub passphrase: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppConfigOverview {
    pub config_path: String,
    pub application: ApplicationSettings,
    pub eooce: EooceBaseline,
    pub profiles: Vec<ServerProfileView>,
}

pub fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".singbox_gui_write_test_{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

pub fn default_config_path() -> Result<PathBuf, AppError> {
    if let Ok(override_path) = std::env::var("SINGBOX_GUI_CONFIG") {
        if !override_path.trim().is_empty() {
            return Ok(PathBuf::from(override_path));
        }
    }
    let exe = std::env::current_exe().map_err(|e| AppError::Config(e.to_string()))?;
    let dir = exe
        .parent()
        .ok_or_else(|| AppError::Config("无法定位可执行文件目录".into()))?;
    let portable_path = dir.join("config.ini");
    if portable_path.exists() || is_dir_writable(dir) {
        return Ok(portable_path);
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        if !local_app_data.trim().is_empty() {
            return Ok(PathBuf::from(local_app_data).join("SingboxGUI").join("config.ini"));
        }
    }
    Ok(portable_path)
}

pub fn validate_profile_id(id: &str) -> Result<String, AppError> {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.len() > 48 {
        return Err(AppError::Validation("配置 ID 长度必须为 1-48 个字符".into()));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(AppError::Validation(
            "配置 ID 仅支持字母、数字、下划线和连字符".into(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_server_input(input: &SaveServerProfileInput) -> Result<String, AppError> {
    let id = validate_profile_id(&input.id)?;
    if input.name.trim().is_empty() {
        return Err(AppError::Validation("服务器名称不能为空".into()));
    }
    let host = input.host.trim();
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err(AppError::Validation("主机地址不能为空且不能包含空格".into()));
    }
    if input.port == 0 {
        return Err(AppError::Validation("SSH 端口必须为 1-65535".into()));
    }
    if input.username.trim().is_empty() || input.username.contains(char::is_whitespace) {
        return Err(AppError::Validation("用户名不能为空且不能包含空格".into()));
    }
    if input.auth_type == AuthType::PrivateKey && input.private_key_path.trim().is_empty() {
        return Err(AppError::Validation("私钥认证模式下必须指定私钥文件路径".into()));
    }
    Ok(id)
}

pub struct ConfigStore {
    path: PathBuf,
}

impl ConfigStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn from_default_path() -> Result<Self, AppError> {
        Ok(Self::new(default_config_path()?))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load_or_init_ini(&self) -> Result<Ini, AppError> {
        if !self.path.exists() {
            let ini = self.build_default_ini();
            self.write_ini(&ini)?;
            return Ok(ini);
        }
        Ini::load_from_file(&self.path)
            .map_err(|e| AppError::Config(format!("读取 config.ini 失败: {e}")))
    }

    fn build_default_ini(&self) -> Ini {
        let mut ini = Ini::new();
        let app = ApplicationSettings::default();
        ini.with_section(Some("Application"))
            .set("version", app.version)
            .set("auto_connect", app.auto_connect.to_string())
            .set("last_profile", app.last_profile);

        let eooce = EooceBaseline::default();
        ini.with_section(Some("Eooce"))
            .set("repository", eooce.repository)
            .set("pinned_commit", eooce.pinned_commit)
            .set("adapter_version", eooce.adapter_version.to_string());
        ini
    }

    fn write_ini(&self, ini: &Ini) -> Result<(), AppError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent)?;
            }
        }
        ini.write_to_file(&self.path)
            .map_err(|e| AppError::Config(format!("写入 config.ini 失败: {e}")))
    }

    pub fn load_overview(&self) -> Result<AppConfigOverview, AppError> {
        let ini = self.load_or_init_ini()?;
        let application = self.parse_application(&ini);
        let eooce = self.parse_eooce(&ini);
        let profiles = self.parse_profiles(&ini)?;
        Ok(AppConfigOverview {
            config_path: self.path.to_string_lossy().to_string(),
            application,
            eooce,
            profiles,
        })
    }

    fn parse_application(&self, ini: &Ini) -> ApplicationSettings {
        let sec = ini.section(Some("Application"));
        ApplicationSettings {
            version: sec
                .and_then(|s| s.get("version"))
                .unwrap_or(env!("CARGO_PKG_VERSION"))
                .to_string(),
            auto_connect: sec
                .and_then(|s| s.get("auto_connect"))
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(true),
            last_profile: sec
                .and_then(|s| s.get("last_profile"))
                .unwrap_or("")
                .to_string(),
        }
    }

    fn parse_eooce(&self, ini: &Ini) -> EooceBaseline {
        let sec = ini.section(Some("Eooce"));
        EooceBaseline {
            repository: sec
                .and_then(|s| s.get("repository"))
                .unwrap_or(DEFAULT_EOOCE_REPO)
                .to_string(),
            pinned_commit: sec
                .and_then(|s| s.get("pinned_commit"))
                .unwrap_or(PINNED_EOOCE_COMMIT)
                .to_string(),
            adapter_version: sec
                .and_then(|s| s.get("adapter_version"))
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(ADAPTER_VERSION),
        }
    }

    fn parse_profiles(&self, ini: &Ini) -> Result<Vec<ServerProfileView>, AppError> {
        let mut profiles = Vec::new();
        for (sec_opt, props) in ini.iter() {
            let Some(sec_name) = sec_opt else { continue };
            let Some(id) = sec_name.strip_prefix("Server.") else {
                continue;
            };
            let port = props
                .get("port")
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(22);
            let password_dpapi = props.get("password_dpapi").unwrap_or("");
            let passphrase_dpapi = props.get("passphrase_dpapi").unwrap_or("");

            profiles.push(ServerProfileView {
                id: id.to_string(),
                name: props.get("name").unwrap_or(id).to_string(),
                host: props.get("host").unwrap_or("").to_string(),
                port,
                username: props.get("username").unwrap_or("root").to_string(),
                auth_type: AuthType::from_str_lossy(props.get("auth_type").unwrap_or("password")),
                has_saved_password: !password_dpapi.trim().is_empty(),
                private_key_path: props.get("private_key_path").unwrap_or("").to_string(),
                has_saved_passphrase: !passphrase_dpapi.trim().is_empty(),
                host_fingerprint: props.get("host_fingerprint").unwrap_or("").to_string(),
                auto_connect: props
                    .get("auto_connect")
                    .map(|v| v.eq_ignore_ascii_case("true"))
                    .unwrap_or(true),
            });
        }
        Ok(profiles)
    }

    pub fn save_profile(&self, input: SaveServerProfileInput) -> Result<ServerProfileView, AppError> {
        let id = validate_server_input(&input)?;
        let mut ini = self.load_or_init_ini()?;
        let section_name = format!("Server.{id}");

        let existing_pw_dpapi = ini
            .section(Some(&section_name))
            .and_then(|s| s.get("password_dpapi"))
            .unwrap_or("")
            .to_string();
        let existing_pp_dpapi = ini
            .section(Some(&section_name))
            .and_then(|s| s.get("passphrase_dpapi"))
            .unwrap_or("")
            .to_string();
        let existing_fp = ini
            .section(Some(&section_name))
            .and_then(|s| s.get("host_fingerprint"))
            .unwrap_or("")
            .to_string();

        let new_pw_dpapi = match &input.password {
            None => existing_pw_dpapi,
            Some(plain) if plain.is_empty() => String::new(),
            Some(plain) => encrypt_secret(plain)?,
        };

        let new_pp_dpapi = match &input.passphrase {
            None => existing_pp_dpapi,
            Some(plain) if plain.is_empty() => String::new(),
            Some(plain) => encrypt_secret(plain)?,
        };

        let fingerprint = input
            .host_fingerprint
            .as_deref()
            .map(str::trim)
            .map(str::to_string)
            .unwrap_or(existing_fp);

        ini.with_section(Some(&section_name))
            .set("name", input.name.trim())
            .set("host", input.host.trim())
            .set("port", input.port.to_string())
            .set("username", input.username.trim())
            .set("auth_type", input.auth_type.as_str())
            .set("password_dpapi", &new_pw_dpapi)
            .set("private_key_path", input.private_key_path.trim())
            .set("passphrase_dpapi", &new_pp_dpapi)
            .set("host_fingerprint", &fingerprint)
            .set("auto_connect", input.auto_connect.to_string());

        if ini
            .section(Some("Application"))
            .and_then(|s| s.get("last_profile"))
            .unwrap_or("")
            .is_empty()
        {
            ini.with_section(Some("Application")).set("last_profile", &id);
        }

        self.write_ini(&ini)?;

        Ok(ServerProfileView {
            id,
            name: input.name.trim().to_string(),
            host: input.host.trim().to_string(),
            port: input.port,
            username: input.username.trim().to_string(),
            auth_type: input.auth_type,
            has_saved_password: !new_pw_dpapi.is_empty(),
            private_key_path: input.private_key_path.trim().to_string(),
            has_saved_passphrase: !new_pp_dpapi.is_empty(),
            host_fingerprint: fingerprint,
            auto_connect: input.auto_connect,
        })
    }

    pub fn delete_profile(&self, id: &str) -> Result<(), AppError> {
        let id = validate_profile_id(id)?;
        let mut ini = self.load_or_init_ini()?;
        let section_name = format!("Server.{id}");
        if ini.delete(Some(&section_name)).is_none() {
            return Err(AppError::Config(format!("服务器配置 '{id}' 不存在")));
        }

        let is_last = ini
            .section(Some("Application"))
            .and_then(|s| s.get("last_profile"))
            .map(|v| v == id)
            .unwrap_or(false);
        if is_last {
            ini.with_section(Some("Application")).set("last_profile", "");
        }

        self.write_ini(&ini)
    }

    pub fn update_application_settings(
        &self,
        auto_connect: bool,
        last_profile: Option<String>,
    ) -> Result<ApplicationSettings, AppError> {
        let mut ini = self.load_or_init_ini()?;
        {
            let mut sec = ini.with_section(Some("Application"));
            sec.set("version", env!("CARGO_PKG_VERSION"));
            sec.set("auto_connect", auto_connect.to_string());
            if let Some(lp) = last_profile {
                sec.set("last_profile", lp.trim());
            }
        }
        self.write_ini(&ini)?;
        Ok(self.parse_application(&ini))
    }

    pub fn set_last_profile(&self, id: &str) -> Result<(), AppError> {
        let id = validate_profile_id(id)?;
        let mut ini = self.load_or_init_ini()?;
        ini.with_section(Some("Application")).set("last_profile", id);
        self.write_ini(&ini)
    }

    pub fn update_host_fingerprint(&self, id: &str, fingerprint: &str) -> Result<(), AppError> {
        let id = validate_profile_id(id)?;
        let mut ini = self.load_or_init_ini()?;
        let section_name = format!("Server.{id}");
        if ini.section(Some(&section_name)).is_none() {
            return Err(AppError::Config(format!("服务器配置 '{id}' 不存在")));
        }
        ini.with_section(Some(&section_name))
            .set("host_fingerprint", fingerprint.trim());
        self.write_ini(&ini)
    }

    pub fn resolve_credentials(&self, id: &str) -> Result<ResolvedCredentials, AppError> {
        let id = validate_profile_id(id)?;
        let ini = self.load_or_init_ini()?;
        let section_name = format!("Server.{id}");
        let props = ini
            .section(Some(&section_name))
            .ok_or_else(|| AppError::Config(format!("服务器配置 '{id}' 不存在")))?;

        let port = props
            .get("port")
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(22);
        let password_dpapi = props.get("password_dpapi").unwrap_or("");
        let passphrase_dpapi = props.get("passphrase_dpapi").unwrap_or("");

        let password = if password_dpapi.trim().is_empty() {
            None
        } else {
            Some(decrypt_secret(password_dpapi)?)
        };

        let passphrase = if passphrase_dpapi.trim().is_empty() {
            None
        } else {
            Some(decrypt_secret(passphrase_dpapi)?)
        };

        let profile = ServerProfileView {
            id,
            name: props.get("name").unwrap_or("").to_string(),
            host: props.get("host").unwrap_or("").to_string(),
            port,
            username: props.get("username").unwrap_or("root").to_string(),
            auth_type: AuthType::from_str_lossy(props.get("auth_type").unwrap_or("password")),
            has_saved_password: !password_dpapi.trim().is_empty(),
            private_key_path: props.get("private_key_path").unwrap_or("").to_string(),
            has_saved_passphrase: !passphrase_dpapi.trim().is_empty(),
            host_fingerprint: props.get("host_fingerprint").unwrap_or("").to_string(),
            auto_connect: props
                .get("auto_connect")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(true),
        };

        Ok(ResolvedCredentials {
            profile,
            password,
            passphrase,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn ini_stores_dpapi_encrypted_password_and_reads_back() {
        let dir = tempdir().unwrap();
        let ini_path = dir.path().join("config.ini");
        let store = ConfigStore::new(ini_path.clone());

        let saved = store
            .save_profile(SaveServerProfileInput {
                id: "main".into(),
                name: "Main VPS".into(),
                host: "198.51.100.10".into(),
                port: 2222,
                username: "root".into(),
                auth_type: AuthType::Password,
                password: Some("MyTopSecret!".into()),
                private_key_path: String::new(),
                passphrase: None,
                host_fingerprint: None,
                auto_connect: true,
            })
            .unwrap();

        assert!(saved.has_saved_password);
        assert_eq!(saved.port, 2222);

        let raw_ini = std::fs::read_to_string(&ini_path).unwrap();
        assert!(!raw_ini.contains("MyTopSecret!"));
        assert!(raw_ini.contains("[Server.main]"));
        assert!(raw_ini.contains("[Eooce]"));
        assert!(raw_ini.contains(PINNED_EOOCE_COMMIT));

        let resolved = store.resolve_credentials("main").unwrap();
        assert_eq!(resolved.password.as_deref(), Some("MyTopSecret!"));

        // Updating profile with password: None preserves existing DPAPI secret
        store
            .save_profile(SaveServerProfileInput {
                id: "main".into(),
                name: "Main VPS Renamed".into(),
                host: "198.51.100.10".into(),
                port: 2222,
                username: "root".into(),
                auth_type: AuthType::Password,
                password: None,
                private_key_path: String::new(),
                passphrase: None,
                host_fingerprint: Some("SHA256:abcdef".into()),
                auto_connect: true,
            })
            .unwrap();

        let resolved2 = store.resolve_credentials("main").unwrap();
        assert_eq!(resolved2.password.as_deref(), Some("MyTopSecret!"));
        assert_eq!(resolved2.profile.host_fingerprint, "SHA256:abcdef");

        store.delete_profile("main").unwrap();
        let overview = store.load_overview().unwrap();
        assert!(overview.profiles.is_empty());
        assert!(is_dir_writable(dir.path()));
    }
}
