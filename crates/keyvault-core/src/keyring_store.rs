use crate::error::{KeyVaultError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::Zeroizing;

pub const KEYRING_SERVICE_NAME: &str = "com.keyvault.v2";
/// 内置固定公钥对应的默认开发/自用 Chrome & Edge 扩展 ID（可在本地配置追加商店正式 ID）
pub const DEFAULT_DEV_EXTENSION_ID: &str = "lkkanaepajcemhmephaladphkjpdblle";

pub trait SecretStore: Send + Sync {
    fn save_vault_secret(&self, vault_id: &str, secret: &str) -> Result<()>;
    fn load_vault_secret(&self, vault_id: &str) -> Result<Option<Zeroizing<String>>>;
    fn delete_vault_secret(&self, vault_id: &str) -> Result<()>;
}

/// 操作系统原生安全凭据库（Windows Credential Manager / macOS Keychain / Linux Secret Service）
#[derive(Debug, Default, Clone)]
pub struct OsKeyringStore;

impl SecretStore for OsKeyringStore {
    fn save_vault_secret(&self, vault_id: &str, secret: &str) -> Result<()> {
        let entry = keyring::Entry::new(KEYRING_SERVICE_NAME, vault_id)
            .map_err(|e| KeyVaultError::Keyring(e.to_string()))?;
        entry
            .set_password(secret)
            .map_err(|e| KeyVaultError::Keyring(e.to_string()))
    }

    fn load_vault_secret(&self, vault_id: &str) -> Result<Option<Zeroizing<String>>> {
        let entry = keyring::Entry::new(KEYRING_SERVICE_NAME, vault_id)
            .map_err(|e| KeyVaultError::Keyring(e.to_string()))?;
        match entry.get_password() {
            Ok(pwd) => Ok(Some(Zeroizing::new(pwd))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(KeyVaultError::Keyring(e.to_string())),
        }
    }

    fn delete_vault_secret(&self, vault_id: &str) -> Result<()> {
        let entry = keyring::Entry::new(KEYRING_SERVICE_NAME, vault_id)
            .map_err(|e| KeyVaultError::Keyring(e.to_string()))?;
        match entry.delete_password() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(KeyVaultError::Keyring(e.to_string())),
        }
    }
}

/// 纯内存密钥存储（供自动化测试与沙箱环境使用，不污染宿主系统凭据管理器）
#[derive(Default)]
pub struct MemorySecretStore {
    inner: Mutex<HashMap<String, Zeroizing<String>>>,
}

impl SecretStore for MemorySecretStore {
    fn save_vault_secret(&self, vault_id: &str, secret: &str) -> Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| KeyVaultError::Keyring("内存密钥锁异常".to_string()))?;
        guard.insert(vault_id.to_string(), Zeroizing::new(secret.to_string()));
        Ok(())
    }

    fn load_vault_secret(&self, vault_id: &str) -> Result<Option<Zeroizing<String>>> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| KeyVaultError::Keyring("内存密钥锁异常".to_string()))?;
        Ok(guard.get(vault_id).cloned())
    }

    fn delete_vault_secret(&self, vault_id: &str) -> Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| KeyVaultError::Keyring("内存密钥锁异常".to_string()))?;
        guard.remove(vault_id);
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KnownVaultEntry {
    pub vault_id: String,
    pub name: String,
    pub path: String,
}

/// 本机非敏感配置文件（不进入云盘，仅保存在当前设备的系统应用配置目录）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppLocalConfig {
    pub active_vault_id: Option<String>,
    #[serde(default)]
    pub known_vaults: Vec<KnownVaultEntry>,
    #[serde(default = "default_auto_lock_minutes")]
    pub auto_lock_minutes: u32,
    #[serde(default = "default_clipboard_clear_seconds")]
    pub clipboard_clear_seconds: u32,
    #[serde(default = "default_minimize_to_tray")]
    pub minimize_to_tray: bool,
    #[serde(default = "default_extension_ids")]
    pub allowed_extension_ids: Vec<String>,
    #[serde(default = "default_auto_check_updates")]
    pub auto_check_updates: bool,
    #[serde(default)]
    pub skipped_update_version: Option<String>,
}

fn default_auto_lock_minutes() -> u32 {
    15
}

fn default_clipboard_clear_seconds() -> u32 {
    30
}

fn default_minimize_to_tray() -> bool {
    true
}

fn default_extension_ids() -> Vec<String> {
    vec![DEFAULT_DEV_EXTENSION_ID.to_string()]
}

fn default_auto_check_updates() -> bool {
    true
}

impl Default for AppLocalConfig {
    fn default() -> Self {
        Self {
            active_vault_id: None,
            known_vaults: Vec::new(),
            auto_lock_minutes: default_auto_lock_minutes(),
            clipboard_clear_seconds: default_clipboard_clear_seconds(),
            minimize_to_tray: default_minimize_to_tray(),
            allowed_extension_ids: default_extension_ids(),
            auto_check_updates: default_auto_check_updates(),
            skipped_update_version: None,
        }
    }
}

impl AppLocalConfig {
    pub fn default_config_path() -> PathBuf {
        #[cfg(target_os = "windows")]
        {
            if let Ok(appdata) = std::env::var("APPDATA") {
                return PathBuf::from(appdata).join("KeyVaultV2").join("config.json");
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Ok(home) = std::env::var("HOME") {
                return PathBuf::from(home)
                    .join("Library")
                    .join("Application Support")
                    .join("KeyVaultV2")
                    .join("config.json");
            }
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
                return PathBuf::from(xdg).join("keyvault-v2").join("config.json");
            }
            if let Ok(home) = std::env::var("HOME") {
                return PathBuf::from(home)
                    .join(".config")
                    .join("keyvault-v2")
                    .join("config.json");
            }
        }
        PathBuf::from("keyvault-v2.local.json")
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let content = fs::read_to_string(path)?;
        let cfg = serde_json::from_str(&content)?;
        Ok(cfg)
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json)?;
        Ok(())
    }

    pub fn upsert_vault(&mut self, vault_id: String, name: String, path: String) {
        if let Some(existing) = self.known_vaults.iter_mut().find(|v| v.vault_id == vault_id) {
            existing.name = name;
            existing.path = path;
        } else {
            self.known_vaults.push(KnownVaultEntry {
                vault_id: vault_id.clone(),
                name,
                path,
            });
        }
        self.active_vault_id = Some(vault_id);
    }

    pub fn active_vault(&self) -> Option<&KnownVaultEntry> {
        let active_id = self.active_vault_id.as_deref()?;
        self.known_vaults.iter().find(|v| v.vault_id == active_id)
    }
}
