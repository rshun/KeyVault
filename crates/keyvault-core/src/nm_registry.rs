use crate::error::{KeyVaultError, Result};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

pub const NATIVE_HOST_NAME: &str = "com.keyvault.v2.nm";

/// 生成 Chrome / Edge Native Messaging Host JSON 清单内容。
pub fn build_native_host_manifest(host_exe_path: &Path, extension_ids: &[String]) -> Result<String> {
    let origins: Vec<String> = extension_ids
        .iter()
        .map(|id| id.trim())
        .filter(|id| !id.is_empty())
        .map(|id| format!("chrome-extension://{id}/"))
        .collect();

    if origins.is_empty() {
        return Err(KeyVaultError::InvalidInput(
            "至少需要指定一个有效的浏览器 Extension ID".to_string(),
        ));
    }

    let manifest = json!({
        "name": NATIVE_HOST_NAME,
        "description": "KeyVault 2.0 Browser Native Messaging Host",
        "path": host_exe_path.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": origins
    });

    Ok(serde_json::to_string_pretty(&manifest)?)
}

/// 在当前操作系统用户级目录（无需管理员权限）一键绑定注册 Chrome 与 Edge 的 Native Messaging Host。
pub fn register_chrome_and_edge_host(
    host_exe_path: &Path,
    manifest_dir: &Path,
    extension_ids: &[String],
) -> Result<Vec<PathBuf>> {
    if !host_exe_path.exists() {
        return Err(KeyVaultError::NotFound(format!(
            "未找到 Native Messaging 宿主可执行文件: {}",
            host_exe_path.display()
        )));
    }
    fs::create_dir_all(manifest_dir)?;
    let content = build_native_host_manifest(host_exe_path, extension_ids)?;
    let mut written_paths = Vec::new();

    #[cfg(target_os = "windows")]
    {
        let manifest_file = manifest_dir.join(format!("{NATIVE_HOST_NAME}.json"));
        fs::write(&manifest_file, &content)?;
        let manifest_str = manifest_file.to_string_lossy().to_string();

        let reg_keys = [
            format!(r"HKCU\Software\Google\Chrome\NativeMessagingHosts\{NATIVE_HOST_NAME}"),
            format!(r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\{NATIVE_HOST_NAME}"),
        ];

        for key in reg_keys {
            let status = std::process::Command::new("reg")
                .args(["add", &key, "/ve", "/t", "REG_SZ", "/d", &manifest_str, "/f"])
                .status()?;
            if !status.success() {
                return Err(KeyVaultError::Io(std::io::Error::other(format!(
                    "写入当前用户注册表项失败: {key}"
                ))));
            }
        }
        written_paths.push(manifest_file);
    }

    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").map_err(|_| {
            KeyVaultError::InvalidInput("无法读取 HOME 环境变量以写入 macOS 浏览器配置".to_string())
        })?;
        let base = PathBuf::from(home).join("Library/Application Support");
        let dirs = [
            base.join("Google/Chrome/NativeMessagingHosts"),
            base.join("Microsoft Edge/NativeMessagingHosts"),
        ];
        for d in dirs {
            fs::create_dir_all(&d)?;
            let p = d.join(format!("{NATIVE_HOST_NAME}.json"));
            fs::write(&p, &content)?;
            written_paths.push(p);
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let home = std::env::var("HOME").map_err(|_| {
            KeyVaultError::InvalidInput("无法读取 HOME 环境变量以写入 Linux 浏览器配置".to_string())
        })?;
        let base = PathBuf::from(home).join(".config");
        let dirs = [
            base.join("google-chrome/NativeMessagingHosts"),
            base.join("chromium/NativeMessagingHosts"),
            base.join("microsoft-edge/NativeMessagingHosts"),
        ];
        for d in dirs {
            fs::create_dir_all(&d)?;
            let p = d.join(format!("{NATIVE_HOST_NAME}.json"));
            fs::write(&p, &content)?;
            written_paths.push(p);
        }
    }

    Ok(written_paths)
}
