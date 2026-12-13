use crate::error::{KeyVaultError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use url::Url;

pub const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/rshun/KeyVault/releases/latest";
pub const GITHUB_RELEASES_PAGE_URL: &str = "https://github.com/rshun/KeyVault/releases";
const ALLOWED_DOWNLOAD_PREFIX: &str = "/rshun/KeyVault/releases/download/";
const ALLOWED_RELEASE_PAGE_PREFIX: &str = "/rshun/KeyVault/releases";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseAssetInfo {
    pub name: String,
    pub download_url: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    pub release_name: String,
    pub release_notes: String,
    pub release_url: String,
    pub published_at: String,
    pub asset_name: Option<String>,
    pub asset_download_url: Option<String>,
    pub asset_size: Option<u64>,
    pub checksum_asset_url: Option<String>,
    pub platform_label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadedUpdateInfo {
    pub file_path: String,
    pub file_name: String,
    pub bytes_written: u64,
    pub sha256: String,
    pub checksum_verified: bool,
    pub launched: bool,
    pub message: String,
}

#[derive(Debug, Deserialize)]
struct GithubReleasePayload {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    assets: Vec<GithubAssetPayload>,
}

#[derive(Debug, Deserialize)]
struct GithubAssetPayload {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

/// 返回面向用户展示的当前系统平台标签。
pub fn platform_display_label(os: &str, arch: &str) -> String {
    match (os, arch) {
        ("windows", "x86_64") => "Windows (x64)".to_string(),
        ("windows", "aarch64") => "Windows (ARM64)".to_string(),
        ("windows", _) => format!("Windows ({arch})"),
        ("macos", "aarch64") => "macOS (Apple Silicon)".to_string(),
        ("macos", "x86_64") => "macOS (Intel)".to_string(),
        ("macos", _) => format!("macOS ({arch})"),
        ("linux", "x86_64") => "Linux (x64)".to_string(),
        ("linux", "aarch64") => "Linux (ARM64)".to_string(),
        ("linux", _) => format!("Linux ({arch})"),
        _ => format!("{os} ({arch})"),
    }
}

/// 标准化版本号字符串（去除首尾空白与 `v`/`V` 前缀）。
pub fn normalize_version(version: &str) -> String {
    version
        .trim()
        .trim_start_matches(['v', 'V'])
        .trim()
        .to_string()
}

/// 比较语义化版本号，`latest` 严格高于 `current` 时返回 `true`。
/// 同主次修订号下，正式版（无 `-` 预发布后缀）高于预发布版。
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let Some((cur_core, cur_pre)) = parse_semver_parts(current) else {
        return false;
    };
    let Some((lat_core, lat_pre)) = parse_semver_parts(latest) else {
        return false;
    };

    if lat_core != cur_core {
        return lat_core > cur_core;
    }

    match (cur_pre.is_empty(), lat_pre.is_empty()) {
        (false, true) => true,
        (true, false) => false,
        (true, true) => false,
        (false, false) => lat_pre > cur_pre,
    }
}

fn parse_semver_parts(raw: &str) -> Option<((u64, u64, u64), String)> {
    let cleaned = normalize_version(raw);
    if cleaned.is_empty() {
        return None;
    }
    let no_build = cleaned.split('+').next().unwrap_or(&cleaned);
    let (core, pre) = match no_build.split_once('-') {
        Some((c, p)) => (c, p.to_string()),
        None => (no_build, String::new()),
    };

    let mut nums = core.split('.');
    let major = nums.next()?.parse::<u64>().ok()?;
    let minor = nums.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = nums.next().unwrap_or("0").parse::<u64>().ok()?;
    if nums.next().is_some() {
        return None;
    }
    Some(((major, minor, patch), pre))
}

/// 校验更新下载链接必须指向官方 GitHub Release 下载路径。
pub fn validate_update_download_url(raw_url: &str) -> Result<()> {
    let trimmed = raw_url.trim();
    if trimmed.contains("..") || trimmed.to_ascii_lowercase().contains("%2e%2e") {
        return Err(KeyVaultError::InvalidInput(
            "安全拦截：更新下载链接包含非法路径遍历序列".to_string(),
        ));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|e| KeyVaultError::InvalidInput(format!("更新下载地址格式不合法: {e}")))?;

    if parsed.scheme() != "https" {
        return Err(KeyVaultError::InvalidInput(
            "安全拦截：更新下载链接必须使用 HTTPS 协议".to_string(),
        ));
    }
    if parsed.host_str() != Some("github.com") {
        return Err(KeyVaultError::InvalidInput(
            "安全拦截：仅允许从 github.com 官方发布页下载更新".to_string(),
        ));
    }
    let path = parsed.path();
    if !path.starts_with(ALLOWED_DOWNLOAD_PREFIX) || path.contains("..") {
        return Err(KeyVaultError::InvalidInput(
            "安全拦截：更新下载地址不属于 KeyVault 官方 Release 资产路径".to_string(),
        ));
    }
    Ok(())
}

fn validate_release_page_url(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    parsed.scheme() == "https"
        && parsed.host_str() == Some("github.com")
        && parsed.path().starts_with(ALLOWED_RELEASE_PAGE_PREFIX)
        && !parsed.path().contains("..")
}

/// 清洗并校验待保存的安装包文件名，防止路径穿越与非法后缀。
pub fn sanitize_installer_filename(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        return Err(KeyVaultError::InvalidInput(
            "安装包文件名包含非法路径字符".to_string(),
        ));
    }

    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(KeyVaultError::InvalidInput(
            "安装包文件名包含不受支持的字符".to_string(),
        ));
    }

    let lower = trimmed.to_ascii_lowercase();
    let valid_ext = [".exe", ".msi", ".pkg", ".dmg", ".deb", ".zip", ".tar.gz"]
        .iter()
        .any(|ext| lower.ends_with(ext));
    if !valid_ext {
        return Err(KeyVaultError::InvalidInput(format!(
            "不支持的安装包文件类型: {trimmed}"
        )));
    }

    Ok(trimmed.to_string())
}

/// 根据目标操作系统与 CPU 架构从 Release 资产中选择最优安装包。
pub fn select_platform_asset<'a>(
    assets: &'a [ReleaseAssetInfo],
    os: &str,
    arch: &str,
) -> Option<&'a ReleaseAssetInfo> {
    let mut best: Option<(i32, &'a ReleaseAssetInfo)> = None;

    for asset in assets {
        let lower = asset.name.to_ascii_lowercase();
        if lower.ends_with(".sig")
            || lower.ends_with(".sha256")
            || lower == "sha256sums.txt"
            || lower == "latest.json"
        {
            continue;
        }

        let score = match os {
            "windows" => score_windows_asset(&lower, arch),
            "macos" => score_macos_asset(&lower, arch),
            "linux" => score_linux_asset(&lower, arch),
            _ => None,
        };

        if let Some(s) = score {
            if best.is_none_or(|(best_score, _)| s > best_score) {
                best = Some((s, asset));
            }
        }
    }

    best.map(|(_, asset)| asset)
}

fn score_windows_asset(lower: &str, arch: &str) -> Option<i32> {
    let arch_bonus = match arch {
        "x86_64" if lower.contains("x64") || lower.contains("x86_64") || lower.contains("amd64") => {
            10
        }
        "aarch64" if lower.contains("arm64") || lower.contains("aarch64") => 10,
        "x86_64" if lower.contains("arm64") || lower.contains("aarch64") => return None,
        "aarch64" if lower.contains("x64") || lower.contains("x86_64") => return None,
        _ => 0,
    };

    if lower.ends_with("-setup.exe") || lower.ends_with(".exe") {
        Some(300 + arch_bonus)
    } else if lower.ends_with(".msi") {
        Some(200 + arch_bonus)
    } else if lower.ends_with(".zip") && lower.contains("windows") {
        Some(100 + arch_bonus)
    } else {
        None
    }
}

fn score_macos_asset(lower: &str, arch: &str) -> Option<i32> {
    let is_arm_name = lower.contains("aarch64") || lower.contains("arm64");
    let is_x64_name = lower.contains("x64") || lower.contains("x86_64");
    let is_universal = lower.contains("universal");

    let arch_bonus = match arch {
        "aarch64" => {
            if is_x64_name && !is_universal {
                return None;
            }
            if is_arm_name {
                20
            } else if is_universal {
                10
            } else {
                0
            }
        }
        "x86_64" => {
            if is_arm_name && !is_universal {
                return None;
            }
            if is_x64_name {
                20
            } else if is_universal {
                10
            } else {
                0
            }
        }
        _ => 0,
    };

    if lower.ends_with(".pkg") {
        Some(300 + arch_bonus)
    } else if lower.ends_with(".dmg") {
        Some(200 + arch_bonus)
    } else if lower.ends_with(".tar.gz") && (lower.contains("macos") || lower.contains("darwin")) {
        Some(100 + arch_bonus)
    } else {
        None
    }
}

fn score_linux_asset(lower: &str, arch: &str) -> Option<i32> {
    let arch_bonus = match arch {
        "x86_64" if lower.contains("amd64") || lower.contains("x64") || lower.contains("x86_64") => {
            10
        }
        "aarch64" if lower.contains("arm64") || lower.contains("aarch64") => 10,
        "x86_64" if lower.contains("arm64") || lower.contains("aarch64") => return None,
        "aarch64" if lower.contains("amd64") || lower.contains("x86_64") => return None,
        _ => 0,
    };

    if lower.ends_with(".deb") {
        Some(300 + arch_bonus)
    } else if lower.ends_with(".tar.gz") && lower.contains("linux") {
        Some(100 + arch_bonus)
    } else {
        None
    }
}

/// 解析 GitHub `/releases/latest` 接口 JSON，提取更新状态与当前平台最佳安装包信息。
pub fn parse_github_release_json(
    json_text: &str,
    current_version: &str,
    os: &str,
    arch: &str,
) -> Result<UpdateCheckResult> {
    let payload: GithubReleasePayload = serde_json::from_str(json_text)
        .map_err(|e| KeyVaultError::InvalidInput(format!("GitHub Release 数据解析失败: {e}")))?;

    if payload.draft {
        return Err(KeyVaultError::NotFound(
            "最新 Release 尚处于草稿状态".to_string(),
        ));
    }

    let current_norm = normalize_version(current_version);
    let latest_norm = normalize_version(&payload.tag_name);
    if latest_norm.is_empty() {
        return Err(KeyVaultError::InvalidInput(
            "GitHub Release 缺少有效 tag_name".to_string(),
        ));
    }

    let mut valid_assets = Vec::new();
    let mut checksum_asset_url = None;

    for raw_asset in payload.assets {
        if validate_update_download_url(&raw_asset.browser_download_url).is_err() {
            continue;
        }
        if raw_asset.name.eq_ignore_ascii_case("SHA256SUMS.txt") {
            checksum_asset_url = Some(raw_asset.browser_download_url);
            continue;
        }
        if sanitize_installer_filename(&raw_asset.name).is_err() {
            continue;
        }
        valid_assets.push(ReleaseAssetInfo {
            name: raw_asset.name,
            download_url: raw_asset.browser_download_url,
            size: raw_asset.size,
        });
    }

    let chosen = select_platform_asset(&valid_assets, os, arch);
    let release_url = payload
        .html_url
        .filter(|u| validate_release_page_url(u))
        .unwrap_or_else(|| GITHUB_RELEASES_PAGE_URL.to_string());

    let release_name = payload
        .name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("v{latest_norm}"));

    Ok(UpdateCheckResult {
        has_update: is_newer_version(&current_norm, &latest_norm),
        current_version: current_norm,
        latest_version: latest_norm,
        release_name,
        release_notes: payload.body.unwrap_or_default().trim().to_string(),
        release_url,
        published_at: payload.published_at.unwrap_or_default(),
        asset_name: chosen.map(|a| a.name.clone()),
        asset_download_url: chosen.map(|a| a.download_url.clone()),
        asset_size: chosen.map(|a| a.size),
        checksum_asset_url,
        platform_label: platform_display_label(os, arch),
    })
}

/// 从 `SHA256SUMS.txt` 文本中按文件名匹配并返回 64 位小写 SHA-256 hex。
pub fn parse_sha256sums_for_file(sums_text: &str, filename: &str) -> Option<String> {
    let target_name = Path::new(filename).file_name()?.to_str()?;

    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let hash_part = parts.next()?.trim();
        let file_part = parts.next()?.trim().trim_start_matches('*');
        if hash_part.len() != 64 || !hash_part.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let entry_name = Path::new(file_part)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(file_part);
        if entry_name == target_name {
            return Some(hash_part.to_ascii_lowercase());
        }
    }

    None
}

/// 流式计算本地文件的 SHA-256 摘要（小写 hex）。
pub fn compute_file_sha256(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }

    Ok(hex::encode(hasher.finalize()))
}

/// 解析 macOS `scutil --proxy` 输出中的 HTTP/HTTPS 代理地址，供系统 `curl` 自动使用。
pub fn parse_macos_scutil_proxy(scutil_output: &str) -> Option<String> {
    let mut https_enable = false;
    let mut https_host: Option<String> = None;
    let mut https_port: Option<String> = None;
    let mut http_enable = false;
    let mut http_host: Option<String> = None;
    let mut http_port: Option<String> = None;

    for line in scutil_output.lines() {
        let Some((raw_k, raw_v)) = line.split_once(':') else {
            continue;
        };
        let key = raw_k.trim();
        let val = raw_v.trim();
        if val.is_empty() {
            continue;
        }

        match key {
            "HTTPSEnable" => https_enable = val == "1",
            "HTTPSProxy" => https_host = Some(val.to_string()),
            "HTTPSPort" => https_port = Some(val.to_string()),
            "HTTPEnable" => http_enable = val == "1",
            "HTTPProxy" => http_host = Some(val.to_string()),
            "HTTPPort" => http_port = Some(val.to_string()),
            _ => {}
        }
    }

    if https_enable {
        if let (Some(host), Some(port)) = (https_host, https_port) {
            return Some(format!("http://{host}:{port}"));
        }
    }
    if http_enable {
        if let (Some(host), Some(port)) = (http_host, http_port) {
            return Some(format!("http://{host}:{port}"));
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AppLocalConfig;
    use std::io::Write;
    use uuid::Uuid;

    #[test]
    fn semver_comparison_handles_v_prefix_and_prerelease() {
        assert!(is_newer_version("2.2.1", "v2.2.2"));
        assert!(is_newer_version("v2.2.1", "2.3.0"));
        assert!(is_newer_version("2.2.1", "3.0.0"));
        assert!(is_newer_version("2.2.2-beta.1", "2.2.2"));
        assert!(!is_newer_version("2.2.1", "v2.2.1"));
        assert!(!is_newer_version("2.2.2", "2.2.1"));
        assert!(!is_newer_version("2.2.2", "2.2.2-rc.1"));
        assert!(!is_newer_version("2.2.1", "invalid"));
    }

    #[test]
    fn parses_release_and_selects_best_asset_for_each_platform() {
        let sample_json = r#"{
            "tag_name": "v2.2.2",
            "name": "KeyVault 2.2.2",
            "body": "1. 优化启动界面\n2. 新增自动更新",
            "html_url": "https://github.com/rshun/KeyVault/releases/tag/v2.2.2",
            "published_at": "2026-12-13T12:00:00Z",
            "draft": false,
            "assets": [
                {
                    "name": "KeyVault_2.2.2_aarch64.dmg",
                    "browser_download_url": "https://github.com/rshun/KeyVault/releases/download/v2.2.2/KeyVault_2.2.2_aarch64.dmg",
                    "size": 12000000
                },
                {
                    "name": "KeyVault_2.2.2_aarch64.pkg",
                    "browser_download_url": "https://github.com/rshun/KeyVault/releases/download/v2.2.2/KeyVault_2.2.2_aarch64.pkg",
                    "size": 12500000
                },
                {
                    "name": "KeyVault-v2-macos-arm64-suite.tar.gz",
                    "browser_download_url": "https://github.com/rshun/KeyVault/releases/download/v2.2.2/KeyVault-v2-macos-arm64-suite.tar.gz",
                    "size": 11000000
                },
                {
                    "name": "KeyVault_2.2.2_x64-setup.exe",
                    "browser_download_url": "https://github.com/rshun/KeyVault/releases/download/v2.2.2/KeyVault_2.2.2_x64-setup.exe",
                    "size": 8000000
                },
                {
                    "name": "KeyVault_2.2.2_x64_en-US.msi",
                    "browser_download_url": "https://github.com/rshun/KeyVault/releases/download/v2.2.2/KeyVault_2.2.2_x64_en-US.msi",
                    "size": 9000000
                },
                {
                    "name": "KeyVault-v2-windows-x64-portable.zip",
                    "browser_download_url": "https://github.com/rshun/KeyVault/releases/download/v2.2.2/KeyVault-v2-windows-x64-portable.zip",
                    "size": 7000000
                },
                {
                    "name": "KeyVault_2.2.2_amd64.deb",
                    "browser_download_url": "https://github.com/rshun/KeyVault/releases/download/v2.2.2/KeyVault_2.2.2_amd64.deb",
                    "size": 10000000
                },
                {
                    "name": "KeyVault-v2-linux-x64-portable.tar.gz",
                    "browser_download_url": "https://github.com/rshun/KeyVault/releases/download/v2.2.2/KeyVault-v2-linux-x64-portable.tar.gz",
                    "size": 9500000
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://github.com/rshun/KeyVault/releases/download/v2.2.2/SHA256SUMS.txt",
                    "size": 900
                }
            ]
        }"#;

        let win = parse_github_release_json(sample_json, "2.2.1", "windows", "x86_64").unwrap();
        assert!(win.has_update);
        assert_eq!(win.latest_version, "2.2.2");
        assert_eq!(win.asset_name.as_deref(), Some("KeyVault_2.2.2_x64-setup.exe"));
        assert!(win.checksum_asset_url.is_some());

        let mac = parse_github_release_json(sample_json, "2.2.1", "macos", "aarch64").unwrap();
        assert_eq!(mac.asset_name.as_deref(), Some("KeyVault_2.2.2_aarch64.pkg"));
        assert_eq!(mac.platform_label, "macOS (Apple Silicon)");

        let linux = parse_github_release_json(sample_json, "2.2.1", "linux", "x86_64").unwrap();
        assert_eq!(linux.asset_name.as_deref(), Some("KeyVault_2.2.2_amd64.deb"));

        let same = parse_github_release_json(sample_json, "2.2.2", "windows", "x86_64").unwrap();
        assert!(!same.has_update);
    }

    #[test]
    fn validates_download_url_and_sanitizes_filename() {
        assert!(validate_update_download_url(
            "https://github.com/rshun/KeyVault/releases/download/v2.2.1/KeyVault_2.2.1_aarch64.pkg"
        )
        .is_ok());
        assert!(validate_update_download_url(
            "http://github.com/rshun/KeyVault/releases/download/v2.2.1/a.pkg"
        )
        .is_err());
        assert!(validate_update_download_url(
            "https://evil.example.com/rshun/KeyVault/releases/download/v2.2.1/a.pkg"
        )
        .is_err());
        assert!(validate_update_download_url(
            "https://github.com/other/repo/releases/download/v2.2.1/a.pkg"
        )
        .is_err());
        assert!(validate_update_download_url(
            "https://github.com/rshun/KeyVault/releases/download/v2.2.1/../a.pkg"
        )
        .is_err());

        assert_eq!(
            sanitize_installer_filename("KeyVault_2.2.1_aarch64.pkg").unwrap(),
            "KeyVault_2.2.1_aarch64.pkg"
        );
        assert!(sanitize_installer_filename("../evil.exe").is_err());
        assert!(sanitize_installer_filename("dir/evil.exe").is_err());
        assert!(sanitize_installer_filename("script.sh").is_err());
        assert!(sanitize_installer_filename("bad;name.exe").is_err());
    }

    #[test]
    fn parses_sha256sums_and_hashes_file() {
        let dir = std::env::temp_dir().join(format!("keyvault_sha_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("KeyVault_2.2.2_x64-setup.exe");
        let mut f = File::create(&file_path).unwrap();
        f.write_all(b"keyvault-installer-payload").unwrap();

        let actual_sha = compute_file_sha256(&file_path).unwrap();
        let sums = format!(
            "0000000000000000000000000000000000000000000000000000000000000000  other.zip\n{actual_sha}  dist-release/KeyVault_2.2.2_x64-setup.exe\n"
        );

        let matched = parse_sha256sums_for_file(&sums, "KeyVault_2.2.2_x64-setup.exe").unwrap();
        assert_eq!(matched, actual_sha);
        assert!(parse_sha256sums_for_file(&sums, "missing.pkg").is_none());
    }

    #[test]
    fn parses_macos_scutil_proxy_output() {
        let output = r#"
<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7891
  HTTPSProxy : 127.0.0.1
}
"#;
        assert_eq!(
            parse_macos_scutil_proxy(output).as_deref(),
            Some("http://127.0.0.1:7891")
        );

        let disabled = "HTTPEnable : 0\nHTTPSEnable : 0\n";
        assert!(parse_macos_scutil_proxy(disabled).is_none());
    }

    #[test]
    fn old_app_local_config_deserializes_with_default_update_settings() {
        let old_json = r#"{
            "activeVaultId": null,
            "knownVaults": [],
            "autoLockMinutes": 15,
            "clipboardClearSeconds": 30,
            "minimizeToTray": true,
            "allowedExtensionIds": ["lkkanaepajcemhmephaladphkjpdblle"]
        }"#;
        let cfg: AppLocalConfig = serde_json::from_str(old_json).unwrap();
        assert!(cfg.auto_check_updates);
        assert!(cfg.skipped_update_version.is_none());
    }
}
