#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use keyvault_core::{
    compute_file_sha256, decode_totp_qr_base64, decode_totp_qr_file, derive_site_password,
    extract_hostname_or_raw, list_legacy_users, migrate_legacy_vault_db,
    parse_github_release_json, parse_key_len, parse_sha256sums_for_file, platform_display_label,
    register_chrome_and_edge_host, sanitize_installer_filename, validate_update_download_url,
    AppLocalConfig, DecodedTotpQr, DeriveParams, DownloadedUpdateInfo, HistoryEntry, ItemMeta,
    KeyVaultError, KnownVaultEntry, LegacyUserEntry, MigrationReport, OsKeyringStore, SecretStore,
    TotpCode, TotpUpdate, UpdateCheckResult, VaultItemSummary, VaultSession,
    GITHUB_LATEST_RELEASE_API, GITHUB_RELEASES_PAGE_URL,
};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State, WindowEvent,
};
use tauri_plugin_clipboard_manager::ClipboardExt;
use tauri_plugin_shell::ShellExt;
use url::Url;
use zeroize::Zeroizing;

struct DesktopState {
    config_path: PathBuf,
    config: AppLocalConfig,
    session: Option<VaultSession>,
    last_activity: Instant,
    last_copied_secret: Option<Zeroizing<String>>,
}

#[derive(Default)]
struct QuitFlag(AtomicBool);

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AppRuntimeInfo {
    version: String,
    os: String,
    arch: String,
    platform_label: String,
    releases_url: String,
    latest_release_api_url: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BootstrapPayload {
    stage: String, // "onboarding" | "unlock" | "main"
    active_vault: Option<KnownVaultEntry>,
    known_vaults: Vec<KnownVaultEntry>,
    unlocked: bool,
    config: AppLocalConfig,
    notice: Option<String>,
}

impl DesktopState {
    fn new() -> Self {
        let config_path = AppLocalConfig::default_config_path();
        let config = AppLocalConfig::load_from(&config_path).unwrap_or_default();
        Self {
            config_path,
            config,
            session: None,
            last_activity: Instant::now(),
            last_copied_secret: None,
        }
    }

    fn touch(&mut self) {
        self.last_activity = Instant::now();
    }

    fn persist_config(&self) -> Result<(), String> {
        self.config
            .save_to(&self.config_path)
            .map_err(|e| e.to_string())
    }

    fn build_bootstrap(&mut self, notice: Option<String>) -> BootstrapPayload {
        if self.session.is_none() {
            if let Some(active) = self.config.active_vault().cloned() {
                let p = PathBuf::from(&active.path);
                if p.exists() {
                    if let Ok(Some(secret)) = OsKeyringStore.load_vault_secret(&active.vault_id) {
                        if let Ok(sess) = VaultSession::open_with_vault_secret(&p, &secret) {
                            self.session = Some(sess);
                        }
                    }
                }
            }
        }

        let (stage, unlocked) = match &self.session {
            Some(s) if s.is_master_unlocked() => ("main".to_string(), true),
            Some(_) => ("unlock".to_string(), false),
            None => ("onboarding".to_string(), false),
        };

        BootstrapPayload {
            stage,
            active_vault: self.config.active_vault().cloned(),
            known_vaults: self.config.known_vaults.clone(),
            unlocked,
            config: self.config.clone(),
            notice,
        }
    }
}

fn map_err(e: KeyVaultError) -> String {
    e.to_string()
}

#[tauri::command]
fn app_bootstrap(state: State<'_, Arc<Mutex<DesktopState>>>) -> Result<BootstrapPayload, String> {
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.touch();
    Ok(guard.build_bootstrap(None))
}

#[tauri::command]
fn create_new_vault(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    vault_path: String,
    name: String,
    vault_secret: String,
    master_password: String,
) -> Result<BootstrapPayload, String> {
    let vault_secret = Zeroizing::new(vault_secret);
    let master_password = Zeroizing::new(master_password);

    let p = PathBuf::from(&vault_path);
    let session = VaultSession::create_new(&p, &vault_secret, &master_password).map_err(map_err)?;
    let vault_id = session.vault_id().to_string();

    OsKeyringStore
        .save_vault_secret(&vault_id, &vault_secret)
        .map_err(map_err)?;

    let display_name = if name.trim().is_empty() {
        p.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("个人保险库")
            .to_string()
    } else {
        name.trim().to_string()
    };

    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.config.upsert_vault(vault_id, display_name, vault_path);
    guard.persist_config()?;
    guard.session = Some(session);
    guard.touch();

    Ok(guard.build_bootstrap(Some("新保险库已创建，密钥已安全托管至本机系统密钥环".to_string())))
}

#[tauri::command]
fn bind_existing_vault(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    vault_path: String,
    name: Option<String>,
    vault_secret: Option<String>,
) -> Result<BootstrapPayload, String> {
    let p = PathBuf::from(&vault_path);
    let vault_id = VaultSession::peek_vault_id(&p).map_err(map_err)?;

    let resolved_secret: Zeroizing<String> = match vault_secret.filter(|s| !s.trim().is_empty()) {
        Some(s) => Zeroizing::new(s),
        None => OsKeyringStore
            .load_vault_secret(&vault_id)
            .map_err(map_err)?
            .ok_or_else(|| {
                "本机系统密钥环尚未绑定该保险库，请输入一次该库的「保险库密钥（配置文件密码）」"
                    .to_string()
            })?,
    };

    let session = VaultSession::open_with_vault_secret(&p, &resolved_secret).map_err(map_err)?;
    OsKeyringStore
        .save_vault_secret(&vault_id, &resolved_secret)
        .map_err(map_err)?;

    let display_name = name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            p.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("已绑定保险库")
                .to_string()
        });

    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.config.upsert_vault(vault_id, display_name, vault_path);
    guard.persist_config()?;
    guard.session = Some(session);
    guard.touch();

    Ok(guard.build_bootstrap(Some("保险库已绑定，请输入主密码解锁".to_string())))
}

#[tauri::command]
fn switch_known_vault(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    vault_id: String,
) -> Result<BootstrapPayload, String> {
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    let entry = guard
        .config
        .known_vaults
        .iter()
        .find(|v| v.vault_id == vault_id)
        .cloned()
        .ok_or_else(|| "未找到对应的已知保险库".to_string())?;

    if let Some(prev) = guard.session.as_mut() {
        prev.lock_master();
    }
    guard.session = None;
    guard.config.active_vault_id = Some(entry.vault_id);
    guard.persist_config()?;
    guard.touch();

    Ok(guard.build_bootstrap(None))
}

#[tauri::command]
fn scan_legacy_users(users_db_path: String) -> Result<Vec<LegacyUserEntry>, String> {
    list_legacy_users(Path::new(&users_db_path)).map_err(map_err)
}

#[tauri::command]
fn migrate_legacy_db(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    legacy_path: String,
    username: Option<String>,
    legacy_config_password: String,
    master_password: String,
    target_vault_path: String,
    vault_name: Option<String>,
) -> Result<(BootstrapPayload, MigrationReport), String> {
    let legacy_cfg_pwd = Zeroizing::new(legacy_config_password);
    let master_pwd = Zeroizing::new(master_password);

    let (session, report) = migrate_legacy_vault_db(
        Path::new(&legacy_path),
        username.as_deref(),
        &legacy_cfg_pwd,
        &master_pwd,
        Path::new(&target_vault_path),
    )
    .map_err(map_err)?;

    let vault_id = session.vault_id().to_string();
    OsKeyringStore
        .save_vault_secret(&vault_id, &legacy_cfg_pwd)
        .map_err(map_err)?;

    let display_name = vault_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{} 的保险库", report.legacy_username));

    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard
        .config
        .upsert_vault(vault_id, display_name, target_vault_path);
    guard.persist_config()?;
    guard.session = Some(session);
    guard.touch();

    let boot = guard.build_bootstrap(Some(format!(
        "旧库迁移完成：共平滑导入 {} 条记录，原旧文件完好保留",
        report.migrated_count
    )));
    Ok((boot, report))
}

#[tauri::command]
fn unlock_vault(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    master_password: String,
) -> Result<BootstrapPayload, String> {
    let master_pwd = Zeroizing::new(master_password);
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    let sess = guard
        .session
        .as_mut()
        .ok_or_else(|| "尚未加载保险库文件".to_string())?;
    sess.unlock_master(&master_pwd).map_err(map_err)?;
    guard.touch();
    Ok(guard.build_bootstrap(None))
}

#[tauri::command]
fn lock_vault(state: State<'_, Arc<Mutex<DesktopState>>>) -> Result<BootstrapPayload, String> {
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    if let Some(sess) = guard.session.as_mut() {
        sess.lock_master();
    }
    Ok(guard.build_bootstrap(Some("已锁定并物理清零内存中的主密码".to_string())))
}

#[tauri::command]
fn change_master_password(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    current_master_password: String,
    new_master_password: String,
) -> Result<BootstrapPayload, String> {
    let cur = Zeroizing::new(current_master_password);
    let next = Zeroizing::new(new_master_password);
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    let sess = guard
        .session
        .as_mut()
        .ok_or_else(|| "尚未加载保险库文件".to_string())?;
    let reencrypted = sess.change_master_password(&cur, &next).map_err(map_err)?;
    guard.touch();
    let msg = if reencrypted > 0 {
        format!("主密码修改成功！已自动为您重新加密 {reencrypted} 条自定义固定密码 / 两步验证（2FA）记录")
    } else {
        "主密码修改成功！所有派生记录已切换为按新主密码实时计算".to_string()
    };
    Ok(guard.build_bootstrap(Some(msg)))
}

#[tauri::command]
fn reset_master_password(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    vault_secret: String,
    new_master_password: String,
) -> Result<BootstrapPayload, String> {
    let v_sec = Zeroizing::new(vault_secret);
    let next = Zeroizing::new(new_master_password);
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    let sess = guard
        .session
        .as_mut()
        .ok_or_else(|| "尚未加载保险库文件".to_string())?;
    let cleared = sess
        .reset_master_password_with_vault_secret(&v_sec, &next)
        .map_err(map_err)?;
    guard.touch();
    let msg = if cleared > 0 {
        format!("主密码已重置并解锁（另有 {cleared} 条含固定密码或 2FA 密钥的记录因缺少原主密码已清空相关密文，请重新设置）")
    } else {
        "主密码校验指纹已重置并成功解锁！所有 KeyMaster 派生记录均无损保留".to_string()
    };
    Ok(guard.build_bootstrap(Some(msg)))
}

#[tauri::command]
fn list_vault_items(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    include_deleted: bool,
) -> Result<Vec<VaultItemSummary>, String> {
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.touch();
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| "尚未加载保险库".to_string())?;
    sess.list_items(include_deleted).map_err(map_err)
}

#[tauri::command]
fn parse_rule_code(code: String) -> serde_json::Value {
    serde_json::to_value(parse_key_len(&code)).unwrap_or_default()
}

#[tauri::command]
fn extract_seed_hostname(web_addr: String) -> String {
    extract_hostname_or_raw(&web_addr)
}

#[tauri::command]
fn add_alias_to_item(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    id: String,
    alias_addr: String,
) -> Result<VaultItemSummary, String> {
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.touch();
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| "尚未加载保险库".to_string())?;
    sess.add_item_alias(&id, &alias_addr, "desktop")
        .map_err(map_err)
}

#[tauri::command]
fn reveal_item_password(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    id: String,
) -> Result<String, String> {
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.touch();
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| "尚未加载保险库".to_string())?;
    let pwd = sess.resolve_item_password(&id).map_err(map_err)?;
    Ok((*pwd).clone())
}

#[tauri::command]
fn preview_derived_password(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    id: String,
    web_addr: String,
    login_name: String,
    password_length: String,
    allow_spec: String,
    key_type: String,
    update_time: u32,
) -> Result<String, String> {
    // 若传入临时编辑参数，先更新或基于已解锁状态计算；对于保存后的条目可直接调用 reveal_item_password
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.touch();
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| "尚未加载保险库".to_string())?;
    if !id.is_empty() {
        if let Ok(existing) = sess.get_item(&id) {
            if existing.meta.web_addr == web_addr
                && existing.meta.login_name == login_name
                && existing.meta.password_length == password_length
                && existing.meta.allow_spec == allow_spec
                && existing.meta.key_type == key_type
                && existing.meta.update_time == update_time
            {
                let pwd = sess.resolve_item_password(&id).map_err(map_err)?;
                return Ok((*pwd).clone());
            }
        }
    }
    let _ = DeriveParams {
        web_addr: &web_addr,
        login_name: &login_name,
        password_length: &password_length,
        allow_spec: &allow_spec,
        key_type: &key_type,
        update_time,
    };
    let pwd = sess.resolve_item_password(&id).map_err(map_err)?;
    Ok((*pwd).clone())
}

fn resolve_totp_update(totp_secret: Option<String>, clear_totp: Option<bool>) -> TotpUpdate {
    if clear_totp.unwrap_or(false) {
        return TotpUpdate::Clear;
    }
    match totp_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => TotpUpdate::Set(raw.to_string()),
        None => TotpUpdate::Keep,
    }
}

fn write_secret_to_clipboard_with_auto_clear(
    app: &AppHandle,
    state: &State<'_, Arc<Mutex<DesktopState>>>,
    secret: Zeroizing<String>,
    clear_secs: u32,
) -> Result<(), String> {
    app.clipboard()
        .write_text((*secret).clone())
        .map_err(|e| format!("写入剪贴板失败: {e}"))?;

    if clear_secs > 0 {
        let app_clone = app.clone();
        let state_arc = state.inner().clone();
        let expected = secret;
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(u64::from(clear_secs)));
            if let Ok(current_clip) = app_clone.clipboard().read_text() {
                if current_clip == *expected {
                    let _ = app_clone.clipboard().clear();
                    let _ = app_clone.clipboard().write_text(String::new());
                    let _ = app_clone.emit("vault://clipboard-cleared", ());
                }
            }
            if let Ok(mut guard) = state_arc.lock() {
                if guard
                    .last_copied_secret
                    .as_ref()
                    .is_some_and(|s| **s == *expected)
                {
                    guard.last_copied_secret = None;
                }
            }
        });
    }

    Ok(())
}

#[tauri::command]
fn get_item_totp(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    id: String,
) -> Result<TotpCode, String> {
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.touch();
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| "尚未加载保险库".to_string())?;
    sess.generate_item_totp(&id).map_err(map_err)
}

#[tauri::command]
fn decode_totp_qr_from_path(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    file_path: String,
) -> Result<DecodedTotpQr, String> {
    if let Ok(mut guard) = state.lock() {
        guard.touch();
    }
    decode_totp_qr_file(Path::new(&file_path)).map_err(map_err)
}

#[tauri::command]
fn decode_totp_qr_from_base64(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    image_base64: String,
) -> Result<DecodedTotpQr, String> {
    if let Ok(mut guard) = state.lock() {
        guard.touch();
    }
    let clean_b64 = Zeroizing::new(image_base64);
    decode_totp_qr_base64(&clean_b64).map_err(map_err)
}

#[tauri::command]
fn copy_item_totp(
    app: AppHandle,
    state: State<'_, Arc<Mutex<DesktopState>>>,
    id: String,
) -> Result<u32, String> {
    let (code_secret, clear_secs) = {
        let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
        guard.touch();
        let secs = guard.config.clipboard_clear_seconds;
        let sess = guard
            .session
            .as_ref()
            .ok_or_else(|| "尚未加载保险库".to_string())?;
        let totp = sess.generate_item_totp(&id).map_err(map_err)?;
        let secret = Zeroizing::new(totp.code);
        guard.last_copied_secret = Some(secret.clone());
        (secret, secs)
    };

    write_secret_to_clipboard_with_auto_clear(&app, &state, code_secret, clear_secs)?;
    Ok(clear_secs)
}

#[tauri::command]
fn copy_item_password(
    app: AppHandle,
    state: State<'_, Arc<Mutex<DesktopState>>>,
    id: String,
) -> Result<u32, String> {
    let (pwd, clear_secs) = {
        let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
        guard.touch();
        let secs = guard.config.clipboard_clear_seconds;
        let sess = guard
            .session
            .as_ref()
            .ok_or_else(|| "尚未加载保险库".to_string())?;
        let resolved = sess.resolve_item_password(&id).map_err(map_err)?;
        guard.last_copied_secret = Some(resolved.clone());
        (resolved, secs)
    };

    write_secret_to_clipboard_with_auto_clear(&app, &state, pwd, clear_secs)?;
    Ok(clear_secs)
}

#[tauri::command]
fn copy_plain_text(app: AppHandle, text: String) -> Result<(), String> {
    app.clipboard()
        .write_text(text)
        .map_err(|e| format!("复制失败: {e}"))
}

#[tauri::command]
fn clear_clipboard_now(
    app: AppHandle,
    state: State<'_, Arc<Mutex<DesktopState>>>,
) -> Result<(), String> {
    let _ = app.clipboard().clear();
    app.clipboard()
        .write_text(String::new())
        .map_err(|e| format!("清空剪贴板失败: {e}"))?;
    if let Ok(mut guard) = state.lock() {
        guard.last_copied_secret = None;
    }
    Ok(())
}

#[tauri::command]
fn save_derived_item(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    id: Option<String>,
    meta: ItemMeta,
    totp_secret: Option<String>,
    clear_totp: Option<bool>,
) -> Result<VaultItemSummary, String> {
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.touch();
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| "尚未加载保险库".to_string())?;
    let clean_id = id.filter(|s| !s.trim().is_empty());
    let totp_update = resolve_totp_update(totp_secret, clear_totp);
    sess.save_derived_item_with_totp(clean_id.as_deref(), meta, totp_update, "desktop")
        .map_err(map_err)
}

#[tauri::command]
fn save_custom_item(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    id: Option<String>,
    meta: ItemMeta,
    custom_password: Option<String>,
    totp_secret: Option<String>,
    clear_totp: Option<bool>,
) -> Result<VaultItemSummary, String> {
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.touch();
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| "尚未加载保险库".to_string())?;

    let clean_id = id.filter(|s| !s.trim().is_empty());
    let zero_pwd = custom_password
        .filter(|p| !p.is_empty())
        .map(Zeroizing::new);
    let totp_update = resolve_totp_update(totp_secret, clear_totp);
    sess.save_custom_item_with_totp(
        clean_id.as_deref(),
        meta,
        zero_pwd.as_deref().map(String::as_str),
        totp_update,
        "desktop",
    )
    .map_err(map_err)
}

#[tauri::command]
fn rotate_item(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    id: String,
) -> Result<VaultItemSummary, String> {
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.touch();
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| "尚未加载保险库".to_string())?;
    sess.rotate_item_generation(&id, "desktop").map_err(map_err)
}

#[tauri::command]
fn delete_item(state: State<'_, Arc<Mutex<DesktopState>>>, id: String) -> Result<(), String> {
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.touch();
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| "尚未加载保险库".to_string())?;
    sess.soft_delete_item(&id, "desktop").map_err(map_err)
}

#[tauri::command]
fn restore_item(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    id: String,
) -> Result<VaultItemSummary, String> {
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.touch();
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| "尚未加载保险库".to_string())?;
    sess.restore_deleted_item(&id, "desktop").map_err(map_err)
}

#[tauri::command]
fn get_history(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    item_id: Option<String>,
    limit: usize,
) -> Result<Vec<HistoryEntry>, String> {
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.touch();
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| "尚未加载保险库".to_string())?;
    sess.list_history(item_id.as_deref(), limit)
        .map_err(map_err)
}

#[tauri::command]
fn rollback_history(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    history_id: String,
) -> Result<VaultItemSummary, String> {
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.touch();
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| "尚未加载保险库".to_string())?;
    sess.rollback_to_history(&history_id, "desktop")
        .map_err(map_err)
}

#[tauri::command]
fn import_json_file(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    file_path: String,
) -> Result<usize, String> {
    let text = std::fs::read_to_string(&file_path).map_err(|e| format!("读取文件失败: {e}"))?;
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.touch();
    let sess = guard
        .session
        .as_ref()
        .ok_or_else(|| "尚未加载保险库".to_string())?;
    sess.import_legacy_json(&text, "desktop_import")
        .map_err(map_err)
}

#[tauri::command]
fn export_json_file(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    file_path: String,
) -> Result<usize, String> {
    let (json_text, count) = {
        let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
        guard.touch();
        let sess = guard
            .session
            .as_ref()
            .ok_or_else(|| "尚未加载保险库".to_string())?;
        let items = sess.list_items(false).map_err(map_err)?;
        let exported = sess.export_legacy_json().map_err(map_err)?;
        (exported, items.len())
    };
    std::fs::write(&file_path, json_text).map_err(|e| format!("导出写入失败: {e}"))?;
    Ok(count)
}

#[tauri::command]
fn update_settings(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    auto_lock_minutes: u32,
    clipboard_clear_seconds: u32,
    minimize_to_tray: bool,
    allowed_extension_ids: Vec<String>,
    auto_check_updates: Option<bool>,
) -> Result<AppLocalConfig, String> {
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.config.auto_lock_minutes = auto_lock_minutes;
    guard.config.clipboard_clear_seconds = clipboard_clear_seconds;
    guard.config.minimize_to_tray = minimize_to_tray;
    if !allowed_extension_ids.is_empty() {
        guard.config.allowed_extension_ids = allowed_extension_ids;
    }
    if let Some(auto_check) = auto_check_updates {
        guard.config.auto_check_updates = auto_check;
    }
    guard.persist_config()?;
    Ok(guard.config.clone())
}

#[tauri::command]
fn get_app_runtime_info() -> AppRuntimeInfo {
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();
    AppRuntimeInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        platform_label: platform_display_label(&os, &arch),
        os,
        arch,
        releases_url: GITHUB_RELEASES_PAGE_URL.to_string(),
        latest_release_api_url: GITHUB_LATEST_RELEASE_API.to_string(),
    }
}

#[tauri::command]
fn parse_release_update(raw_json: String) -> Result<UpdateCheckResult, String> {
    parse_github_release_json(
        &raw_json,
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
    )
    .map_err(map_err)
}

#[tauri::command]
async fn check_for_updates_native() -> Result<UpdateCheckResult, String> {
    let raw_json = tauri::async_runtime::spawn_blocking(|| {
        fetch_text_via_system(GITHUB_LATEST_RELEASE_API, true)
    })
    .await
    .map_err(|e| format!("后台更新检查任务异常: {e}"))??;

    parse_github_release_json(
        &raw_json,
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
    )
    .map_err(map_err)
}

#[tauri::command]
fn skip_update_version(
    state: State<'_, Arc<Mutex<DesktopState>>>,
    version: Option<String>,
) -> Result<AppLocalConfig, String> {
    let mut guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
    guard.config.skipped_update_version = version
        .map(|s| s.trim().trim_start_matches(['v', 'V']).to_string())
        .filter(|s| !s.is_empty());
    guard.persist_config()?;
    Ok(guard.config.clone())
}

#[tauri::command]
async fn download_and_launch_update(
    app: AppHandle,
    state: State<'_, Arc<Mutex<DesktopState>>>,
    download_url: String,
    asset_name: String,
    checksum_url: Option<String>,
) -> Result<DownloadedUpdateInfo, String> {
    validate_update_download_url(&download_url).map_err(map_err)?;
    let safe_name = sanitize_installer_filename(&asset_name).map_err(map_err)?;
    let clean_checksum_url = match checksum_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(url) => {
            validate_update_download_url(url).map_err(map_err)?;
            Some(url.to_string())
        }
        None => None,
    };

    let download_dir = resolve_update_download_dir();
    std::fs::create_dir_all(&download_dir)
        .map_err(|e| format!("创建更新下载目录失败: {e}"))?;

    let final_path = download_dir.join(&safe_name);
    let part_path = download_dir.join(format!("{safe_name}.part"));

    let url_clone = download_url.clone();
    let safe_name_clone = safe_name.clone();
    let part_clone = part_path.clone();
    let final_clone = final_path.clone();

    let (bytes_written, sha256, checksum_verified) =
        tauri::async_runtime::spawn_blocking(move || -> Result<(u64, String, bool), String> {
            download_file_via_system(&url_clone, &part_clone)?;
            let meta = std::fs::metadata(&part_clone)
                .map_err(|e| format!("读取已下载安装包大小失败: {e}"))?;
            if meta.len() < 102_400 {
                return Err(format!(
                    "下载的安装包体积异常（仅 {} 字节），请改用浏览器从 Release 页面下载",
                    meta.len()
                ));
            }

            let actual_sha = compute_file_sha256(&part_clone).map_err(map_err)?;
            let mut verified = false;
            if let Some(sums_url) = clean_checksum_url {
                if let Ok(sums_text) = fetch_text_via_system(&sums_url, false) {
                    if let Some(expected_sha) =
                        parse_sha256sums_for_file(&sums_text, &safe_name_clone)
                    {
                        if expected_sha != actual_sha {
                            return Err(format!(
                                "安装包 SHA-256 校验未通过（预期 {expected_sha}，实际 {actual_sha}），已阻止启动安装程序"
                            ));
                        }
                        verified = true;
                    }
                }
            }

            if std::fs::rename(&part_clone, &final_clone).is_err() {
                std::fs::copy(&part_clone, &final_clone)
                    .map_err(|e| format!("保存安装包到目标位置失败: {e}"))?;
                let _ = std::fs::remove_file(&part_clone);
            }

            Ok((meta.len(), actual_sha, verified))
        })
        .await
        .map_err(|e| format!("后台下载任务异常: {e}"))??;

    // 拉起安装程序前清零内存中可能已解锁的主密码
    if let Ok(mut guard) = state.lock() {
        if let Some(sess) = guard.session.as_mut() {
            sess.lock_master();
        }
    }

    let final_path_str = final_path.to_string_lossy().to_string();
    let is_linux_or_archive = cfg!(target_os = "linux")
        || safe_name.to_ascii_lowercase().ends_with(".zip")
        || safe_name.to_ascii_lowercase().ends_with(".tar.gz");

    let (launched, message) = if is_linux_or_archive {
        let open_target = final_path
            .parent()
            .unwrap_or(&download_dir)
            .to_string_lossy()
            .to_string();
        #[allow(deprecated)]
        let _ = app.shell().open(&open_target, None);
        let hint = if safe_name.to_ascii_lowercase().ends_with(".deb") {
            format!("安装包已下载至 {final_path_str}，请在终端执行 sudo apt install \"{final_path_str}\" 完成升级。")
        } else {
            format!("更新包已下载至 {final_path_str}，已为您打开所在目录，请解压替换。")
        };
        (false, hint)
    } else {
        #[allow(deprecated)]
        app.shell()
            .open(&final_path_str, None)
            .map_err(|e| format!("安装包已下载至 {final_path_str}，但自动拉起安装向导失败: {e}"))?;
        let hint = if cfg!(target_os = "macos") {
            format!("安装包已下载至 {final_path_str} 并已启动 macOS 安装向导，请按向导完成升级。")
        } else {
            format!("安装包已下载至 {final_path_str} 并已启动安装向导，请按提示完成更新。")
        };
        (true, hint)
    };

    Ok(DownloadedUpdateInfo {
        file_path: final_path_str,
        file_name: safe_name,
        bytes_written,
        sha256,
        checksum_verified,
        launched,
        message,
    })
}

#[tauri::command]
fn bind_browser_extensions(
    state: State<'_, Arc<Mutex<DesktopState>>>,
) -> Result<Vec<String>, String> {
    let (manifest_dir, ext_ids) = {
        let guard = state.lock().map_err(|_| "状态锁异常".to_string())?;
        let dir = guard
            .config_path
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        (dir, guard.config.allowed_extension_ids.clone())
    };

    let host_exe = locate_nm_host_binary().ok_or_else(|| {
        "未在当前程序目录找到 keyvault-nm-host 可执行文件，请确认安装包完整或已编译 keyvault-nm-host"
            .to_string()
    })?;

    let paths =
        register_chrome_and_edge_host(&host_exe, &manifest_dir, &ext_ids).map_err(map_err)?;
    Ok(paths.into_iter().map(|p| p.display().to_string()).collect())
}

#[tauri::command]
fn open_external_url(app: AppHandle, web_addr: String) -> Result<(), String> {
    let trimmed = web_addr.trim();
    if trimmed.is_empty() {
        return Err("网址为空".to_string());
    }
    let candidate = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };

    let parsed = Url::parse(&candidate).map_err(|e| format!("网址格式不合法: {e}"))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("安全拦截：仅允许打开 http:// 或 https:// 协议的网页".to_string());
    }

    #[allow(deprecated)]
    app.shell()
        .open(parsed.as_str(), None)
        .map_err(|e| format!("打开浏览器失败: {e}"))
}

fn resolve_update_download_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let p = PathBuf::from(profile).join("Downloads");
            if p.exists() {
                return p;
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(home) = std::env::var("HOME") {
            let p = PathBuf::from(home).join("Downloads");
            if p.exists() {
                return p;
            }
        }
    }
    std::env::temp_dir().join("KeyVaultUpdates")
}

#[cfg(target_os = "windows")]
fn configure_hidden_window(cmd: &mut std::process::Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(target_os = "macos")]
fn detect_macos_proxy_arg() -> Option<String> {
    let has_env_proxy = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
        .iter()
        .any(|k| std::env::var(k).is_ok_and(|v| !v.trim().is_empty()));
    if has_env_proxy {
        return None;
    }
    let out = std::process::Command::new("/usr/sbin/scutil")
        .arg("--proxy")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    keyvault_core::parse_macos_scutil_proxy(&String::from_utf8_lossy(&out.stdout))
}

fn fetch_text_via_system(url: &str, github_api_headers: bool) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        let script = if github_api_headers {
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; $resp = Invoke-WebRequest -Uri $env:KV_UPDATE_URL -Headers @{ Accept='application/vnd.github+json'; 'User-Agent'='KeyVault-Desktop' } -UseBasicParsing -TimeoutSec 20; [Console]::Out.Write($resp.Content)"
        } else {
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; $resp = Invoke-WebRequest -Uri $env:KV_UPDATE_URL -Headers @{ 'User-Agent'='KeyVault-Desktop' } -UseBasicParsing -TimeoutSec 20; [Console]::Out.Write($resp.Content)"
        };
        let mut cmd = std::process::Command::new("powershell.exe");
        configure_hidden_window(&mut cmd);
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("KV_UPDATE_URL", url);
        if let Ok(out) = cmd.output() {
            if out.status.success() {
                return String::from_utf8(out.stdout)
                    .map_err(|e| format!("响应 UTF-8 解码失败: {e}"));
            }
        }

        let mut curl_cmd = std::process::Command::new("curl.exe");
        configure_hidden_window(&mut curl_cmd);
        curl_cmd.args([
            "-fsSL",
            "--connect-timeout",
            "15",
            "--max-time",
            "30",
            "-A",
            "KeyVault-Desktop",
        ]);
        if github_api_headers {
            curl_cmd.args(["-H", "Accept: application/vnd.github+json"]);
        }
        curl_cmd.arg(url);
        let out = curl_cmd
            .output()
            .map_err(|e| format!("网络请求执行失败: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("检查更新失败: {err}"));
        }
        return String::from_utf8(out.stdout).map_err(|e| format!("响应 UTF-8 解码失败: {e}"));
    }

    #[cfg(not(target_os = "windows"))]
    {
        let curl_bin = if cfg!(target_os = "macos") {
            "/usr/bin/curl"
        } else {
            "curl"
        };
        let mut cmd = std::process::Command::new(curl_bin);
        cmd.args([
            "-fsSL",
            "--connect-timeout",
            "15",
            "--max-time",
            "30",
            "-A",
            "KeyVault-Desktop",
        ]);
        if github_api_headers {
            cmd.args(["-H", "Accept: application/vnd.github+json"]);
        }
        #[cfg(target_os = "macos")]
        if let Some(proxy) = detect_macos_proxy_arg() {
            cmd.args(["--proxy", &proxy]);
        }
        cmd.arg(url);

        if let Ok(out) = cmd.output() {
            if out.status.success() {
                return String::from_utf8(out.stdout)
                    .map_err(|e| format!("响应 UTF-8 解码失败: {e}"));
            }
            #[cfg(target_os = "macos")]
            {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!("请求 GitHub 失败: {err}"));
            }
        }

        #[cfg(target_os = "linux")]
        {
            let out = std::process::Command::new("wget")
                .args(["-qO-", "--timeout=20", "--user-agent=KeyVault-Desktop", url])
                .output()
                .map_err(|e| format!("未找到可用的 curl/wget 请求工具: {e}"))?;
            if out.status.success() {
                return String::from_utf8(out.stdout)
                    .map_err(|e| format!("响应 UTF-8 解码失败: {e}"));
            }
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("请求 GitHub 失败: {err}"));
        }

        #[cfg(not(target_os = "linux"))]
        Err("请求 GitHub 更新信息失败，请检查网络或代理设置".to_string())
    }
}

fn download_file_via_system(url: &str, dest_path: &Path) -> Result<(), String> {
    let dest_str = dest_path.to_string_lossy().to_string();

    #[cfg(target_os = "windows")]
    {
        let script = "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; $ProgressPreference = 'SilentlyContinue'; Invoke-WebRequest -Uri $env:KV_UPDATE_URL -OutFile $env:KV_UPDATE_OUT -Headers @{ 'User-Agent'='KeyVault-Desktop' } -UseBasicParsing -TimeoutSec 600";
        let mut cmd = std::process::Command::new("powershell.exe");
        configure_hidden_window(&mut cmd);
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("KV_UPDATE_URL", url)
            .env("KV_UPDATE_OUT", &dest_str);
        if let Ok(out) = cmd.output() {
            if out.status.success() && dest_path.exists() {
                return Ok(());
            }
        }

        let mut curl_cmd = std::process::Command::new("curl.exe");
        configure_hidden_window(&mut curl_cmd);
        curl_cmd.args([
            "-fSL",
            "--connect-timeout",
            "15",
            "--max-time",
            "600",
            "-A",
            "KeyVault-Desktop",
            "-o",
            &dest_str,
            url,
        ]);
        let out = curl_cmd
            .output()
            .map_err(|e| format!("下载更新安装包失败: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("下载更新安装包失败: {err}"));
        }
        return Ok(());
    }

    #[cfg(not(target_os = "windows"))]
    {
        let curl_bin = if cfg!(target_os = "macos") {
            "/usr/bin/curl"
        } else {
            "curl"
        };
        let mut cmd = std::process::Command::new(curl_bin);
        cmd.args([
            "-fSL",
            "--connect-timeout",
            "15",
            "--max-time",
            "600",
            "-A",
            "KeyVault-Desktop",
            "-o",
            &dest_str,
        ]);
        #[cfg(target_os = "macos")]
        if let Some(proxy) = detect_macos_proxy_arg() {
            cmd.args(["--proxy", &proxy]);
        }
        cmd.arg(url);

        if let Ok(out) = cmd.output() {
            if out.status.success() && dest_path.exists() {
                return Ok(());
            }
            #[cfg(target_os = "macos")]
            {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!("下载更新安装包失败: {err}"));
            }
        }

        #[cfg(target_os = "linux")]
        {
            let out = std::process::Command::new("wget")
                .args([
                    "-q",
                    "--timeout=30",
                    "--user-agent=KeyVault-Desktop",
                    "-O",
                    &dest_str,
                    url,
                ])
                .output()
                .map_err(|e| format!("下载更新安装包失败: {e}"))?;
            if out.status.success() && dest_path.exists() {
                return Ok(());
            }
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("下载更新安装包失败: {err}"));
        }

        #[cfg(not(target_os = "linux"))]
        Err("下载更新安装包失败，请检查网络连接或使用浏览器手动下载".to_string())
    }
}

fn nm_host_candidate_paths(current_exe: &Path) -> Vec<PathBuf> {
    let bin_name = if cfg!(target_os = "windows") {
        "keyvault-nm-host.exe"
    } else {
        "keyvault-nm-host"
    };

    let mut candidates = Vec::new();
    if let Some(dir) = current_exe.parent() {
        candidates.push(dir.join(bin_name));

        #[cfg(target_os = "macos")]
        {
            // 兼容用户将 KeyVault.app 与 keyvault-nm-host 并排放在同一解压目录的场景
            if dir.file_name().and_then(|n| n.to_str()) == Some("MacOS") {
                if let Some(contents_dir) = dir.parent() {
                    if contents_dir.file_name().and_then(|n| n.to_str()) == Some("Contents") {
                        if let Some(app_bundle_dir) = contents_dir.parent() {
                            if let Some(outer_dir) = app_bundle_dir.parent() {
                                candidates.push(outer_dir.join(bin_name));
                            }
                        }
                    }
                }
            }
            candidates.push(PathBuf::from("/usr/local/bin").join(bin_name));
        }
    }
    candidates
}

fn locate_nm_host_binary() -> Option<PathBuf> {
    let cur = std::env::current_exe().ok()?;
    nm_host_candidate_paths(&cur)
        .into_iter()
        .find(|candidate| candidate.exists())
}

fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    }
}

fn main() {
    let shared_state = Arc::new(Mutex::new(DesktopState::new()));
    let state_for_timer = shared_state.clone();

    let _ = derive_site_password;

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_shell::init())
        .manage(shared_state)
        .manage(QuitFlag::default())
        .setup(move |app| {
            // 1. 构建系统托盘菜单
            let show_i = MenuItem::with_id(app, "show", "打开主界面", true, None::<&str>)?;
            let lock_i = MenuItem::with_id(app, "lock", "立即锁定保险库", true, None::<&str>)?;
            let clear_i = MenuItem::with_id(app, "clear_clip", "清空剪贴板", true, None::<&str>)?;
            let quit_i = MenuItem::with_id(app, "quit", "彻底退出 KeyVault", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_i, &lock_i, &clear_i, &quit_i])?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("KeyVault 2.0");
            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }

            tray_builder
                .on_menu_event(|app_handle, event| match event.id.as_ref() {
                    "show" => show_main_window(app_handle),
                    "lock" => {
                        if let Some(st) = app_handle.try_state::<Arc<Mutex<DesktopState>>>() {
                            if let Ok(mut guard) = st.lock() {
                                if let Some(s) = guard.session.as_mut() {
                                    s.lock_master();
                                }
                            }
                        }
                        let _ = app_handle.emit("vault://auto-locked", ());
                    }
                    "clear_clip" => {
                        let _ = app_handle.clipboard().clear();
                        let _ = app_handle.clipboard().write_text(String::new());
                        let _ = app_handle.emit("vault://clipboard-cleared", ());
                    }
                    "quit" => {
                        if let Some(st) = app_handle.try_state::<Arc<Mutex<DesktopState>>>() {
                            if let Ok(mut guard) = st.lock() {
                                if let Some(s) = guard.session.as_mut() {
                                    s.lock_master();
                                }
                            }
                        }
                        let _ = app_handle.clipboard().clear();
                        if let Some(qf) = app_handle.try_state::<QuitFlag>() {
                            qf.0.store(true, Ordering::SeqCst);
                        }
                        app_handle.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                })
                .build(app)?;

            // 2. 启动后台空闲自动锁屏巡检线程
            let app_handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(10));
                let mut locked_now = false;
                if let Ok(mut guard) = state_for_timer.lock() {
                    let mins = guard.config.auto_lock_minutes;
                    if mins > 0
                        && guard.last_activity.elapsed() > Duration::from_secs(u64::from(mins) * 60)
                    {
                        if let Some(sess) = guard.session.as_mut() {
                            if sess.is_master_unlocked() {
                                sess.lock_master();
                                locked_now = true;
                            }
                        }
                    }
                }
                if locked_now {
                    let _ = app_handle.emit("vault://auto-locked", ());
                }
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle();
                let quitting = app
                    .try_state::<QuitFlag>()
                    .is_some_and(|q| q.0.load(Ordering::SeqCst));
                if quitting {
                    return;
                }
                let minimize_to_tray = app
                    .try_state::<Arc<Mutex<DesktopState>>>()
                    .and_then(|st| st.lock().ok().map(|g| g.config.minimize_to_tray))
                    .unwrap_or(true);
                if minimize_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            app_bootstrap,
            create_new_vault,
            bind_existing_vault,
            switch_known_vault,
            scan_legacy_users,
            migrate_legacy_db,
            unlock_vault,
            lock_vault,
            change_master_password,
            reset_master_password,
            list_vault_items,
            parse_rule_code,
            extract_seed_hostname,
            add_alias_to_item,
            reveal_item_password,
            preview_derived_password,
            get_item_totp,
            decode_totp_qr_from_path,
            decode_totp_qr_from_base64,
            copy_item_totp,
            copy_item_password,
            copy_plain_text,
            clear_clipboard_now,
            save_derived_item,
            save_custom_item,
            rotate_item,
            delete_item,
            restore_item,
            get_history,
            rollback_history,
            import_json_file,
            export_json_file,
            update_settings,
            get_app_runtime_info,
            parse_release_update,
            check_for_updates_native,
            skip_update_version,
            download_and_launch_update,
            bind_browser_extensions,
            open_external_url,
        ])
        .run(tauri::generate_context!())
        .expect("error while running KeyVault 2.0 Tauri application");
}

#[cfg(test)]
mod tests {
    use super::nm_host_candidate_paths;
    use std::path::PathBuf;

    #[test]
    fn nm_host_candidate_paths_prioritizes_sibling_in_app_bundle() {
        let exe = PathBuf::from("/Applications/KeyVault.app/Contents/MacOS/keyvault-desktop");
        let candidates = nm_host_candidate_paths(&exe);
        assert!(!candidates.is_empty());

        let expected_name = if cfg!(target_os = "windows") {
            "keyvault-nm-host.exe"
        } else {
            "keyvault-nm-host"
        };
        assert_eq!(
            candidates[0],
            PathBuf::from("/Applications/KeyVault.app/Contents/MacOS").join(expected_name)
        );

        #[cfg(target_os = "macos")]
        {
            assert_eq!(
                candidates.get(1),
                Some(&PathBuf::from("/Applications/keyvault-nm-host"))
            );
            assert_eq!(
                candidates.get(2),
                Some(&PathBuf::from("/usr/local/bin/keyvault-nm-host"))
            );
        }
    }
}
