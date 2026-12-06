use crate::crypto::decrypt_legacy_cryptojs_aes;
use crate::error::{KeyVaultError, Result};
use crate::models::{parse_js_int_or_one, ItemMeta};
use crate::vault::VaultSession;
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyUserEntry {
    pub id: i64,
    pub username: String,
    pub db_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationReport {
    pub legacy_username: String,
    pub source_vault_file: String,
    pub target_vault_file: String,
    pub vault_id: String,
    pub migrated_count: usize,
}

/// 只读扫描旧版工作区 `users.db` 中的用户列表（不修改任何旧文件）。
pub fn list_legacy_users(legacy_users_db_path: &Path) -> Result<Vec<LegacyUserEntry>> {
    if !legacy_users_db_path.exists() {
        return Err(KeyVaultError::NotFound(format!(
            "未找到旧版 users.db: {}",
            legacy_users_db_path.display()
        )));
    }
    let conn = Connection::open_with_flags(
        legacy_users_db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;

    let mut stmt = conn.prepare("SELECT id, username, db_path FROM users ORDER BY id ASC")?;
    let rows = stmt.query_map([], |row| {
        Ok(LegacyUserEntry {
            id: row.get(0)?,
            username: row.get(1)?,
            db_path: row.get(2)?,
        })
    })?;

    let mut users = Vec::new();
    for r in rows {
        users.push(r?);
    }
    Ok(users)
}

/// 将旧版 `users.db + vaults/<username>.db`（或直接单个旧版 `<username>.db`）平滑只读迁移为新版单文件 `*.keyvault.db`。
/// - 旧版数据库全程以 `SQLITE_OPEN_READ_ONLY` 打开，原文件 100% 完好保留。
/// - 默认使用原 `legacy_config_password` 作为新保险库密钥，并写入 `master_password` 的防输错校验指纹。
pub fn migrate_legacy_vault_db(
    legacy_db_or_users_db: &Path,
    username_opt: Option<&str>,
    legacy_config_password: &str,
    master_password: &str,
    target_new_vault_path: &Path,
) -> Result<(VaultSession, MigrationReport)> {
    if target_new_vault_path.exists() {
        return Err(KeyVaultError::InvalidInput(format!(
            "目标新保险库文件已存在，避免覆盖已中止: {}",
            target_new_vault_path.display()
        )));
    }

    let (resolved_username, legacy_vault_path) =
        resolve_legacy_vault_file(legacy_db_or_users_db, username_opt)?;

    let legacy_conn = Connection::open_with_flags(
        &legacy_vault_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;

    let mut stmt = legacy_conn.prepare(
        "SELECT web_name, web_addr, login_name, password_length, allow_spec, key_type, update_time, memo, web_icon FROM vault_items ORDER BY id ASC",
    )?;

    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, Option<String>>(0)?.unwrap_or_default(),
            row.get::<_, Option<String>>(1)?.unwrap_or_default(),
            row.get::<_, Option<String>>(2)?.unwrap_or_default(),
            row.get::<_, Option<String>>(3)?.unwrap_or_default(),
            row.get::<_, Option<String>>(4)?.unwrap_or_default(),
            row.get::<_, Option<String>>(5)?.unwrap_or_default(),
            row.get::<_, Option<String>>(6)?.unwrap_or_default(),
            row.get::<_, Option<String>>(7)?.unwrap_or_default(),
            row.get::<_, Option<String>>(8)?.unwrap_or_default(),
        ))
    })?;

    let mut decrypted_items = Vec::new();
    for r in rows {
        let (
            web_name,
            web_addr,
            login_name,
            pwd_len,
            allow_spec,
            key_type,
            update_time_enc,
            memo,
            web_icon,
        ) = r?;

        let update_str = decrypt_legacy_cryptojs_aes(&update_time_enc, legacy_config_password)?;
        let update_time = parse_js_int_or_one(&update_str);

        let meta = ItemMeta {
            web_name: decrypt_legacy_cryptojs_aes(&web_name, legacy_config_password)?,
            web_addr: decrypt_legacy_cryptojs_aes(&web_addr, legacy_config_password)?,
            alias_addrs: Vec::new(),
            login_name: decrypt_legacy_cryptojs_aes(&login_name, legacy_config_password)?,
            password_length: {
                let s = decrypt_legacy_cryptojs_aes(&pwd_len, legacy_config_password)?;
                if s.is_empty() {
                    "811".to_string()
                } else {
                    s
                }
            },
            allow_spec: decrypt_legacy_cryptojs_aes(&allow_spec, legacy_config_password)?,
            key_type: decrypt_legacy_cryptojs_aes(&key_type, legacy_config_password)?,
            update_time,
            memo: decrypt_legacy_cryptojs_aes(&memo, legacy_config_password)?,
            web_icon: decrypt_legacy_cryptojs_aes(&web_icon, legacy_config_password)?,
            category: String::new(),
            favorite: false,
        };
        decrypted_items.push(meta);
    }

    let session = VaultSession::create_new(
        target_new_vault_path,
        legacy_config_password,
        master_password,
    )?;

    let mut migrated_count = 0usize;
    for meta in decrypted_items {
        if meta.web_name.trim().is_empty() && meta.web_addr.trim().is_empty() {
            continue;
        }
        session.create_derived_item(meta, "legacy_migration")?;
        migrated_count += 1;
    }

    let report = MigrationReport {
        legacy_username: resolved_username,
        source_vault_file: legacy_vault_path.display().to_string(),
        target_vault_file: target_new_vault_path.display().to_string(),
        vault_id: session.vault_id().to_string(),
        migrated_count,
    };

    Ok((session, report))
}

fn resolve_legacy_vault_file(
    path: &Path,
    username_opt: Option<&str>,
) -> Result<(String, PathBuf)> {
    if !path.exists() {
        return Err(KeyVaultError::NotFound(format!(
            "旧版数据库文件不存在: {}",
            path.display()
        )));
    }

    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;

    let has_vault_items: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='vault_items'",
            [],
            |_| Ok(true),
        )
        .unwrap_or(false);

    if has_vault_items {
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("legacy")
            .to_string();
        return Ok((stem, path.to_path_buf()));
    }

    let users = list_legacy_users(path)?;
    if users.is_empty() {
        return Err(KeyVaultError::NotFound(
            "旧版 users.db 中没有任何用户记录".to_string(),
        ));
    }

    let chosen = if let Some(uname) = username_opt.filter(|s| !s.trim().is_empty()) {
        users
            .into_iter()
            .find(|u| u.username == uname)
            .ok_or_else(|| KeyVaultError::NotFound(format!("users.db 中未找到用户: {uname}")))?
    } else {
        users.into_iter().next().unwrap()
    };

    // 安全防范路径穿越：只允许提取纯文件名并在同级 vaults/ 目录定位
    let safe_file_name = Path::new(&chosen.db_path)
        .file_name()
        .ok_or_else(|| KeyVaultError::InvalidInput("旧版 db_path 文件名非法".to_string()))?;

    let workspace_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let candidate_in_vaults = workspace_dir.join("vaults").join(safe_file_name);
    if candidate_in_vaults.exists() {
        return Ok((chosen.username, candidate_in_vaults));
    }
    let candidate_sibling = workspace_dir.join(safe_file_name);
    if candidate_sibling.exists() {
        return Ok((chosen.username, candidate_sibling));
    }

    let _ = params![];
    Err(KeyVaultError::NotFound(format!(
        "未找到用户 {} 对应的旧密码库文件: {}",
        chosen.username,
        candidate_in_vaults.display()
    )))
}
