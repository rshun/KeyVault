use crate::crypto::{
    create_key_verifier, decrypt_aead, derive_key_argon2id, encrypt_aead, generate_salt,
    verify_key_verifier, DerivedKey, DOMAIN_MASTER_KEY, DOMAIN_VAULT_KEY, SALT_LEN,
};
use crate::error::{KeyVaultError, Result};
use crate::generator::{derive_site_password, extract_hostname_or_raw, DeriveParams};
use crate::models::{
    HistoryEntry, ItemMeta, LegacyJsonRecord, PasswordMode, TotpUpdate, VaultItemSummary,
};
use crate::totp::{generate_totp_at, generate_totp_now, parse_totp_input, TotpCode, TotpConfig};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;
use zeroize::Zeroizing;

const SCHEMA_VERSION: &[u8] = b"2";
const META_SCHEMA_VERSION: &str = "schema_version";
const META_VAULT_ID: &str = "vault_id";
const META_VAULT_SALT: &str = "vault_salt";
const META_VAULT_VERIFIER: &str = "vault_verifier";
const META_MASTER_SALT: &str = "master_salt";
const META_MASTER_VERIFIER: &str = "master_verifier";

struct UnlockedMaster {
    master_password: Zeroizing<String>,
    master_key: DerivedKey,
}

/// 单文件自包含保险库会话（支持仅凭 `VaultKey` 执行脱敏元数据 CRUD，以及解锁 `MasterPassword` 后计算/解密网站密码）。
pub struct VaultSession {
    vault_path: PathBuf,
    vault_id: String,
    vault_key: DerivedKey,
    master_salt: [u8; SALT_LEN],
    master_verifier: Vec<u8>,
    unlocked: Option<UnlockedMaster>,
}

impl VaultSession {
    /// 创建一个全新的单文件自包含保险库（`*.keyvault.db`），初始化双层盐值与校验指纹。
    pub fn create_new(
        vault_path: &Path,
        vault_passphrase: &str,
        master_password: &str,
    ) -> Result<Self> {
        if vault_passphrase.trim().is_empty() || master_password.is_empty() {
            return Err(KeyVaultError::InvalidInput(
                "保险库密钥和主密码均不能为空".to_string(),
            ));
        }
        if let Some(parent) = vault_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let conn = open_cloud_safe_sqlite(vault_path)?;
        init_schema(&conn)?;

        let vault_id = Uuid::now_v7().to_string();
        let vault_salt = generate_salt();
        let master_salt = generate_salt();

        let vault_key = derive_key_argon2id(vault_passphrase, &vault_salt, DOMAIN_VAULT_KEY)?;
        let master_key = derive_key_argon2id(master_password, &master_salt, DOMAIN_MASTER_KEY)?;

        let vault_verifier = create_key_verifier(&vault_key, META_VAULT_VERIFIER.as_bytes())?;
        let master_verifier = create_key_verifier(&master_key, META_MASTER_VERIFIER.as_bytes())?;

        let tx = conn.unchecked_transaction()?;
        upsert_meta(&tx, META_SCHEMA_VERSION, SCHEMA_VERSION)?;
        upsert_meta(&tx, META_VAULT_ID, vault_id.as_bytes())?;
        upsert_meta(&tx, META_VAULT_SALT, &vault_salt)?;
        upsert_meta(&tx, META_VAULT_VERIFIER, &vault_verifier)?;
        upsert_meta(&tx, META_MASTER_SALT, &master_salt)?;
        upsert_meta(&tx, META_MASTER_VERIFIER, &master_verifier)?;
        tx.commit()?;

        Ok(Self {
            vault_path: vault_path.to_path_buf(),
            vault_id,
            vault_key,
            master_salt,
            master_verifier,
            unlocked: Some(UnlockedMaster {
                master_password: Zeroizing::new(master_password.to_string()),
                master_key,
            }),
        })
    }

    /// 仅读取文件的 `vault_id`（无需密钥，用于去系统密钥环检索对应的保险库密钥）。
    pub fn peek_vault_id(vault_path: &Path) -> Result<String> {
        if !vault_path.exists() {
            return Err(KeyVaultError::NotFound(format!(
                "保险库文件不存在: {}",
                vault_path.display()
            )));
        }
        let conn = open_cloud_safe_sqlite(vault_path)?;
        let raw = get_meta(&conn, META_VAULT_ID)?;
        String::from_utf8(raw)
            .map_err(|_| KeyVaultError::Crypto("保险库 vault_id 编码损坏".to_string()))
    }

    /// 使用保险库密钥（来自系统密钥环或首次绑定输入）打开保险库。
    /// 打开后处于「元数据就绪、主密码锁定」状态，可供桌面端显示解锁页或供 MCP 直接安全执行 CRUD。
    pub fn open_with_vault_secret(vault_path: &Path, vault_passphrase: &str) -> Result<Self> {
        if !vault_path.exists() {
            return Err(KeyVaultError::NotFound(format!(
                "保险库文件不存在: {}",
                vault_path.display()
            )));
        }
        let conn = open_cloud_safe_sqlite(vault_path)?;
        init_schema(&conn)?;

        let vault_id = String::from_utf8(get_meta(&conn, META_VAULT_ID)?)
            .map_err(|_| KeyVaultError::Crypto("保险库 vault_id 编码损坏".to_string()))?;
        let vault_salt = to_salt_array(&get_meta(&conn, META_VAULT_SALT)?)?;
        let vault_verifier = get_meta(&conn, META_VAULT_VERIFIER)?;
        let master_salt = to_salt_array(&get_meta(&conn, META_MASTER_SALT)?)?;
        let master_verifier = get_meta(&conn, META_MASTER_VERIFIER)?;

        let vault_key = derive_key_argon2id(vault_passphrase, &vault_salt, DOMAIN_VAULT_KEY)?;
        if !verify_key_verifier(
            &vault_key,
            &vault_verifier,
            META_VAULT_VERIFIER.as_bytes(),
        ) {
            return Err(KeyVaultError::InvalidVaultKey);
        }

        Ok(Self {
            vault_path: vault_path.to_path_buf(),
            vault_id,
            vault_key,
            master_salt,
            master_verifier,
            unlocked: None,
        })
    }

    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    pub fn vault_path(&self) -> &Path {
        &self.vault_path
    }

    pub fn is_master_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    /// 验证主密码校验指纹并解锁会话（输错立即返回 `InvalidMasterPassword`）。
    pub fn unlock_master(&mut self, master_password: &str) -> Result<()> {
        let master_key =
            derive_key_argon2id(master_password, &self.master_salt, DOMAIN_MASTER_KEY)?;
        if !verify_key_verifier(
            &master_key,
            &self.master_verifier,
            META_MASTER_VERIFIER.as_bytes(),
        ) {
            return Err(KeyVaultError::InvalidMasterPassword);
        }
        self.unlocked = Some(UnlockedMaster {
            master_password: Zeroizing::new(master_password.to_string()),
            master_key,
        });
        Ok(())
    }

    /// 立即锁定并物理清零内存中的主密码与 `MasterKey`。
    pub fn lock_master(&mut self) {
        self.unlocked = None;
    }

    /// 常规修改主密码：验证当前主密码后，在单 SQLite 事务内更新主密码校验指纹，
    /// 并使用新主密码自动重新加密所有「自定义固定密码」及历史快照密文。
    /// 返回本次自动重加密的自定义固定密码条目数量。
    pub fn change_master_password(
        &mut self,
        current_master_password: &str,
        new_master_password: &str,
    ) -> Result<usize> {
        if new_master_password.is_empty() {
            return Err(KeyVaultError::InvalidInput("新主密码不能为空".to_string()));
        }

        let old_master_key = derive_key_argon2id(
            current_master_password,
            &self.master_salt,
            DOMAIN_MASTER_KEY,
        )?;
        if !verify_key_verifier(
            &old_master_key,
            &self.master_verifier,
            META_MASTER_VERIFIER.as_bytes(),
        ) {
            return Err(KeyVaultError::InvalidMasterPassword);
        }

        let new_master_salt = generate_salt();
        let new_master_key =
            derive_key_argon2id(new_master_password, &new_master_salt, DOMAIN_MASTER_KEY)?;
        let new_master_verifier =
            create_key_verifier(&new_master_key, META_MASTER_VERIFIER.as_bytes())?;

        let conn = open_cloud_safe_sqlite(&self.vault_path)?;
        let tx = conn.unchecked_transaction()?;

        let custom_rows: Vec<(String, Vec<u8>)> = {
            let mut stmt = tx.prepare(
                "SELECT id, custom_pwd_cipher FROM vault_items WHERE custom_pwd_cipher IS NOT NULL",
            )?;
            let mapped = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?;
            let mut list = Vec::new();
            for r in mapped {
                list.push(r?);
            }
            list
        };

        let mut reencrypted_ids: HashSet<String> = HashSet::new();
        for (id, old_blob) in custom_rows {
            if old_blob.is_empty() {
                continue;
            }
            let plain = Zeroizing::new(decrypt_aead(&old_master_key, &old_blob, id.as_bytes())?);
            let new_blob = encrypt_aead(&new_master_key, &plain, id.as_bytes())?;
            tx.execute(
                "UPDATE vault_items SET custom_pwd_cipher = ?1 WHERE id = ?2",
                params![new_blob, id],
            )?;
            reencrypted_ids.insert(id);
        }

        let totp_rows: Vec<(String, Vec<u8>)> = {
            let mut stmt = tx.prepare(
                "SELECT id, totp_cipher FROM vault_items WHERE totp_cipher IS NOT NULL",
            )?;
            let mapped = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?;
            let mut list = Vec::new();
            for r in mapped {
                list.push(r?);
            }
            list
        };

        for (id, old_blob) in totp_rows {
            if old_blob.is_empty() {
                continue;
            }
            let aad = totp_aad(&id);
            let plain = Zeroizing::new(decrypt_aead(&old_master_key, &old_blob, &aad)?);
            let new_blob = encrypt_aead(&new_master_key, &plain, &aad)?;
            tx.execute(
                "UPDATE vault_items SET totp_cipher = ?1 WHERE id = ?2",
                params![new_blob, id],
            )?;
            reencrypted_ids.insert(id);
        }

        let history_rows: Vec<(String, String, Vec<u8>)> = {
            let mut stmt = tx.prepare(
                "SELECT history_id, item_id, snapshot_custom_pwd FROM item_history WHERE snapshot_custom_pwd IS NOT NULL",
            )?;
            let mapped = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })?;
            let mut list = Vec::new();
            for r in mapped {
                list.push(r?);
            }
            list
        };

        for (history_id, item_id, old_blob) in history_rows {
            if old_blob.is_empty() {
                continue;
            }
            if let Ok(plain_raw) = decrypt_aead(&old_master_key, &old_blob, item_id.as_bytes()) {
                let plain = Zeroizing::new(plain_raw);
                let new_blob = encrypt_aead(&new_master_key, &plain, item_id.as_bytes())?;
                tx.execute(
                    "UPDATE item_history SET snapshot_custom_pwd = ?1 WHERE history_id = ?2",
                    params![new_blob, history_id],
                )?;
            }
        }

        let history_totp_rows: Vec<(String, String, Vec<u8>)> = {
            let mut stmt = tx.prepare(
                "SELECT history_id, item_id, snapshot_totp FROM item_history WHERE snapshot_totp IS NOT NULL",
            )?;
            let mapped = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })?;
            let mut list = Vec::new();
            for r in mapped {
                list.push(r?);
            }
            list
        };

        for (history_id, item_id, old_blob) in history_totp_rows {
            if old_blob.is_empty() {
                continue;
            }
            let aad = totp_aad(&item_id);
            if let Ok(plain_raw) = decrypt_aead(&old_master_key, &old_blob, &aad) {
                let plain = Zeroizing::new(plain_raw);
                let new_blob = encrypt_aead(&new_master_key, &plain, &aad)?;
                tx.execute(
                    "UPDATE item_history SET snapshot_totp = ?1 WHERE history_id = ?2",
                    params![new_blob, history_id],
                )?;
            }
        }

        upsert_meta(&tx, META_MASTER_SALT, &new_master_salt)?;
        upsert_meta(&tx, META_MASTER_VERIFIER, &new_master_verifier)?;
        tx.commit()?;

        self.master_salt = new_master_salt;
        self.master_verifier = new_master_verifier;
        self.unlocked = Some(UnlockedMaster {
            master_password: Zeroizing::new(new_master_password.to_string()),
            master_key: new_master_key,
        });

        Ok(reencrypted_ids.len())
    }

    /// 紧急重置主密码（适用于建库时手滑输错主密码）：显式验证「保险库密钥（原配置文件密码）」后重置主密码校验指纹。
    /// - 所有 KeyMaster 算法派生记录 100% 无损保留；
    /// - 若存在使用旧未知主密码加密的自定义固定密码记录，将清除其无法解密的密文并转回派生模式，返回受影响条数供界面提示。
    pub fn reset_master_password_with_vault_secret(
        &mut self,
        vault_passphrase: &str,
        new_master_password: &str,
    ) -> Result<usize> {
        if new_master_password.is_empty() {
            return Err(KeyVaultError::InvalidInput("新主密码不能为空".to_string()));
        }

        let conn = open_cloud_safe_sqlite(&self.vault_path)?;
        let vault_salt = to_salt_array(&get_meta(&conn, META_VAULT_SALT)?)?;
        let vault_verifier = get_meta(&conn, META_VAULT_VERIFIER)?;
        let candidate_vault_key =
            derive_key_argon2id(vault_passphrase, &vault_salt, DOMAIN_VAULT_KEY)?;
        if !verify_key_verifier(
            &candidate_vault_key,
            &vault_verifier,
            META_VAULT_VERIFIER.as_bytes(),
        ) {
            return Err(KeyVaultError::InvalidVaultKey);
        }

        let new_master_salt = generate_salt();
        let new_master_key =
            derive_key_argon2id(new_master_password, &new_master_salt, DOMAIN_MASTER_KEY)?;
        let new_master_verifier =
            create_key_verifier(&new_master_key, META_MASTER_VERIFIER.as_bytes())?;

        let tx = conn.unchecked_transaction()?;
        let affected_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM vault_items WHERE custom_pwd_cipher IS NOT NULL OR mode = 'custom' OR totp_cipher IS NOT NULL",
            [],
            |row| row.get(0),
        )?;
        tx.execute(
            "UPDATE vault_items SET mode = 'derived', custom_pwd_cipher = NULL WHERE custom_pwd_cipher IS NOT NULL OR mode = 'custom'",
            [],
        )?;
        tx.execute(
            "UPDATE vault_items SET totp_cipher = NULL WHERE totp_cipher IS NOT NULL",
            [],
        )?;
        tx.execute(
            "UPDATE item_history SET mode = 'derived', snapshot_custom_pwd = NULL WHERE snapshot_custom_pwd IS NOT NULL OR mode = 'custom'",
            [],
        )?;
        tx.execute(
            "UPDATE item_history SET snapshot_totp = NULL WHERE snapshot_totp IS NOT NULL",
            [],
        )?;
        upsert_meta(&tx, META_MASTER_SALT, &new_master_salt)?;
        upsert_meta(&tx, META_MASTER_VERIFIER, &new_master_verifier)?;
        tx.commit()?;

        self.master_salt = new_master_salt;
        self.master_verifier = new_master_verifier;
        self.unlocked = Some(UnlockedMaster {
            master_password: Zeroizing::new(new_master_password.to_string()),
            master_key: new_master_key,
        });

        Ok(affected_count.max(0) as usize)
    }

    /// 列出全部记录摘要（脱敏，不含任何密码明文）。
    pub fn list_items(&self, include_deleted: bool) -> Result<Vec<VaultItemSummary>> {
        let conn = open_cloud_safe_sqlite(&self.vault_path)?;
        let sql = if include_deleted {
            "SELECT id, mode, encrypted_meta, custom_pwd_cipher, totp_cipher, is_deleted, created_at, updated_at FROM vault_items"
        } else {
            "SELECT id, mode, encrypted_meta, custom_pwd_cipher, totp_cipher, is_deleted, created_at, updated_at FROM vault_items WHERE is_deleted = 0"
        };

        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Option<Vec<u8>>>(3)?,
                row.get::<_, Option<Vec<u8>>>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
            ))
        })?;

        let mut items = Vec::new();
        for r in rows {
            let (
                id,
                mode_str,
                enc_meta,
                custom_cipher,
                totp_cipher,
                is_deleted,
                created_at,
                updated_at,
            ) = r?;
            let meta = self.decrypt_item_meta(&id, &enc_meta)?;
            items.push(VaultItemSummary {
                id,
                mode: PasswordMode::from_db(&mode_str),
                meta,
                has_custom_password: custom_cipher.as_ref().is_some_and(|b| !b.is_empty()),
                has_totp: totp_cipher.as_ref().is_some_and(|b| !b.is_empty()),
                is_deleted: is_deleted != 0,
                created_at,
                updated_at,
            });
        }

        items.sort_by(|a, b| {
            b.meta
                .favorite
                .cmp(&a.meta.favorite)
                .then_with(|| {
                    a.meta
                        .web_name
                        .to_lowercase()
                        .cmp(&b.meta.web_name.to_lowercase())
                })
        });
        Ok(items)
    }

    /// 按关键词检索（匹配网站名称、主网址、关联别名网址、登录名、分类、备注）。
    pub fn search_items(&self, query: &str) -> Result<Vec<VaultItemSummary>> {
        let q = query.trim().to_lowercase();
        let all = self.list_items(false)?;
        if q.is_empty() {
            return Ok(all);
        }
        Ok(all
            .into_iter()
            .filter(|it| {
                it.meta.web_name.to_lowercase().contains(&q)
                    || it.meta.web_addr.to_lowercase().contains(&q)
                    || it
                        .meta
                        .alias_addrs
                        .iter()
                        .any(|a| a.to_lowercase().contains(&q))
                    || it.meta.login_name.to_lowercase().contains(&q)
                    || it.meta.category.to_lowercase().contains(&q)
                    || it.meta.memo.to_lowercase().contains(&q)
            })
            .collect())
    }

    /// 按当前浏览器标签页 URL / 域名智能匹配账号（同时匹配主网址 `web_addr` 与所有关联别名 `alias_addrs`）。
    /// 注意：命中别名时，后续密码计算依然严格以主网址 `web_addr` 为种子，确保派生密码不变。
    pub fn match_items_by_url(&self, page_url_or_host: &str) -> Result<Vec<VaultItemSummary>> {
        let target_host = extract_hostname_or_raw(page_url_or_host).to_lowercase();
        if target_host.is_empty() {
            return Ok(Vec::new());
        }
        let all = self.list_items(false)?;
        let mut matched: Vec<(u8, VaultItemSummary)> = Vec::new();

        for item in all {
            let primary_host = extract_hostname_or_raw(&item.meta.web_addr).to_lowercase();
            let alias_hosts: Vec<String> = item
                .meta
                .alias_addrs
                .iter()
                .map(|a| extract_hostname_or_raw(a).to_lowercase())
                .filter(|h| !h.is_empty())
                .collect();

            if !primary_host.is_empty() && primary_host == target_host {
                matched.push((0, item));
            } else if alias_hosts.iter().any(|ah| ah == &target_host) {
                matched.push((1, item));
            } else if (!primary_host.is_empty() && is_subdomain_match(&primary_host, &target_host))
                || alias_hosts
                    .iter()
                    .any(|ah| is_subdomain_match(ah, &target_host))
            {
                matched.push((2, item));
            }
        }

        matched.sort_by(|(rank_a, item_a), (rank_b, item_b)| {
            rank_a
                .cmp(rank_b)
                .then_with(|| item_b.meta.favorite.cmp(&item_a.meta.favorite))
                .then_with(|| item_a.meta.web_name.cmp(&item_b.meta.web_name))
        });

        Ok(matched.into_iter().map(|(_, it)| it).collect())
    }

    /// 为已有记录追加一个关联别名网址（如将 `openwrt.lan` 绑定到 `192.168.19.3`），不影响原派生密码。
    pub fn add_item_alias(
        &self,
        id: &str,
        alias_url_or_host: &str,
        source: &str,
    ) -> Result<VaultItemSummary> {
        let clean_alias = extract_hostname_or_raw(alias_url_or_host.trim());
        if clean_alias.is_empty() {
            return Err(KeyVaultError::InvalidInput("关联别名网址不能为空".to_string()));
        }
        let current = self.get_item(id)?;
        let mut meta = current.meta.clone();
        let primary_host = extract_hostname_or_raw(&meta.web_addr);
        if !primary_host.eq_ignore_ascii_case(&clean_alias)
            && !meta
                .alias_addrs
                .iter()
                .any(|existing| extract_hostname_or_raw(existing).eq_ignore_ascii_case(&clean_alias))
        {
            meta.alias_addrs.push(clean_alias);
            return self.update_item_meta(id, meta, source);
        }
        Ok(current)
    }

    /// 获取单条记录详情（脱敏）。
    pub fn get_item(&self, id: &str) -> Result<VaultItemSummary> {
        let conn = open_cloud_safe_sqlite(&self.vault_path)?;
        let row = conn
            .query_row(
                "SELECT id, mode, encrypted_meta, custom_pwd_cipher, totp_cipher, is_deleted, created_at, updated_at FROM vault_items WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, Option<Vec<u8>>>(3)?,
                        row.get::<_, Option<Vec<u8>>>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| KeyVaultError::NotFound(id.to_string()))?;

        let (id, mode_str, enc_meta, custom_cipher, totp_cipher, is_deleted, created_at, updated_at) =
            row;
        let meta = self.decrypt_item_meta(&id, &enc_meta)?;
        Ok(VaultItemSummary {
            id,
            mode: PasswordMode::from_db(&mode_str),
            meta,
            has_custom_password: custom_cipher.as_ref().is_some_and(|b| !b.is_empty()),
            has_totp: totp_cipher.as_ref().is_some_and(|b| !b.is_empty()),
            is_deleted: is_deleted != 0,
            created_at,
            updated_at,
        })
    }

    /// 新建「KeyMaster 算法派生模式」记录（无需主密码，MCP 与桌面端均可调用）。
    pub fn create_derived_item(&self, meta: ItemMeta, source: &str) -> Result<VaultItemSummary> {
        self.save_derived_item_with_totp(None, meta, TotpUpdate::Keep, source)
    }

    /// 新建或保存「KeyMaster 算法派生模式」记录，并支持在同一次提交中设置/更新/清除 2FA TOTP。
    pub fn save_derived_item_with_totp(
        &self,
        existing_id: Option<&str>,
        mut meta: ItemMeta,
        totp: TotpUpdate,
        source: &str,
    ) -> Result<VaultItemSummary> {
        normalize_meta(&mut meta)?;
        let conn = open_cloud_safe_sqlite(&self.vault_path)?;
        let now = Utc::now().to_rfc3339();

        if let Some(id) = existing_id.filter(|s| !s.trim().is_empty()) {
            let new_totp_cipher = self.prepare_totp_cipher_update(id, &totp)?;
            let tx = conn.unchecked_transaction()?;
            record_history_snapshot(&tx, id, "update", source, &now)?;
            let enc_meta = self.encrypt_item_meta(id, &meta)?;
            let changed = match new_totp_cipher {
                None => tx.execute(
                    "UPDATE vault_items SET mode = ?1, encrypted_meta = ?2, custom_pwd_cipher = NULL, updated_at = ?3 WHERE id = ?4",
                    params![PasswordMode::Derived.as_str(), enc_meta, now, id],
                )?,
                Some(totp_opt) => tx.execute(
                    "UPDATE vault_items SET mode = ?1, encrypted_meta = ?2, custom_pwd_cipher = NULL, totp_cipher = ?3, updated_at = ?4 WHERE id = ?5",
                    params![PasswordMode::Derived.as_str(), enc_meta, totp_opt, now, id],
                )?,
            };
            if changed == 0 {
                return Err(KeyVaultError::NotFound(id.to_string()));
            }
            tx.commit()?;
            return self.get_item(id);
        }

        let id = Uuid::now_v7().to_string();
        let totp_cipher = match self.prepare_totp_cipher_update(&id, &totp)? {
            Some(v) => v,
            None => None,
        };
        let has_totp = totp_cipher.is_some();
        let enc_meta = self.encrypt_item_meta(&id, &meta)?;
        conn.execute(
            "INSERT INTO vault_items (id, mode, encrypted_meta, custom_pwd_cipher, totp_cipher, is_deleted, created_at, updated_at)
             VALUES (?1, ?2, ?3, NULL, ?4, 0, ?5, ?6)",
            params![
                id,
                PasswordMode::Derived.as_str(),
                enc_meta,
                totp_cipher,
                now,
                now
            ],
        )?;

        Ok(VaultItemSummary {
            id,
            mode: PasswordMode::Derived,
            meta,
            has_custom_password: false,
            has_totp,
            is_deleted: false,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    /// 新建或切换为「自定义固定密码模式」记录（必须处于主密码已解锁状态，密文使用 `MasterKey` 独立加密）。
    pub fn upsert_custom_item(
        &self,
        existing_id: Option<&str>,
        meta: ItemMeta,
        custom_password: &str,
        source: &str,
    ) -> Result<VaultItemSummary> {
        if custom_password.is_empty() {
            return Err(KeyVaultError::InvalidInput(
                "自定义固定密码不能为空".to_string(),
            ));
        }
        self.save_custom_item_with_totp(
            existing_id,
            meta,
            Some(custom_password),
            TotpUpdate::Keep,
            source,
        )
    }

    /// 新建或修改「自定义固定密码模式」记录，支持密码保持不变与同步设置/更新/清除 2FA TOTP。
    pub fn save_custom_item_with_totp(
        &self,
        existing_id: Option<&str>,
        mut meta: ItemMeta,
        custom_password: Option<&str>,
        totp: TotpUpdate,
        source: &str,
    ) -> Result<VaultItemSummary> {
        normalize_meta(&mut meta)?;
        let non_empty_pwd = custom_password.filter(|p| !p.is_empty());
        let conn = open_cloud_safe_sqlite(&self.vault_path)?;
        let now = Utc::now().to_rfc3339();

        if let Some(id) = existing_id.filter(|s| !s.trim().is_empty()) {
            let custom_cipher = match non_empty_pwd {
                Some(pwd) => {
                    let unlocked = self.unlocked.as_ref().ok_or(KeyVaultError::VaultLocked)?;
                    Some(encrypt_aead(
                        &unlocked.master_key,
                        pwd.as_bytes(),
                        id.as_bytes(),
                    )?)
                }
                None => {
                    let has_existing_custom: Option<Option<Vec<u8>>> = conn
                        .query_row(
                            "SELECT custom_pwd_cipher FROM vault_items WHERE id = ?1",
                            params![id],
                            |row| row.get(0),
                        )
                        .optional()?;
                    match has_existing_custom {
                        None => return Err(KeyVaultError::NotFound(id.to_string())),
                        Some(None) => {
                            return Err(KeyVaultError::InvalidInput(
                                "切换为自定义固定密码模式时，密码不能为空".to_string(),
                            ));
                        }
                        Some(Some(b)) if b.is_empty() => {
                            return Err(KeyVaultError::InvalidInput(
                                "切换为自定义固定密码模式时，密码不能为空".to_string(),
                            ));
                        }
                        Some(Some(_)) => None,
                    }
                }
            };
            let new_totp_cipher = self.prepare_totp_cipher_update(id, &totp)?;

            let tx = conn.unchecked_transaction()?;
            record_history_snapshot(&tx, id, "update_custom", source, &now)?;
            let enc_meta = self.encrypt_item_meta(id, &meta)?;
            let changed = match (custom_cipher, new_totp_cipher) {
                (Some(cp), Some(totp_opt)) => tx.execute(
                    "UPDATE vault_items SET mode = ?1, encrypted_meta = ?2, custom_pwd_cipher = ?3, totp_cipher = ?4, updated_at = ?5 WHERE id = ?6",
                    params![PasswordMode::Custom.as_str(), enc_meta, cp, totp_opt, now, id],
                )?,
                (Some(cp), None) => tx.execute(
                    "UPDATE vault_items SET mode = ?1, encrypted_meta = ?2, custom_pwd_cipher = ?3, updated_at = ?4 WHERE id = ?5",
                    params![PasswordMode::Custom.as_str(), enc_meta, cp, now, id],
                )?,
                (None, Some(totp_opt)) => tx.execute(
                    "UPDATE vault_items SET mode = ?1, encrypted_meta = ?2, totp_cipher = ?3, updated_at = ?4 WHERE id = ?5",
                    params![PasswordMode::Custom.as_str(), enc_meta, totp_opt, now, id],
                )?,
                (None, None) => tx.execute(
                    "UPDATE vault_items SET mode = ?1, encrypted_meta = ?2, updated_at = ?3 WHERE id = ?4",
                    params![PasswordMode::Custom.as_str(), enc_meta, now, id],
                )?,
            };
            if changed == 0 {
                return Err(KeyVaultError::NotFound(id.to_string()));
            }
            tx.commit()?;
            return self.get_item(id);
        }

        let unlocked = self.unlocked.as_ref().ok_or(KeyVaultError::VaultLocked)?;
        let pwd = non_empty_pwd.ok_or_else(|| {
            KeyVaultError::InvalidInput("新建自定义固定密码记录时，密码不能为空".to_string())
        })?;

        let id = Uuid::now_v7().to_string();
        let enc_meta = self.encrypt_item_meta(&id, &meta)?;
        let custom_cipher = encrypt_aead(&unlocked.master_key, pwd.as_bytes(), id.as_bytes())?;
        let totp_cipher = match self.prepare_totp_cipher_update(&id, &totp)? {
            Some(v) => v,
            None => None,
        };
        let has_totp = totp_cipher.is_some();

        conn.execute(
            "INSERT INTO vault_items (id, mode, encrypted_meta, custom_pwd_cipher, totp_cipher, is_deleted, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7)",
            params![
                id,
                PasswordMode::Custom.as_str(),
                enc_meta,
                custom_cipher,
                totp_cipher,
                now,
                now
            ],
        )?;

        Ok(VaultItemSummary {
            id,
            mode: PasswordMode::Custom,
            meta,
            has_custom_password: true,
            has_totp,
            is_deleted: false,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    /// 独立绑定、替换或清除指定记录的 2FA TOTP 密钥（支持派生与自定义模式，自动记录历史快照）。
    pub fn set_item_totp(
        &self,
        id: &str,
        totp_input: Option<&str>,
        source: &str,
    ) -> Result<VaultItemSummary> {
        let update = match totp_input.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => TotpUpdate::Set(raw.to_string()),
            None => TotpUpdate::Clear,
        };
        let action = match &update {
            TotpUpdate::Set(_) => "update_totp",
            TotpUpdate::Clear => "clear_totp",
            TotpUpdate::Keep => "update_totp",
        };
        let new_cipher = match self.prepare_totp_cipher_update(id, &update)? {
            Some(v) => v,
            None => None,
        };

        let conn = open_cloud_safe_sqlite(&self.vault_path)?;
        let now = Utc::now().to_rfc3339();
        let tx = conn.unchecked_transaction()?;
        record_history_snapshot(&tx, id, action, source, &now)?;
        let changed = tx.execute(
            "UPDATE vault_items SET totp_cipher = ?1, updated_at = ?2 WHERE id = ?3",
            params![new_cipher, now, id],
        )?;
        if changed == 0 {
            return Err(KeyVaultError::NotFound(id.to_string()));
        }
        tx.commit()?;
        self.get_item(id)
    }

    /// 使用当前系统时间计算记录的 TOTP 动态口令与剩余秒数（需主密码已解锁，未绑定 2FA 返回 `NotFound`）。
    pub fn generate_item_totp(&self, id: &str) -> Result<TotpCode> {
        let cfg = self.load_item_totp_config(id)?.ok_or_else(|| {
            KeyVaultError::NotFound("该记录尚未绑定两步验证（2FA）密钥".to_string())
        })?;
        generate_totp_now(&cfg)
    }

    /// 使用指定 Unix 时间戳计算记录的 TOTP 动态口令（主要供测试与时间轴对齐验证使用）。
    pub fn generate_item_totp_at(&self, id: &str, unix_timestamp: u64) -> Result<TotpCode> {
        let cfg = self.load_item_totp_config(id)?.ok_or_else(|| {
            KeyVaultError::NotFound("该记录尚未绑定两步验证（2FA）密钥".to_string())
        })?;
        generate_totp_at(&cfg, unix_timestamp)
    }

    /// 若条目绑定了 TOTP 则计算并返回当前动态码与剩余秒数；未绑定则平滑返回 `Ok(None)`。
    pub fn resolve_item_totp_optional(&self, id: &str) -> Result<Option<TotpCode>> {
        let Some(cfg) = self.load_item_totp_config(id)? else {
            return Ok(None);
        };
        Ok(Some(generate_totp_now(&cfg)?))
    }

    /// 更新记录元数据（自动写入变更前快照至 `item_history`）。
    pub fn update_item_meta(
        &self,
        id: &str,
        mut meta: ItemMeta,
        source: &str,
    ) -> Result<VaultItemSummary> {
        normalize_meta(&mut meta)?;
        let conn = open_cloud_safe_sqlite(&self.vault_path)?;
        let now = Utc::now().to_rfc3339();

        let tx = conn.unchecked_transaction()?;
        record_history_snapshot(&tx, id, "update", source, &now)?;
        let enc_meta = self.encrypt_item_meta(id, &meta)?;
        let changed = tx.execute(
            "UPDATE vault_items SET encrypted_meta = ?1, updated_at = ?2 WHERE id = ?3",
            params![enc_meta, now, id],
        )?;
        if changed == 0 {
            return Err(KeyVaultError::NotFound(id.to_string()));
        }
        tx.commit()?;

        self.get_item(id)
    }

    /// 将派生代数 `update_time` +1 轮换密码（自动留存变更前历史快照）。
    pub fn rotate_item_generation(&self, id: &str, source: &str) -> Result<VaultItemSummary> {
        let current = self.get_item(id)?;
        let mut next_meta = current.meta;
        next_meta.update_time = next_meta.update_time.saturating_add(1);

        let conn = open_cloud_safe_sqlite(&self.vault_path)?;
        let now = Utc::now().to_rfc3339();
        let tx = conn.unchecked_transaction()?;
        record_history_snapshot(&tx, id, "rotate", source, &now)?;
        let enc_meta = self.encrypt_item_meta(id, &next_meta)?;
        tx.execute(
            "UPDATE vault_items SET encrypted_meta = ?1, updated_at = ?2 WHERE id = ?3",
            params![enc_meta, now, id],
        )?;
        tx.commit()?;

        self.get_item(id)
    }

    /// 软删除记录进入回收站（自动留存快照，防误删）。
    pub fn soft_delete_item(&self, id: &str, source: &str) -> Result<()> {
        let conn = open_cloud_safe_sqlite(&self.vault_path)?;
        let now = Utc::now().to_rfc3339();
        let tx = conn.unchecked_transaction()?;
        record_history_snapshot(&tx, id, "delete", source, &now)?;
        let changed = tx.execute(
            "UPDATE vault_items SET is_deleted = 1, updated_at = ?1 WHERE id = ?2",
            params![now, id],
        )?;
        if changed == 0 {
            return Err(KeyVaultError::NotFound(id.to_string()));
        }
        tx.commit()?;
        Ok(())
    }

    /// 从回收站恢复软删除记录。
    pub fn restore_deleted_item(&self, id: &str, source: &str) -> Result<VaultItemSummary> {
        let conn = open_cloud_safe_sqlite(&self.vault_path)?;
        let now = Utc::now().to_rfc3339();
        let tx = conn.unchecked_transaction()?;
        record_history_snapshot(&tx, id, "restore", source, &now)?;
        let changed = tx.execute(
            "UPDATE vault_items SET is_deleted = 0, updated_at = ?1 WHERE id = ?2",
            params![now, id],
        )?;
        if changed == 0 {
            return Err(KeyVaultError::NotFound(id.to_string()));
        }
        tx.commit()?;
        self.get_item(id)
    }

    /// 查询历史变更快照（支持指定单个 `item_id` 或查看全局最近变更）。
    pub fn list_history(&self, item_id: Option<&str>, limit: usize) -> Result<Vec<HistoryEntry>> {
        let conn = open_cloud_safe_sqlite(&self.vault_path)?;
        let effective_limit = limit.clamp(1, 200) as i64;
        let mut out = Vec::new();

        if let Some(iid) = item_id {
            let mut stmt = conn.prepare(
                "SELECT history_id, item_id, action, source, mode, snapshot_meta, snapshot_custom_pwd, snapshot_totp, recorded_at
                 FROM item_history WHERE item_id = ?1 ORDER BY recorded_at DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![iid, effective_limit], read_history_row)?;
            for r in rows {
                let raw = r?;
                let meta = self.decrypt_item_meta(&raw.1, &raw.5)?;
                out.push(HistoryEntry {
                    history_id: raw.0,
                    item_id: raw.1,
                    action: raw.2,
                    source: raw.3,
                    mode: PasswordMode::from_db(&raw.4),
                    meta,
                    has_custom_password: raw.6.as_ref().is_some_and(|b| !b.is_empty()),
                    has_totp: raw.7.as_ref().is_some_and(|b| !b.is_empty()),
                    recorded_at: raw.8,
                });
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT history_id, item_id, action, source, mode, snapshot_meta, snapshot_custom_pwd, snapshot_totp, recorded_at
                 FROM item_history ORDER BY recorded_at DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![effective_limit], read_history_row)?;
            for r in rows {
                let raw = r?;
                let meta = self.decrypt_item_meta(&raw.1, &raw.5)?;
                out.push(HistoryEntry {
                    history_id: raw.0,
                    item_id: raw.1,
                    action: raw.2,
                    source: raw.3,
                    mode: PasswordMode::from_db(&raw.4),
                    meta,
                    has_custom_password: raw.6.as_ref().is_some_and(|b| !b.is_empty()),
                    has_totp: raw.7.as_ref().is_some_and(|b| !b.is_empty()),
                    recorded_at: raw.8,
                });
            }
        }
        Ok(out)
    }

    /// 回滚指定记录至某一条历史快照版本。
    pub fn rollback_to_history(&self, history_id: &str, source: &str) -> Result<VaultItemSummary> {
        let conn = open_cloud_safe_sqlite(&self.vault_path)?;
        let snap = conn
            .query_row(
                "SELECT item_id, mode, snapshot_meta, snapshot_custom_pwd, snapshot_totp FROM item_history WHERE history_id = ?1",
                params![history_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, Option<Vec<u8>>>(3)?,
                        row.get::<_, Option<Vec<u8>>>(4)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| KeyVaultError::NotFound(format!("历史快照不存在: {history_id}")))?;

        let (item_id, mode, snapshot_meta, snapshot_custom_pwd, snapshot_totp) = snap;
        let now = Utc::now().to_rfc3339();
        let tx = conn.unchecked_transaction()?;
        record_history_snapshot(&tx, &item_id, "pre_rollback", source, &now)?;
        tx.execute(
            "UPDATE vault_items SET mode = ?1, encrypted_meta = ?2, custom_pwd_cipher = ?3, totp_cipher = ?4, is_deleted = 0, updated_at = ?5 WHERE id = ?6",
            params![mode, snapshot_meta, snapshot_custom_pwd, snapshot_totp, now, item_id],
        )?;
        tx.commit()?;

        self.get_item(&item_id)
    }

    /// 计算或解密某条记录的网站密码（仅限桌面端 UI 或浏览器扩展在已解锁主密码时调用；MCP 严禁暴露明文）。
    pub fn resolve_item_password(&self, id: &str) -> Result<Zeroizing<String>> {
        let unlocked = self.unlocked.as_ref().ok_or(KeyVaultError::VaultLocked)?;
        let conn = open_cloud_safe_sqlite(&self.vault_path)?;
        let row = conn
            .query_row(
                "SELECT mode, encrypted_meta, custom_pwd_cipher FROM vault_items WHERE id = ?1 AND is_deleted = 0",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| KeyVaultError::NotFound(id.to_string()))?;

        let (mode_str, enc_meta, custom_cipher) = row;
        let meta = self.decrypt_item_meta(id, &enc_meta)?;

        match PasswordMode::from_db(&mode_str) {
            PasswordMode::Derived => {
                let pwd = derive_site_password(
                    &DeriveParams {
                        web_addr: &meta.web_addr,
                        login_name: &meta.login_name,
                        password_length: &meta.password_length,
                        allow_spec: &meta.allow_spec,
                        key_type: &meta.key_type,
                        update_time: meta.update_time,
                    },
                    &unlocked.master_password,
                )?;
                Ok(Zeroizing::new(pwd))
            }
            PasswordMode::Custom => {
                let blob = custom_cipher.ok_or_else(|| {
                    KeyVaultError::Crypto("该自定义密码记录缺少加密密文".to_string())
                })?;
                let plain = decrypt_aead(&unlocked.master_key, &blob, id.as_bytes())?;
                let s = String::from_utf8(plain)
                    .map_err(|_| KeyVaultError::Crypto("自定义密码 UTF-8 解码失败".to_string()))?;
                Ok(Zeroizing::new(s))
            }
        }
    }

    /// 导入兼容 `demo.json` 的 JSON 文本（自动支持单个 JSON 对象或数组，兼容 UTF-8 BOM）。
    pub fn import_legacy_json(&self, json_text: &str, source: &str) -> Result<usize> {
        let trimmed = json_text.trim_start_matches('\u{feff}').trim();
        let records: Vec<LegacyJsonRecord> = if trimmed.starts_with('[') {
            serde_json::from_str(trimmed)?
        } else {
            let single: LegacyJsonRecord = serde_json::from_str(trimmed)?;
            vec![single]
        };

        let mut count = 0usize;
        for rec in records {
            let meta = rec.into_item_meta();
            if meta.web_name.trim().is_empty() && meta.web_addr.trim().is_empty() {
                continue;
            }
            self.create_derived_item(meta, source)?;
            count += 1;
        }
        Ok(count)
    }

    /// 导出脱敏元数据为兼容 `demo.json` 的标准 JSON 数组（不含任何密码明文或自定义密码密文）。
    pub fn export_legacy_json(&self) -> Result<String> {
        let items = self.list_items(false)?;
        let exported: Vec<LegacyJsonRecord> =
            items.iter().map(LegacyJsonRecord::from_summary).collect();
        Ok(serde_json::to_string_pretty(&exported)?)
    }

    fn encrypt_item_meta(&self, id: &str, meta: &ItemMeta) -> Result<Vec<u8>> {
        let json_bytes = serde_json::to_vec(meta)?;
        encrypt_aead(&self.vault_key, &json_bytes, id.as_bytes())
    }

    fn decrypt_item_meta(&self, id: &str, blob: &[u8]) -> Result<ItemMeta> {
        let plain = decrypt_aead(&self.vault_key, blob, id.as_bytes())?;
        Ok(serde_json::from_slice(&plain)?)
    }

    /// 根据 `TotpUpdate` 决定保持 (`None`)、清除 (`Some(None)`) 还是加密更新 (`Some(Some(blob))`)。
    fn prepare_totp_cipher_update(
        &self,
        id: &str,
        update: &TotpUpdate,
    ) -> Result<Option<Option<Vec<u8>>>> {
        match update {
            TotpUpdate::Keep => Ok(None),
            TotpUpdate::Clear => Ok(Some(None)),
            TotpUpdate::Set(raw) => {
                let unlocked = self.unlocked.as_ref().ok_or(KeyVaultError::VaultLocked)?;
                let cfg = parse_totp_input(raw)?;
                let blob = encrypt_totp_config(&unlocked.master_key, id, &cfg)?;
                Ok(Some(Some(blob)))
            }
        }
    }

    fn load_item_totp_config(&self, id: &str) -> Result<Option<TotpConfig>> {
        let conn = open_cloud_safe_sqlite(&self.vault_path)?;
        let row: Option<Option<Vec<u8>>> = conn
            .query_row(
                "SELECT totp_cipher FROM vault_items WHERE id = ?1 AND is_deleted = 0",
                params![id],
                |row| row.get(0),
            )
            .optional()?;

        let totp_cipher = row.ok_or_else(|| KeyVaultError::NotFound(id.to_string()))?;
        let Some(blob) = totp_cipher.filter(|b| !b.is_empty()) else {
            return Ok(None);
        };

        let unlocked = self.unlocked.as_ref().ok_or(KeyVaultError::VaultLocked)?;
        let cfg = decrypt_totp_config(&unlocked.master_key, id, &blob)?;
        Ok(Some(cfg))
    }
}

fn totp_aad(id: &str) -> Vec<u8> {
    format!("{id}:totp").into_bytes()
}

fn encrypt_totp_config(
    master_key: &DerivedKey,
    id: &str,
    cfg: &TotpConfig,
) -> Result<Vec<u8>> {
    let json_bytes = Zeroizing::new(serde_json::to_vec(cfg)?);
    encrypt_aead(master_key, &json_bytes, &totp_aad(id))
}

fn decrypt_totp_config(
    master_key: &DerivedKey,
    id: &str,
    blob: &[u8],
) -> Result<TotpConfig> {
    let plain = Zeroizing::new(decrypt_aead(master_key, blob, &totp_aad(id))?);
    Ok(serde_json::from_slice(&plain)?)
}

type RawHistoryRow = (
    String,
    String,
    String,
    String,
    String,
    Vec<u8>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    String,
);

fn read_history_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawHistoryRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
    ))
}

fn record_history_snapshot(
    conn: &Connection,
    item_id: &str,
    action: &str,
    source: &str,
    recorded_at: &str,
) -> Result<()> {
    let existing = conn
        .query_row(
            "SELECT mode, encrypted_meta, custom_pwd_cipher, totp_cipher FROM vault_items WHERE id = ?1",
            params![item_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                ))
            },
        )
        .optional()?;

    if let Some((mode, enc_meta, custom_pwd, totp_cipher)) = existing {
        let history_id = Uuid::now_v7().to_string();
        conn.execute(
            "INSERT INTO item_history (history_id, item_id, action, source, mode, snapshot_meta, snapshot_custom_pwd, snapshot_totp, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                history_id,
                item_id,
                action,
                source,
                mode,
                enc_meta,
                custom_pwd,
                totp_cipher,
                recorded_at
            ],
        )?;
    }
    Ok(())
}

fn is_subdomain_match(host_a: &str, host_b: &str) -> bool {
    // 仅对常规域名启用子域名后缀匹配，避免纯 IPv4 地址误匹配后缀
    if host_a.chars().all(|c| c.is_ascii_digit() || c == '.')
        || host_b.chars().all(|c| c.is_ascii_digit() || c == '.')
    {
        return false;
    }
    host_b.ends_with(&format!(".{host_a}")) || host_a.ends_with(&format!(".{host_b}"))
}

fn normalize_meta(meta: &mut ItemMeta) -> Result<()> {
    meta.web_name = meta.web_name.trim().to_string();
    meta.web_addr = meta.web_addr.trim().to_string();
    meta.login_name = meta.login_name.trim().to_string();
    if meta.web_name.is_empty() && meta.web_addr.is_empty() {
        return Err(KeyVaultError::InvalidInput(
            "网站名称与网址不能同时为空".to_string(),
        ));
    }
    if meta.web_name.is_empty() {
        meta.web_name = extract_hostname_or_raw(&meta.web_addr);
    }
    // 规范化并去重关联别名列表
    let mut dedup_aliases: Vec<String> = Vec::new();
    for raw_alias in &meta.alias_addrs {
        let trimmed = raw_alias.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !dedup_aliases
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(trimmed))
        {
            dedup_aliases.push(trimmed.to_string());
        }
    }
    meta.alias_addrs = dedup_aliases;

    if meta.password_length.is_empty() {
        meta.password_length = "811".to_string();
    }
    if meta.update_time == 0 {
        meta.update_time = 1;
    }
    Ok(())
}

pub(crate) fn open_cloud_safe_sqlite(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    // 云盘同步场景禁用 WAL，强制使用单文件事务日志避免 -wal/-shm 同步撕裂
    conn.pragma_update(None, "journal_mode", "DELETE")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    Ok(conn)
}

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS vault_meta (
            key TEXT PRIMARY KEY,
            value BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS vault_items (
            id TEXT PRIMARY KEY,
            mode TEXT NOT NULL,
            encrypted_meta BLOB NOT NULL,
            custom_pwd_cipher BLOB,
            totp_cipher BLOB,
            is_deleted INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS item_history (
            history_id TEXT PRIMARY KEY,
            item_id TEXT NOT NULL,
            action TEXT NOT NULL,
            source TEXT NOT NULL,
            mode TEXT NOT NULL,
            snapshot_meta BLOB NOT NULL,
            snapshot_custom_pwd BLOB,
            snapshot_totp BLOB,
            recorded_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_item_history_item_id ON item_history(item_id);",
    )?;
    ensure_column(conn, "vault_items", "totp_cipher", "BLOB")?;
    ensure_column(conn, "item_history", "snapshot_totp", "BLOB")?;
    Ok(())
}

fn ensure_column(conn: &Connection, table: &str, column: &str, col_type: &str) -> Result<()> {
    let exists = {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
        let mut found = false;
        for c in cols {
            if c? == column {
                found = true;
                break;
            }
        }
        found
    };
    if exists {
        return Ok(());
    }
    conn.execute(
        &format!("ALTER TABLE {table} ADD COLUMN {column} {col_type}"),
        [],
    )?;
    Ok(())
}

fn upsert_meta(conn: &Connection, key: &str, value: &[u8]) -> Result<()> {
    conn.execute(
        "INSERT INTO vault_meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

fn get_meta(conn: &Connection, key: &str) -> Result<Vec<u8>> {
    conn.query_row(
        "SELECT value FROM vault_meta WHERE key = ?1",
        params![key],
        |row| row.get(0),
    )
    .optional()?
    .ok_or_else(|| KeyVaultError::Crypto(format!("保险库缺少关键元数据头: {key}")))
}

fn to_salt_array(raw: &[u8]) -> Result<[u8; SALT_LEN]> {
    if raw.len() != SALT_LEN {
        return Err(KeyVaultError::Crypto("盐值长度不合法".to_string()));
    }
    let mut arr = [0u8; SALT_LEN];
    arr.copy_from_slice(raw);
    Ok(arr)
}
