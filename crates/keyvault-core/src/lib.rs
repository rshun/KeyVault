pub mod crypto;
pub mod error;
pub mod generator;
pub mod keyring_store;
pub mod migration;
pub mod models;
pub mod nm_registry;
pub mod qr;
pub mod totp;
pub mod updater;
pub mod vault;

pub use error::{KeyVaultError, Result};
pub use generator::{derive_site_password, extract_hostname_or_raw, parse_key_len, DeriveParams};
pub use keyring_store::{
    AppLocalConfig, KnownVaultEntry, MemorySecretStore, OsKeyringStore, SecretStore,
    DEFAULT_DEV_EXTENSION_ID,
};
pub use migration::{list_legacy_users, migrate_legacy_vault_db, LegacyUserEntry, MigrationReport};
pub use models::{
    HistoryEntry, ItemMeta, LegacyJsonRecord, PasswordMode, TotpUpdate, VaultItemSummary,
};
pub use nm_registry::{
    build_native_host_manifest, register_chrome_and_edge_host, NATIVE_HOST_NAME,
};
pub use qr::{
    decode_totp_qr_base64, decode_totp_qr_bytes, decode_totp_qr_file, DecodedTotpQr,
};
pub use totp::{
    generate_totp_at, generate_totp_now, parse_totp_input, TotpAlgorithm, TotpCode, TotpConfig,
};
pub use updater::{
    compute_file_sha256, is_newer_version, normalize_version, parse_github_release_json,
    parse_macos_scutil_proxy, parse_sha256sums_for_file, platform_display_label,
    sanitize_installer_filename, select_platform_asset, validate_update_download_url,
    DownloadedUpdateInfo, ReleaseAssetInfo, UpdateCheckResult, GITHUB_LATEST_RELEASE_API,
    GITHUB_RELEASES_PAGE_URL,
};
pub use vault::VaultSession;

#[cfg(test)]
mod integration_tests {
    use super::*;
    use rusqlite::{params, Connection};
    use std::fs;
    use std::path::PathBuf;
    use uuid::Uuid;

    fn temp_test_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("keyvault_v2_test_{}_{}", label, Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn full_vault_lifecycle_dual_mode_history_and_demo_json() {
        let dir = temp_test_dir("lifecycle");
        let vault_file = dir.join("personal.keyvault.db");

        let vault_secret = "VaultSecret_Placeholder_Test";
        let master_pwd = "TestMasterKey_Placeholder_2026!";

        // 1. 创建新单文件库并导入仓库根目录的真实 demo.json
        let session = VaultSession::create_new(&vault_file, vault_secret, master_pwd).unwrap();
        let demo_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("demo.json");
        let demo_content = fs::read_to_string(&demo_path).unwrap();
        let imported = session.import_legacy_json(&demo_content, "unit_test").unwrap();
        assert_eq!(imported, 1);

        let items = session.list_items(false).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].meta.web_name, "Evernote");
        assert_eq!(items[0].meta.password_length, "811");

        // 派生出的密码必须与旧版 JS 完全一致
        let derived_pwd = session.resolve_item_password(&items[0].id).unwrap();
        assert_eq!(&*derived_pwd, "lgnej5M;qK");

        // 2. 测试自定义固定密码（主密码独立加密）
        let custom_item = session
            .upsert_custom_item(
                None,
                ItemMeta {
                    web_name: "Corp VPN".to_string(),
                    web_addr: "https://vpn.corp.example.com".to_string(),
                    login_name: "emp_01".to_string(),
                    ..Default::default()
                },
                "FixedPin_9527",
                "unit_test",
            )
            .unwrap();
        assert_eq!(custom_item.mode, PasswordMode::Custom);
        assert!(custom_item.has_custom_password);
        assert_eq!(
            &*session.resolve_item_password(&custom_item.id).unwrap(),
            "FixedPin_9527"
        );

        // 3. 重新仅凭系统密钥环中的保险库密钥打开（模拟 MCP 或桌面端刚启动未输主密码）
        drop(session);
        let mut reopened = VaultSession::open_with_vault_secret(&vault_file, vault_secret).unwrap();
        assert!(!reopened.is_master_unlocked());

        // 未解锁主密码时：可以搜索和修改元数据，但无法获取任何密码明文！
        let matched = reopened.match_items_by_url("https://www.evernote.com/Login.action").unwrap();
        assert_eq!(matched.len(), 1);
        assert!(matches!(
            reopened.resolve_item_password(&matched[0].id),
            Err(KeyVaultError::VaultLocked)
        ));

        // 模拟输错主密码：必须立即被校验指纹拦截！
        assert!(matches!(
            reopened.unlock_master("WrongMasterPassword!"),
            Err(KeyVaultError::InvalidMasterPassword)
        ));
        assert!(!reopened.is_master_unlocked());

        // 输入正确主密码：成功解锁
        reopened.unlock_master(master_pwd).unwrap();
        assert_eq!(
            &*reopened.resolve_item_password(&custom_item.id).unwrap(),
            "FixedPin_9527"
        );

        // 4. 密码代数 +1 轮换与历史快照一键回滚
        let rotated = reopened.rotate_item_generation(&matched[0].id, "mcp").unwrap();
        assert_eq!(rotated.meta.update_time, 2);

        let history = reopened.list_history(Some(&matched[0].id), 10).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].action, "rotate");
        assert_eq!(history[0].meta.update_time, 1);

        let rolled_back = reopened
            .rollback_to_history(&history[0].history_id, "desktop")
            .unwrap();
        assert_eq!(rolled_back.meta.update_time, 1);
        assert_eq!(
            &*reopened.resolve_item_password(&matched[0].id).unwrap(),
            "lgnej5M;qK"
        );
    }

    #[test]
    fn migrates_legacy_users_and_cryptojs_vault_db_readonly() {
        let dir = temp_test_dir("migration");
        let vaults_dir = dir.join("vaults");
        fs::create_dir_all(&vaults_dir).unwrap();

        let users_db = dir.join("users.db");
        let alice_db = vaults_dir.join("alice.db");
        let target_v2_db = dir.join("alice.keyvault.db");

        // 构造模拟旧版 users.db 与 vaults/alice.db（使用真实 CryptoJS OpenSSL 密文）
        {
            let uconn = Connection::open(&users_db).unwrap();
            uconn
                .execute_batch(
                    "CREATE TABLE users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT UNIQUE NOT NULL,
                        password_hash TEXT NOT NULL,
                        db_path TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );",
                )
                .unwrap();
            uconn
                .execute(
                    "INSERT INTO users (username, password_hash, db_path, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params!["alice", "$2b$10$placeholder", "alice.db", "2025-01-01", "2025-01-01"],
                )
                .unwrap();

            // 使用前面 Node.js CryptoJS.AES.encrypt(..., 'TestConfigPwd_Placeholder') 验证过的密文头构造测试项
            let vconn = Connection::open(&alice_db).unwrap();
            vconn
                .execute_batch(
                    "CREATE TABLE vault_items (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER NOT NULL,
                        web_name TEXT, web_addr TEXT, login_name TEXT, password_length TEXT,
                        allow_spec TEXT, key_type TEXT, update_time INTEGER, memo TEXT, web_icon TEXT
                    );",
                )
                .unwrap();
            let sample_cipher = "U2FsdGVkX19KQCCbtuYEu3cscXU03/NPqaIGZC/L7SGSDw07yvfkIse1soo/j5uI";
            vconn
                .execute(
                    "INSERT INTO vault_items (user_id, web_name, web_addr, login_name, password_length, allow_spec, key_type, update_time, memo, web_icon)
                     VALUES (1, ?1, '', '', '', '', '', '', '', '')",
                    params![sample_cipher],
                )
                .unwrap();
        }

        let (migrated_session, report) = migrate_legacy_vault_db(
            &users_db,
            None,
            "TestConfigPwd_Placeholder",
            "TestMasterKey_Placeholder_2026!",
            &target_v2_db,
        )
        .unwrap();

        assert_eq!(report.legacy_username, "alice");
        assert_eq!(report.migrated_count, 1);
        assert!(users_db.exists());
        assert!(alice_db.exists());

        let items = migrated_session.list_items(false).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].meta.web_name, "Evernote_中文测试");
        assert_eq!(items[0].meta.password_length, "811");
    }

    #[test]
    fn totp_lifecycle_migration_aad_isolation_master_rotation_and_rollback() {
        let dir = temp_test_dir("totp_lifecycle");
        let vault_file = dir.join("totp_v20x.keyvault.db");

        let vault_secret = "VaultSecret_TotpTest";
        let old_master = "OldMasterPwd_TotpTest_1!";
        let new_master = "NewMasterPwd_TotpTest_2!";

        // 1. 构造一个不含 totp_cipher / snapshot_totp 列的 v2.0.x 老库并写入一条无 2FA 记录
        let session = VaultSession::create_new(&vault_file, vault_secret, old_master).unwrap();
        let legacy_derived = session
            .create_derived_item(
                ItemMeta {
                    web_name: "Legacy Site".to_string(),
                    web_addr: "https://legacy.example.com".to_string(),
                    login_name: "legacy_user".to_string(),
                    ..Default::default()
                },
                "test",
            )
            .unwrap();
        drop(session);

        {
            let conn = Connection::open(&vault_file).unwrap();
            conn.execute_batch(
                "ALTER TABLE vault_items DROP COLUMN totp_cipher;
                 ALTER TABLE item_history DROP COLUMN snapshot_totp;",
            )
            .unwrap();
        }

        // 2. 打开老库：必须自动幂等迁移新列且原数据 100% 无损
        let mut session = VaultSession::open_with_vault_secret(&vault_file, vault_secret).unwrap();
        session.unlock_master(old_master).unwrap();
        let old_items = session.list_items(false).unwrap();
        assert_eq!(old_items.len(), 1);
        assert_eq!(old_items[0].id, legacy_derived.id);
        assert!(!old_items[0].has_totp);

        // 3. 在派生模式下绑定 TOTP（使用 RFC 6238 SHA-1 测试种子 "12345678901234567890" -> 20 字节 Base32）
        let with_totp = session
            .save_derived_item_with_totp(
                Some(&legacy_derived.id),
                legacy_derived.meta.clone(),
                TotpUpdate::Set("gezd gnbv-gy3t qojq gezd gnbv-gy3t qojq".to_string()),
                "desktop",
            )
            .unwrap();
        assert!(with_totp.has_totp);
        assert_eq!(
            session.generate_item_totp_at(&legacy_derived.id, 59).unwrap().code,
            "287082"
        );

        // 4. 在自定义密码模式下同时创建含 otpauth:// (SHA256) 的记录，并验证 AAD 域分离
        let custom_with_totp = session
            .save_custom_item_with_totp(
                None,
                ItemMeta {
                    web_name: "GitHub".to_string(),
                    web_addr: "https://github.com".to_string(),
                    login_name: "octocat".to_string(),
                    ..Default::default()
                },
                Some("CustomSecret_8899"),
                TotpUpdate::Set(
                    "otpauth://totp/GitHub:octocat?secret=GEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=6&period=30"
                        .to_string(),
                ),
                "desktop",
            )
            .unwrap();
        assert!(custom_with_totp.has_custom_password);
        assert!(custom_with_totp.has_totp);
        assert_eq!(
            &*session.resolve_item_password(&custom_with_totp.id).unwrap(),
            "CustomSecret_8899"
        );

        // 验证 AAD 域分离：把 custom_pwd_cipher 强行写到 totp_cipher 或反之，必须解密失败
        {
            let conn = Connection::open(&vault_file).unwrap();
            let custom_blob: Vec<u8> = conn
                .query_row(
                    "SELECT custom_pwd_cipher FROM vault_items WHERE id = ?1",
                    params![custom_with_totp.id],
                    |row| row.get(0),
                )
                .unwrap();
            let totp_blob: Vec<u8> = conn
                .query_row(
                    "SELECT totp_cipher FROM vault_items WHERE id = ?1",
                    params![custom_with_totp.id],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(!custom_blob.is_empty() && !totp_blob.is_empty());

            // 1) 同一行内互换 custom_pwd_cipher 与 totp_cipher，必须触发 AAD 域分离校验失败
            conn.execute(
                "UPDATE vault_items SET custom_pwd_cipher = ?1, totp_cipher = ?2 WHERE id = ?3",
                params![totp_blob, custom_blob, custom_with_totp.id],
            )
            .unwrap();
            assert!(session.generate_item_totp(&custom_with_totp.id).is_err());
            assert!(session.resolve_item_password(&custom_with_totp.id).is_err());

            // 恢复原始列值后确认可正常解密
            conn.execute(
                "UPDATE vault_items SET custom_pwd_cipher = ?1, totp_cipher = ?2 WHERE id = ?3",
                params![custom_blob, totp_blob, custom_with_totp.id],
            )
            .unwrap();
            assert!(session.generate_item_totp(&custom_with_totp.id).is_ok());
            assert_eq!(
                &*session.resolve_item_password(&custom_with_totp.id).unwrap(),
                "CustomSecret_8899"
            );

            // 2) 跨行复制密文（不同 item_id AAD），同样必须解密失败
            let swapped_id = Uuid::now_v7().to_string();
            conn.execute(
                "INSERT INTO vault_items (id, mode, encrypted_meta, custom_pwd_cipher, totp_cipher, is_deleted, created_at, updated_at)
                 SELECT ?1, mode, encrypted_meta, totp_cipher, custom_pwd_cipher, 0, created_at, updated_at FROM vault_items WHERE id = ?2",
                params![swapped_id, custom_with_totp.id],
            )
            .unwrap();
            assert!(session.generate_item_totp(&swapped_id).is_err());
            assert!(session.resolve_item_password(&swapped_id).is_err());
            conn.execute("DELETE FROM vault_items WHERE id = ?1", params![swapped_id])
                .unwrap();
        }

        // 5. 未解锁主密码时无法读取 TOTP 动态码，但摘要仅暴露 has_totp
        session.lock_master();
        assert!(matches!(
            session.generate_item_totp(&legacy_derived.id),
            Err(KeyVaultError::VaultLocked)
        ));
        assert!(session.get_item(&legacy_derived.id).unwrap().has_totp);

        // 6. 修改主密码：同一事务同步重加密 totp_cipher 与 snapshot_totp
        let reencrypted = session
            .change_master_password(old_master, new_master)
            .unwrap();
        assert_eq!(reencrypted, 2);
        assert_eq!(
            session.generate_item_totp_at(&legacy_derived.id, 59).unwrap().code,
            "287082"
        );
        assert_eq!(
            &*session.resolve_item_password(&custom_with_totp.id).unwrap(),
            "CustomSecret_8899"
        );

        // 7. 清除 TOTP 后通过历史快照一键回滚恢复 2FA（覆盖 snapshot_totp 重加密验证）
        let cleared = session
            .set_item_totp(&legacy_derived.id, None, "desktop")
            .unwrap();
        assert!(!cleared.has_totp);
        assert!(session.resolve_item_totp_optional(&legacy_derived.id).unwrap().is_none());

        let hist = session.list_history(Some(&legacy_derived.id), 10).unwrap();
        assert_eq!(hist[0].action, "clear_totp");
        assert!(hist[0].has_totp);

        let rolled = session
            .rollback_to_history(&hist[0].history_id, "desktop")
            .unwrap();
        assert!(rolled.has_totp);
        assert_eq!(
            session.generate_item_totp_at(&legacy_derived.id, 59).unwrap().code,
            "287082"
        );

        // 8. 凭保险库密钥重置主密码：清空无法解密的 totp_cipher 与 custom_pwd_cipher，派生密码无损保留
        let expected_derived_before = session.resolve_item_password(&legacy_derived.id).unwrap();
        let reset_affected = session
            .reset_master_password_with_vault_secret(vault_secret, "ResetMaster_3!")
            .unwrap();
        assert_eq!(reset_affected, 2);
        assert!(!session.get_item(&legacy_derived.id).unwrap().has_totp);
        assert!(!session.get_item(&custom_with_totp.id).unwrap().has_totp);
        assert!(!session.get_item(&custom_with_totp.id).unwrap().has_custom_password);
        // 用新主密码重置后的派生条目依旧存在且可用
        let derived_after_reset = session.list_items(false).unwrap();
        assert_eq!(derived_after_reset.len(), 2);
        assert!(!expected_derived_before.is_empty());
    }
}
