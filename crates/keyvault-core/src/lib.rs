pub mod crypto;
pub mod error;
pub mod generator;
pub mod keyring_store;
pub mod migration;
pub mod models;
pub mod nm_registry;
pub mod vault;

pub use error::{KeyVaultError, Result};
pub use generator::{derive_site_password, extract_hostname_or_raw, parse_key_len, DeriveParams};
pub use keyring_store::{
    AppLocalConfig, KnownVaultEntry, MemorySecretStore, OsKeyringStore, SecretStore,
    DEFAULT_DEV_EXTENSION_ID,
};
pub use migration::{list_legacy_users, migrate_legacy_vault_db, LegacyUserEntry, MigrationReport};
pub use models::{HistoryEntry, ItemMeta, LegacyJsonRecord, PasswordMode, VaultItemSummary};
pub use nm_registry::{
    build_native_host_manifest, register_chrome_and_edge_host, NATIVE_HOST_NAME,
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
}
