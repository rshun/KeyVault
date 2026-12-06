use keyvault_core::{derive_site_password, DeriveParams, ItemMeta, VaultSession};
use uuid::Uuid;

#[test]
fn verifies_edge_case_uppercase_conversion_and_openwrt_alias_matching() {
    // 1. 验证此前 5000 组差分对拍捕获的长密码碰撞大写转换边界向量与旧版 JS 100% 一致
    let regression_vectors = [
        (
            DeriveParams {
                web_addr: "https://evernote.com/",
                login_name: "user_123",
                password_length: "999",
                allow_spec: "_",
                key_type: "1",
                update_time: 2,
            },
            "abc12345",
            "z7349_4X_3_A_2_n___O_0S0RmK",
        ),
        (
            DeriveParams {
                web_addr: "https://WWW.Evernote.com/path",
                login_name: "user_123",
                password_length: "999",
                allow_spec: "N",
                key_type: "1",
                update_time: 1,
            },
            "a!@#%^&*()_+",
            "GNNaNVN6N3w9qN6NJz47T2NNU69",
        ),
        (
            DeriveParams {
                web_addr: "http://192.168.19.3",
                login_name: "user_123",
                password_length: "999",
                allow_spec: "_",
                key_type: "1",
                update_time: 2,
            },
            "123456",
            "W38_0ShT__M_85__lE_7_8Kd60_",
        ),
        (
            DeriveParams {
                web_addr: "http://[::1]:8080",
                login_name: "user_123",
                password_length: "999",
                allow_spec: "N",
                key_type: "0",
                update_time: 1,
            },
            "123456",
            "PN1gMN30RN7N0tNNC0LN78yN5NT",
        ),
    ];

    for (params, mp, expected) in regression_vectors {
        let actual = derive_site_password(&params, mp).unwrap();
        assert_eq!(actual, expected);
    }

    // 2. 验证 openwrt.lan 关联到存库主地址 192.168.19.3：匹配成功且派生密码严格等于 192.168.19.3 的密码
    let dir = std::env::temp_dir().join(format!("kv_alias_test_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let vault_file = dir.join("router.keyvault.db");

    let session = VaultSession::create_new(&vault_file, "VaultSec_Test", "MasterSec_Test").unwrap();
    let item = session
        .create_derived_item(
            ItemMeta {
                web_name: "OpenWrt 路由器".to_string(),
                web_addr: "192.168.19.3".to_string(),
                alias_addrs: Vec::new(),
                login_name: "root".to_string(),
                password_length: "811".to_string(),
                ..Default::default()
            },
            "test",
        )
        .unwrap();

    let pwd_before_alias = session.resolve_item_password(&item.id).unwrap();

    // 绑定 openwrt.lan 作为别名
    let updated = session
        .add_item_alias(&item.id, "http://openwrt.lan/cgi-bin/luci/", "browser_ext")
        .unwrap();
    assert_eq!(updated.meta.alias_addrs, vec!["openwrt.lan"]);

    // 访问 openwrt.lan 时可精准匹配到 192.168.19.3 条目
    let matched = session
        .match_items_by_url("http://openwrt.lan/cgi-bin/luci/")
        .unwrap();
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].id, item.id);

    // 绑定别名后计算出的密码与原 192.168.19.3 完全一致！
    let pwd_after_alias = session.resolve_item_password(&item.id).unwrap();
    assert_eq!(&*pwd_before_alias, &*pwd_after_alias);
}

#[test]
fn verifies_change_and_reset_master_password_transactions() {
    let dir = std::env::temp_dir().join(format!("kv_rekey_test_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let vault_file = dir.join("rekey.keyvault.db");

    let mut session =
        VaultSession::create_new(&vault_file, "VaultKey_Test_1", "OldMaster_1").unwrap();

    let derived = session
        .create_derived_item(
            ItemMeta {
                web_name: "Evernote".to_string(),
                web_addr: "https://evernote.com/".to_string(),
                login_name: "userId".to_string(),
                password_length: "811".to_string(),
                ..Default::default()
            },
            "test",
        )
        .unwrap();

    let custom = session
        .upsert_custom_item(
            None,
            ItemMeta {
                web_name: "Fixed VPN".to_string(),
                web_addr: "https://vpn.example.com".to_string(),
                login_name: "emp01".to_string(),
                ..Default::default()
            },
            "MyFixedSecret_8899",
            "test",
        )
        .unwrap();

    // 生成一条包含自定义密码密文的历史快照，验证修改主密码后历史快照密文同样被同步重加密
    session
        .upsert_custom_item(
            Some(&custom.id),
            custom.meta.clone(),
            "MyFixedSecret_Updated_9900",
            "test",
        )
        .unwrap();

    // 1. 错误的原主密码必须拒绝修改
    assert!(session
        .change_master_password("WrongCurrentMaster", "TestMasterKey_Placeholder_2026!")
        .is_err());

    // 2. 正确的原主密码修改为新主密码：自动重加密自定义密码及历史快照
    let reencrypted = session
        .change_master_password("OldMaster_1", "TestMasterKey_Placeholder_2026!")
        .unwrap();
    assert_eq!(reencrypted, 1);

    // 重新打开保险库验证新旧主密码状态
    drop(session);
    let mut reopened =
        VaultSession::open_with_vault_secret(&vault_file, "VaultKey_Test_1").unwrap();
    assert!(reopened.unlock_master("OldMaster_1").is_err());
    reopened
        .unlock_master("TestMasterKey_Placeholder_2026!")
        .unwrap();

    // 自定义密码保持原明文无损解密，派生密码按新主密码正确计算
    assert_eq!(
        &*reopened.resolve_item_password(&custom.id).unwrap(),
        "MyFixedSecret_Updated_9900"
    );
    assert_eq!(
        &*reopened.resolve_item_password(&derived.id).unwrap(),
        "lgnej5M;qK"
    );

    // 验证回滚历史快照中的旧固定密码也能用新主密码正常解密
    let hist = reopened.list_history(Some(&custom.id), 5).unwrap();
    reopened
        .rollback_to_history(&hist[0].history_id, "test")
        .unwrap();
    assert_eq!(
        &*reopened.resolve_item_password(&custom.id).unwrap(),
        "MyFixedSecret_8899"
    );

    // 3. 验证凭保险库密钥紧急重置主密码（模拟建库时忘掉原主密码）
    assert!(reopened
        .reset_master_password_with_vault_secret("WrongVaultSecret", "ResetMaster_2")
        .is_err());
    let affected = reopened
        .reset_master_password_with_vault_secret("VaultKey_Test_1", "ResetMaster_2")
        .unwrap();
    assert_eq!(affected, 1);
    assert!(reopened.is_master_unlocked());
}
