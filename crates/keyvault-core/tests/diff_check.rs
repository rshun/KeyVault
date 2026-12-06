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
