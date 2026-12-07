use keyvault_core::{
    decode_totp_qr_base64, register_chrome_and_edge_host, AppLocalConfig, ItemMeta, KeyVaultError,
    OsKeyringStore, Result, SecretStore, TotpCode, TotpUpdate, VaultSession,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[derive(Debug, Deserialize)]
struct NmRequest {
    #[serde(default)]
    request_id: Value,
    action: String,
    #[serde(default)]
    payload: Value,
}

struct HostState {
    config: AppLocalConfig,
    session: Option<VaultSession>,
    last_activity: Instant,
    skip_config_reload: bool,
}

impl HostState {
    fn new() -> Self {
        let cfg_path = AppLocalConfig::default_config_path();
        let config = AppLocalConfig::load_from(&cfg_path).unwrap_or_default();
        Self {
            config,
            session: None,
            last_activity: Instant::now(),
            skip_config_reload: false,
        }
    }

    fn reload_config(&mut self) {
        if self.skip_config_reload {
            return;
        }
        let cfg_path = AppLocalConfig::default_config_path();
        if let Ok(cfg) = AppLocalConfig::load_from(&cfg_path) {
            self.config = cfg;
        }
    }

    fn enforce_auto_lock(&mut self) {
        let timeout_mins = self.config.auto_lock_minutes;
        if timeout_mins > 0
            && self.last_activity.elapsed() > Duration::from_secs(u64::from(timeout_mins) * 60)
        {
            if let Some(sess) = self.session.as_mut() {
                sess.lock_master();
            }
        }
    }

    fn ensure_vault_loaded(&mut self) -> Result<&mut VaultSession> {
        self.reload_config();
        let active = self.config.active_vault().cloned().ok_or_else(|| {
            KeyVaultError::NotFound("尚未在 KeyVault 桌面端绑定默认保险库文件".to_string())
        })?;

        let target_path = PathBuf::from(&active.path);
        let needs_open = match &self.session {
            Some(s) => s.vault_path() != target_path,
            None => true,
        };

        if needs_open {
            let vault_id = VaultSession::peek_vault_id(&target_path)?;
            let secret: Zeroizing<String> = match OsKeyringStore.load_vault_secret(&vault_id)? {
                Some(s) => s,
                None => {
                    return Err(KeyVaultError::Keyring(
                        "本机系统密钥环中未找到该保险库的解密密钥，请先在桌面端绑定".to_string(),
                    ))
                }
            };
            self.session = Some(VaultSession::open_with_vault_secret(&target_path, &secret)?);
        }

        self.enforce_auto_lock();
        self.last_activity = Instant::now();
        Ok(self.session.as_mut().unwrap())
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--register") {
        if let Err(e) = run_cli_register() {
            eprintln!("注册 Chrome/Edge Native Messaging 失败: {e}");
            std::process::exit(1);
        }
        return;
    }

    let mut state = HostState::new();
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();

    while let Ok(Some(raw_msg)) = read_native_message(&mut stdin) {
        let resp = match serde_json::from_slice::<NmRequest>(&raw_msg) {
            Ok(req) => {
                let req_id = req.request_id.clone();
                match handle_action(&mut state, &req.action, &req.payload) {
                    Ok(data) => json!({
                        "requestId": req_id,
                        "ok": true,
                        "data": data
                    }),
                    Err(err) => json!({
                        "requestId": req_id,
                        "ok": false,
                        "error": err.to_string()
                    }),
                }
            }
            Err(e) => json!({
                "requestId": Value::Null,
                "ok": false,
                "error": format!("请求 JSON 格式错误: {e}")
            }),
        };

        if write_native_message(&mut stdout, &resp).is_err() {
            break;
        }
    }
}

fn run_cli_register() -> Result<()> {
    let current_exe = std::env::current_exe()?;
    let cfg_path = AppLocalConfig::default_config_path();
    let cfg = AppLocalConfig::load_from(&cfg_path).unwrap_or_default();
    let manifest_dir = cfg_path
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let paths =
        register_chrome_and_edge_host(&current_exe, &manifest_dir, &cfg.allowed_extension_ids)?;
    for p in paths {
        println!("Registered Native Messaging manifest: {}", p.display());
    }
    Ok(())
}

fn handle_action(state: &mut HostState, action: &str, payload: &Value) -> Result<Value> {
    match action {
        "status" => {
            state.reload_config();
            let Some(active) = state.config.active_vault().cloned() else {
                return Ok(json!({
                    "configured": false,
                    "unlocked": false
                }));
            };
            let auto_lock = state.config.auto_lock_minutes;
            let sess = state.ensure_vault_loaded()?;
            Ok(json!({
                "configured": true,
                "vaultName": active.name,
                "vaultPath": active.path,
                "unlocked": sess.is_master_unlocked(),
                "autoLockMinutes": auto_lock
            }))
        }
        "ping" => {
            state.reload_config();
            state.enforce_auto_lock();
            let unlocked = state
                .session
                .as_ref()
                .map(VaultSession::is_master_unlocked)
                .unwrap_or(false);
            Ok(json!({
                "unlocked": unlocked,
                "autoLockMinutes": state.config.auto_lock_minutes
            }))
        }
        "unlock" => {
            let master_pwd = Zeroizing::new(
                payload
                    .get("masterPassword")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            );
            if master_pwd.is_empty() {
                return Err(KeyVaultError::InvalidInput("请输入主密码".to_string()));
            }
            let sess = state.ensure_vault_loaded()?;
            sess.unlock_master(&master_pwd)?;
            let auto_lock = state.config.auto_lock_minutes;
            Ok(json!({
                "unlocked": true,
                "autoLockMinutes": auto_lock
            }))
        }
        "lock" => {
            if let Some(sess) = state.session.as_mut() {
                sess.lock_master();
            }
            Ok(json!({ "unlocked": false }))
        }
        "match_url" => {
            let url = payload.get("url").and_then(Value::as_str).unwrap_or("");
            let query = payload.get("query").and_then(Value::as_str).unwrap_or("");
            let sess = state.ensure_vault_loaded()?;
            let items = if !query.trim().is_empty() {
                sess.search_items(query)?
            } else {
                sess.match_items_by_url(url)?
            };
            let unlocked = sess.is_master_unlocked();
            let auto_lock = state.config.auto_lock_minutes;
            Ok(json!({
                "unlocked": unlocked,
                "autoLockMinutes": auto_lock,
                "items": items
            }))
        }
        "autofill" => {
            let id = payload
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| KeyVaultError::InvalidInput("缺少条目 id".to_string()))?;
            let (sess, auto_lock) = ensure_unlocked_for_action(state, payload)?;

            let summary = sess.get_item(id)?;
            let pwd = sess.resolve_item_password(id)?;
            let totp = sess.resolve_item_totp_optional(id)?;
            if auto_lock == 0 {
                sess.lock_master();
            }
            let unlocked = sess.is_master_unlocked();

            let mut resp = json!({
                "id": summary.id,
                "webName": summary.meta.web_name,
                "loginName": summary.meta.login_name,
                "password": &*pwd,
                "hasTotp": summary.has_totp,
                "unlocked": unlocked,
                "autoLockMinutes": auto_lock
            });
            attach_totp_fields(&mut resp, totp);
            Ok(resp)
        }
        "bind_alias_and_fill" => {
            let id = payload
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| KeyVaultError::InvalidInput("缺少条目 id".to_string()))?;
            let alias_url = payload
                .get("aliasUrl")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| KeyVaultError::InvalidInput("缺少要绑定的当前网页地址".to_string()))?;
            let (sess, auto_lock) = ensure_unlocked_for_action(state, payload)?;

            let updated = sess.add_item_alias(id, alias_url, "browser_ext")?;
            let pwd = sess.resolve_item_password(id)?;
            let totp = sess.resolve_item_totp_optional(id)?;
            if auto_lock == 0 {
                sess.lock_master();
            }
            let unlocked = sess.is_master_unlocked();

            let mut resp = json!({
                "id": updated.id,
                "webName": updated.meta.web_name,
                "aliasAddrs": updated.meta.alias_addrs,
                "loginName": updated.meta.login_name,
                "password": &*pwd,
                "hasTotp": updated.has_totp,
                "unlocked": unlocked,
                "autoLockMinutes": auto_lock
            });
            attach_totp_fields(&mut resp, totp);
            Ok(resp)
        }
        "create_and_fill" => {
            let (sess, auto_lock) = ensure_unlocked_for_action(state, payload)?;

            let alias_addrs: Vec<String> = payload
                .get("aliasAddrs")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();

            let meta = ItemMeta {
                web_name: payload
                    .get("webName")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                web_addr: payload
                    .get("webAddr")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                alias_addrs,
                login_name: payload
                    .get("loginName")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                password_length: payload
                    .get("passwordLength")
                    .and_then(Value::as_str)
                    .unwrap_or("811")
                    .to_string(),
                allow_spec: payload
                    .get("allowSpec")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                key_type: payload
                    .get("keyType")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                update_time: 1,
                memo: payload
                    .get("memo")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                web_icon: payload
                    .get("webIcon")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                category: String::new(),
                favorite: false,
            };

            let totp_update = match payload
                .get("totpSecret")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => TotpUpdate::Set(raw.to_string()),
                None => TotpUpdate::Keep,
            };

            let created = sess.save_derived_item_with_totp(None, meta, totp_update, "browser_ext")?;
            let pwd = sess.resolve_item_password(&created.id)?;
            let totp = sess.resolve_item_totp_optional(&created.id)?;
            if auto_lock == 0 {
                sess.lock_master();
            }
            let unlocked = sess.is_master_unlocked();

            let mut resp = json!({
                "item": created,
                "loginName": created.meta.login_name,
                "password": &*pwd,
                "hasTotp": created.has_totp,
                "unlocked": unlocked,
                "autoLockMinutes": auto_lock
            });
            attach_totp_fields(&mut resp, totp);
            Ok(resp)
        }
        "totp" => {
            let id = payload
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| KeyVaultError::InvalidInput("缺少条目 id".to_string()))?;
            let (sess, auto_lock) = ensure_unlocked_for_action(state, payload)?;

            let summary = sess.get_item(id)?;
            let totp = sess.generate_item_totp(id)?;
            if auto_lock == 0 {
                sess.lock_master();
            }
            let unlocked = sess.is_master_unlocked();

            Ok(json!({
                "id": summary.id,
                "webName": summary.meta.web_name,
                "totpCode": totp.code,
                "totpRemainingSeconds": totp.remaining_seconds,
                "totpPeriod": totp.period,
                "digits": totp.digits,
                "unlocked": unlocked,
                "autoLockMinutes": auto_lock
            }))
        }
        "decode_totp_qr" => {
            let raw_b64 = Zeroizing::new(
                payload
                    .get("imageBase64")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            );
            if raw_b64.trim().is_empty() {
                return Err(KeyVaultError::InvalidInput(
                    "未收到二维码图片数据".to_string(),
                ));
            }
            let decoded = decode_totp_qr_base64(&raw_b64)?;
            Ok(json!({
                "totpInput": decoded.totp_input,
                "issuer": decoded.issuer,
                "account": decoded.account,
                "digits": decoded.digits,
                "period": decoded.period,
                "algorithm": decoded.algorithm,
            }))
        }
        _ => Err(KeyVaultError::InvalidInput(format!("未知指令: {action}"))),
    }
}

fn ensure_unlocked_for_action<'a>(
    state: &'a mut HostState,
    payload: &Value,
) -> Result<(&'a mut VaultSession, u32)> {
    let inline_master = payload
        .get("masterPassword")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_string()));

    state.reload_config();
    let auto_lock = state.config.auto_lock_minutes;
    let sess = state.ensure_vault_loaded()?;
    if !sess.is_master_unlocked() {
        if let Some(mp) = inline_master {
            sess.unlock_master(&mp)?;
        } else {
            return Err(KeyVaultError::VaultLocked);
        }
    }
    Ok((sess, auto_lock))
}

fn attach_totp_fields(resp: &mut Value, totp: Option<TotpCode>) {
    if let Some(t) = totp {
        resp["totpCode"] = json!(t.code);
        resp["totpRemainingSeconds"] = json!(t.remaining_seconds);
        resp["totpPeriod"] = json!(t.period);
    }
}

fn read_native_message<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_bytes = [0u8; 4];
    match reader.read_exact(&mut len_bytes) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let msg_len = u32::from_le_bytes(len_bytes) as usize;
    if msg_len == 0 || msg_len > 10 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid Native Messaging payload size",
        ));
    }
    let mut buf = vec![0u8; msg_len];
    reader.read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn write_native_message<W: Write>(writer: &mut W, value: &Value) -> io::Result<()> {
    let payload = serde_json::to_vec(value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let len_bytes = (payload.len() as u32).to_le_bytes();
    writer.write_all(&len_bytes)?;
    writer.write_all(&payload)?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn native_messaging_length_prefixed_framing_roundtrip() {
        let mut wire = Vec::new();
        let original = json!({
            "request_id": 42,
            "action": "status",
            "payload": {}
        });
        write_native_message(&mut wire, &original).unwrap();

        // 验证前 4 字节为小端序长度前缀
        let expected_len = (wire.len() - 4) as u32;
        assert_eq!(&wire[..4], &expected_len.to_le_bytes());

        let mut cursor = std::io::Cursor::new(wire);
        let decoded_bytes = read_native_message(&mut cursor).unwrap().unwrap();
        let decoded: Value = serde_json::from_slice(&decoded_bytes).unwrap();
        assert_eq!(decoded["request_id"], 42);
        assert_eq!(decoded["action"], "status");
    }

    #[test]
    fn ping_preserves_idle_timer_and_enforces_auto_lock() {
        let dir = std::env::temp_dir().join(format!(
            "keyvault_nm_ping_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("test.keyvault.db");
        let sess = VaultSession::create_new(
            &vault_path,
            "VaultSecret_Placeholder",
            "MasterPassword_Placeholder",
        )
        .unwrap();
        assert!(sess.is_master_unlocked());

        let initial_activity = Instant::now() - Duration::from_secs(10);
        let mut state = HostState {
            config: AppLocalConfig {
                auto_lock_minutes: 1,
                ..Default::default()
            },
            session: Some(sess),
            last_activity: initial_activity,
            skip_config_reload: true,
        };

        state.enforce_auto_lock();
        assert!(state.session.as_ref().unwrap().is_master_unlocked());
        // 确保未重置空闲计时起点
        assert_eq!(state.last_activity, initial_activity);

        // 模拟空闲超过 1 分钟后触发自动锁定
        state.last_activity = Instant::now() - Duration::from_secs(61);
        state.enforce_auto_lock();
        assert!(!state.session.as_ref().unwrap().is_master_unlocked());
    }

    #[test]
    fn autofill_bind_alias_create_and_standalone_totp_actions() {
        let dir = std::env::temp_dir().join(format!(
            "keyvault_nm_totp_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("totp_nm.keyvault.db");
        let master = "MasterPwd_NM_Test_2026!";
        let sess = VaultSession::create_new(&vault_path, "VaultSecret_NM", master).unwrap();

        let item = sess
            .save_derived_item_with_totp(
                None,
                ItemMeta {
                    web_name: "GitHub".to_string(),
                    web_addr: "https://github.com".to_string(),
                    login_name: "octocat".to_string(),
                    ..Default::default()
                },
                TotpUpdate::Set("JBSWY3DPEHPK3PXP".to_string()),
                "test",
            )
            .unwrap();
        let no_totp_item = sess
            .create_derived_item(
                ItemMeta {
                    web_name: "PlainSite".to_string(),
                    web_addr: "https://plain.example.com".to_string(),
                    login_name: "user1".to_string(),
                    ..Default::default()
                },
                "test",
            )
            .unwrap();

        let mut cfg = AppLocalConfig {
            auto_lock_minutes: 15,
            ..Default::default()
        };
        cfg.upsert_vault(
            sess.vault_id().to_string(),
            "test".to_string(),
            vault_path.to_string_lossy().to_string(),
        );

        let mut state = HostState {
            config: cfg,
            session: Some(sess),
            last_activity: Instant::now(),
            skip_config_reload: true,
        };

        // 1. 端到端验证 autofill：含 2FA 的记录返回 totpCode 与剩余秒数
        let fill_with_totp = handle_action(&mut state, "autofill", &json!({ "id": item.id })).unwrap();
        assert_eq!(fill_with_totp["hasTotp"], true);
        let code = fill_with_totp["totpCode"].as_str().unwrap();
        assert_eq!(code.len(), 6);
        let rem = fill_with_totp["totpRemainingSeconds"].as_u64().unwrap();
        assert!((1..=30).contains(&rem));
        assert_eq!(fill_with_totp["totpPeriod"], 30);

        // 无 2FA 记录的 autofill 不应返回 totpCode
        let fill_plain =
            handle_action(&mut state, "autofill", &json!({ "id": no_totp_item.id })).unwrap();
        assert_eq!(fill_plain["hasTotp"], false);
        assert!(fill_plain.get("totpCode").is_none());

        // 2. 端到端验证 bind_alias_and_fill 也附带 TOTP 字段
        let alias_fill = handle_action(
            &mut state,
            "bind_alias_and_fill",
            &json!({ "id": item.id, "aliasUrl": "https://gist.github.com" }),
        )
        .unwrap();
        assert_eq!(alias_fill["hasTotp"], true);
        assert_eq!(alias_fill["totpCode"].as_str().unwrap().len(), 6);

        // 3. 端到端验证 create_and_fill 可选传入 totpSecret
        let created_fill = handle_action(
            &mut state,
            "create_and_fill",
            &json!({
                "webName": "Cloudflare",
                "webAddr": "https://dash.cloudflare.com",
                "loginName": "ops@example.com",
                "totpSecret": "GEZDGNBVGY3TQOJQ",
            }),
        )
        .unwrap();
        assert_eq!(created_fill["hasTotp"], true);
        assert_eq!(created_fill["totpCode"].as_str().unwrap().len(), 6);
        let created_id = created_fill["item"]["id"].as_str().unwrap().to_string();

        // 4. 端到端验证 standalone totp 动作：有 2FA 成功、无 2FA 返回 NotFound
        let standalone_totp = handle_action(&mut state, "totp", &json!({ "id": created_id })).unwrap();
        assert_eq!(standalone_totp["totpCode"].as_str().unwrap().len(), 6);
        assert_eq!(standalone_totp["digits"], 6);
        assert_eq!(standalone_totp["totpPeriod"], 30);

        assert!(matches!(
            handle_action(&mut state, "totp", &json!({ "id": no_totp_item.id })),
            Err(KeyVaultError::NotFound(_))
        ));

        // 5. 端到端验证 lock 后 totp 返回 VaultLocked，传入 inline masterPassword 后可解锁并返回动态码
        handle_action(&mut state, "lock", &json!({})).unwrap();
        assert!(matches!(
            handle_action(&mut state, "totp", &json!({ "id": item.id })),
            Err(KeyVaultError::VaultLocked)
        ));
        let unlocked_totp = handle_action(
            &mut state,
            "totp",
            &json!({ "id": item.id, "masterPassword": master }),
        )
        .unwrap();
        assert_eq!(unlocked_totp["totpCode"].as_str().unwrap().len(), 6);
        assert_eq!(unlocked_totp["unlocked"], true);

        // 6. 端到端验证 decode_totp_qr 异常图片输入拦截
        assert!(matches!(
            handle_action(&mut state, "decode_totp_qr", &json!({ "imageBase64": "" })),
            Err(KeyVaultError::InvalidInput(_))
        ));
        assert!(matches!(
            handle_action(
                &mut state,
                "decode_totp_qr",
                &json!({ "imageBase64": "data:image/png;base64,aGVsbG8=" })
            ),
            Err(KeyVaultError::InvalidInput(_))
        ));
    }
}
