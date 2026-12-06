use keyvault_core::{
    parse_key_len, AppLocalConfig, ItemMeta, KeyVaultError, OsKeyringStore, Result, SecretStore,
    VaultSession,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

fn main() {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                eprintln!("[keyvault-mcp] stdin read error: {e}");
                break;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(JsonRpcError {
                        code: -32700,
                        message: format!("Parse error: {e}"),
                    }),
                };
                let _ = write_response(&mut stdout, &err_resp);
                continue;
            }
        };

        // JSON-RPC 通知消息（无 id）无需回复
        let Some(req_id) = req.id.clone() else {
            continue;
        };

        let response = handle_request(req_id, &req.method, &req.params);
        if let Err(e) = write_response(&mut stdout, &response) {
            eprintln!("[keyvault-mcp] stdout write error: {e}");
            break;
        }
    }
}

fn write_response(stdout: &mut io::Stdout, resp: &JsonRpcResponse) -> io::Result<()> {
    let serialized = serde_json::to_string(resp)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    writeln!(stdout, "{serialized}")?;
    stdout.flush()
}

fn handle_request(id: Value, method: &str, params: &Value) -> JsonRpcResponse {
    match method {
        "initialize" => {
            let client_version = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("2024-11-05");
            JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(json!({
                    "protocolVersion": client_version,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "keyvault-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                })),
                error: None,
            }
        }
        "ping" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({})),
            error: None,
        },
        "tools/list" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({ "tools": tool_definitions() })),
            error: None,
        },
        "tools/call" => {
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            match dispatch_tool(tool_name, &args) {
                Ok(val) => {
                    let pretty = serde_json::to_string_pretty(&val).unwrap_or_default();
                    JsonRpcResponse {
                        jsonrpc: "2.0",
                        id,
                        result: Some(json!({
                            "content": [{ "type": "text", "text": pretty }],
                            "isError": false
                        })),
                        error: None,
                    }
                }
                Err(err) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{ "type": "text", "text": format!("执行失败: {err}") }],
                        "isError": true
                    })),
                    error: None,
                },
            }
        }
        _ => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32601,
                message: format!("Method not found: {method}"),
            }),
        },
    }
}

fn open_mcp_vault_session(args: &Value) -> Result<(VaultSession, AppLocalConfig)> {
    let config_path = std::env::var("KEYVAULT_CONFIG_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| AppLocalConfig::default_config_path());
    let local_cfg = AppLocalConfig::load_from(&config_path).unwrap_or_default();

    let vault_path = if let Some(explicit) = args
        .get("vaultPath")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        PathBuf::from(explicit)
    } else if let Ok(env_path) = std::env::var("KEYVAULT_FILE") {
        PathBuf::from(env_path)
    } else if let Some(active) = local_cfg.active_vault() {
        PathBuf::from(&active.path)
    } else {
        return Err(KeyVaultError::NotFound(
            "尚未绑定默认保险库文件。请先在桌面端绑定保险库，或在参数中传入 vaultPath。".to_string(),
        ));
    };

    let vault_id = VaultSession::peek_vault_id(&vault_path)?;
    let keyring = OsKeyringStore;
    let vault_secret: Zeroizing<String> = if let Ok(env_sec) =
        std::env::var("KEYVAULT_VAULT_SECRET")
    {
        if !env_sec.is_empty() {
            Zeroizing::new(env_sec)
        } else {
            load_secret_from_os_keyring(&keyring, &vault_id)?
        }
    } else {
        load_secret_from_os_keyring(&keyring, &vault_id)?
    };

    let session = VaultSession::open_with_vault_secret(&vault_path, &vault_secret)?;
    Ok((session, local_cfg))
}

fn load_secret_from_os_keyring(keyring: &OsKeyringStore, vault_id: &str) -> Result<Zeroizing<String>> {
    keyring.load_vault_secret(vault_id)?.ok_or_else(|| {
        KeyVaultError::Keyring(format!(
            "系统密钥环中未找到保险库 (vault_id={vault_id}) 的解密密钥，请先在当前电脑的 KeyVault 桌面端完成一次绑定。"
        ))
    })
}

fn dispatch_tool(name: &str, args: &Value) -> Result<Value> {
    let (session, local_cfg) = open_mcp_vault_session(args)?;

    match name {
        "vault_status" => {
            let active_items = session.list_items(false)?;
            let all_items = session.list_items(true)?;
            let deleted_count = all_items.len().saturating_sub(active_items.len());
            Ok(json!({
                "vaultId": session.vault_id(),
                "vaultPath": session.vault_path(),
                "activeItemCount": active_items.len(),
                "trashItemCount": deleted_count,
                "knownVaults": local_cfg.known_vaults,
                "securityPolicy": "MCP 仅通过系统密钥环管理站点元数据与派生规则，密码明文与 TOTP 种子零暴露"
            }))
        }
        "vault_list_items" => {
            let include_deleted = args
                .get("includeDeleted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let category_filter = args
                .get("category")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty());
            let fav_only = args
                .get("favoriteOnly")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let mut items = session.list_items(include_deleted)?;
            if let Some(cat) = category_filter {
                items.retain(|it| it.meta.category.to_lowercase() == cat);
            }
            if fav_only {
                items.retain(|it| it.meta.favorite);
            }
            Ok(json!({ "count": items.len(), "items": items }))
        }
        "vault_search_items" => {
            if let Some(url) = args
                .get("url")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                let items = session.match_items_by_url(url)?;
                return Ok(json!({ "matchedBy": "url", "count": items.len(), "items": items }));
            }
            let query = args.get("query").and_then(Value::as_str).unwrap_or("");
            let items = session.search_items(query)?;
            Ok(json!({ "matchedBy": "query", "count": items.len(), "items": items }))
        }
        "vault_get_item" => {
            let id = require_str(args, "id")?;
            let item = session.get_item(id)?;
            let rule_breakdown = parse_key_len(&item.meta.password_length);
            Ok(json!({
                "item": item,
                "ruleBreakdown": rule_breakdown
            }))
        }
        "vault_create_item" => {
            let meta = parse_meta_from_args(args, None)?;
            let created = session.create_derived_item(meta, "mcp")?;
            Ok(json!({ "message": "记录创建成功（KeyMaster 动态派生模式）", "item": created }))
        }
        "vault_update_item" => {
            let id = require_str(args, "id")?;
            let current = session.get_item(id)?;
            let updated_meta = parse_meta_from_args(args, Some(current.meta))?;
            let updated = session.update_item_meta(id, updated_meta, "mcp")?;
            Ok(json!({
                "message": "记录已更新（变更前快照已自动存入历史记录，可随时回滚）",
                "item": updated
            }))
        }
        "vault_add_alias" => {
            let id = require_str(args, "id")?;
            let alias_addr = require_str(args, "aliasAddr")?;
            let updated = session.add_item_alias(id, alias_addr, "mcp")?;
            Ok(json!({
                "message": "已成功绑定关联别名网址（不影响原主网址的密码派生计算）",
                "item": updated
            }))
        }
        "vault_rotate_password" => {
            let id = require_str(args, "id")?;
            let rotated = session.rotate_item_generation(id, "mcp")?;
            Ok(json!({
                "message": format!("已将密码更新次数轮换至第 {} 代（旧代数已存入历史快照）", rotated.meta.update_time),
                "item": rotated
            }))
        }
        "vault_delete_item" => {
            let id = require_str(args, "id")?;
            session.soft_delete_item(id, "mcp")?;
            Ok(json!({
                "message": "记录已安全移入软删除回收站（可通过 vault_restore_item 恢复）",
                "id": id
            }))
        }
        "vault_restore_item" => {
            let id = require_str(args, "id")?;
            let restored = session.restore_deleted_item(id, "mcp")?;
            Ok(json!({ "message": "记录已从回收站恢复", "item": restored }))
        }
        "vault_list_history" => {
            let item_id = args
                .get("itemId")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty());
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(20) as usize;
            let entries = session.list_history(item_id, limit)?;
            Ok(json!({ "count": entries.len(), "history": entries }))
        }
        "vault_rollback_history" => {
            let history_id = require_str(args, "historyId")?;
            let rolled = session.rollback_to_history(history_id, "mcp")?;
            Ok(json!({ "message": "已成功回滚至指定历史快照", "item": rolled }))
        }
        "vault_import_json" => {
            let json_text = require_str(args, "jsonText")?;
            let count = session.import_legacy_json(json_text, "mcp")?;
            Ok(json!({ "message": format!("成功导入 {count} 条记录"), "importedCount": count }))
        }
        "vault_export_json" => {
            let exported = session.export_legacy_json()?;
            let parsed: Value = serde_json::from_str(&exported)?;
            Ok(json!({ "records": parsed }))
        }
        _ => Err(KeyVaultError::InvalidInput(format!("未知的 MCP 工具: {name}"))),
    }
}

fn require_str<'a>(args: &'a Value, field: &str) -> Result<&'a str> {
    args.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| KeyVaultError::InvalidInput(format!("缺少必填字符串参数: {field}")))
}

fn parse_meta_from_args(args: &Value, base: Option<ItemMeta>) -> Result<ItemMeta> {
    let mut meta = base.unwrap_or_default();

    if let Some(v) = args.get("webName").and_then(Value::as_str) {
        meta.web_name = v.to_string();
    }
    if let Some(v) = args.get("webAddr").and_then(Value::as_str) {
        meta.web_addr = v.to_string();
    }
    if let Some(arr) = args.get("aliasAddrs").and_then(Value::as_array) {
        meta.alias_addrs = arr
            .iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(v) = args.get("loginName").and_then(Value::as_str) {
        meta.login_name = v.to_string();
    }
    if let Some(v) = args.get("passwordLength").and_then(Value::as_str) {
        meta.password_length = v.to_string();
    }
    if let Some(v) = args.get("allowSpec").and_then(Value::as_str) {
        meta.allow_spec = v.to_string();
    }
    if let Some(v) = args.get("keyType").and_then(Value::as_str) {
        meta.key_type = v.to_string();
    }
    if let Some(v) = args.get("updateTime").and_then(Value::as_u64) {
        meta.update_time = (v as u32).max(1);
    }
    if let Some(v) = args.get("memo").and_then(Value::as_str) {
        meta.memo = v.to_string();
    }
    if let Some(v) = args.get("webIcon").and_then(Value::as_str) {
        meta.web_icon = v.to_string();
    }
    if let Some(v) = args.get("category").and_then(Value::as_str) {
        meta.category = v.to_string();
    }
    if let Some(v) = args.get("favorite").and_then(Value::as_bool) {
        meta.favorite = v;
    }

    Ok(meta)
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "vault_status",
            "description": "查看当前 KeyVault 保险库状态、文件路径、条目统计与已注册保险库列表（不含任何密码明文）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "vaultPath": { "type": "string", "description": "可选：指定要操作的 .keyvault.db 文件路径；省略则使用默认激活库" }
                }
            }
        },
        {
            "name": "vault_list_items",
            "description": "列出保险库中的站点元数据与密码生成规则列表（严格脱敏，不含任何真实密码）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "includeDeleted": { "type": "boolean", "description": "是否包含软删除回收站中的记录（默认 false）" },
                    "category": { "type": "string", "description": "按分类筛选" },
                    "favoriteOnly": { "type": "boolean", "description": "仅返回星标收藏项" },
                    "vaultPath": { "type": "string" }
                }
            }
        },
        {
            "name": "vault_search_items",
            "description": "按关键词（网站名、域名、登录名、备注）或完整网页 URL 智能检索匹配的账号元数据。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "搜索关键词" },
                    "url": { "type": "string", "description": "可选：传入网页 URL 进行精准域名匹配" },
                    "vaultPath": { "type": "string" }
                }
            }
        },
        {
            "name": "vault_get_item",
            "description": "获取单条记录的详细元数据以及 KeyMaster 规则（如 811）的字母/大写/数字/符号位数拆解。",
            "inputSchema": {
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "string", "description": "记录 UUID" },
                    "vaultPath": { "type": "string" }
                }
            }
        },
        {
            "name": "vault_create_item",
            "description": "新建一条基于 KeyMaster 算法动态派生密码的站点记录（密码零落盘）。",
            "inputSchema": {
                "type": "object",
                "required": ["webName", "webAddr", "loginName"],
                "properties": {
                    "webName": { "type": "string", "description": "网站或服务名称，例如 Evernote" },
                    "webAddr": { "type": "string", "description": "主网址（作为 KeyMaster 密码派生的唯一基准地址，例如 192.168.19.3）" },
                    "aliasAddrs": { "type": "array", "items": { "type": "string" }, "description": "可选：关联别名网址列表（例如 [\"openwrt.lan\"]），仅用于匹配检索与填充，不影响派生密码" },
                    "loginName": { "type": "string", "description": "登录账号或邮箱" },
                    "passwordLength": { "type": "string", "description": "KeyMaster 规则码，默认 811（8字母+1数字+1符号），也可用 1222 等" },
                    "allowSpec": { "type": "string", "description": "允许的特殊字符集，留空代表默认符号集" },
                    "keyType": { "type": "string", "description": "可选密钥类型区分后缀" },
                    "updateTime": { "type": "integer", "description": "密码更新代数，默认 1" },
                    "memo": { "type": "string", "description": "备注说明" },
                    "webIcon": { "type": "string", "description": "图标 URL" },
                    "category": { "type": "string", "description": "分类标签" },
                    "favorite": { "type": "boolean", "description": "是否星标常用" },
                    "vaultPath": { "type": "string" }
                }
            }
        },
        {
            "name": "vault_update_item",
            "description": "修改已有记录的元数据或派生规则（仅需传入要修改的字段；系统会自动保存修改前历史快照以支持随时回滚）。",
            "inputSchema": {
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "string", "description": "记录 UUID" },
                    "webName": { "type": "string" },
                    "webAddr": { "type": "string", "description": "主派生基准网址（注意：修改此项会改变算法派生的密码；若仅需增加访问入口域名请使用 aliasAddrs 或 vault_add_alias）" },
                    "aliasAddrs": { "type": "array", "items": { "type": "string" }, "description": "关联别名网址列表（不影响派生密码）" },
                    "loginName": { "type": "string" },
                    "passwordLength": { "type": "string" },
                    "allowSpec": { "type": "string" },
                    "keyType": { "type": "string" },
                    "updateTime": { "type": "integer" },
                    "memo": { "type": "string" },
                    "webIcon": { "type": "string" },
                    "category": { "type": "string" },
                    "favorite": { "type": "boolean" },
                    "vaultPath": { "type": "string" }
                }
            }
        },
        {
            "name": "vault_rotate_password",
            "description": "将指定记录的密码代数 (updateTime) +1 以轮换新密码，同时自动在历史记录中备份旧代数快照。",
            "inputSchema": {
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "string", "description": "记录 UUID" },
                    "vaultPath": { "type": "string" }
                }
            }
        },
        {
            "name": "vault_add_alias",
            "description": "为已有站点追加一个关联别名网址（如将 openwrt.lan 绑定到存库主地址 192.168.19.3），支持多网址自动匹配填充且保持原派生密码不变。",
            "inputSchema": {
                "type": "object",
                "required": ["id", "aliasAddr"],
                "properties": {
                    "id": { "type": "string", "description": "记录 UUID" },
                    "aliasAddr": { "type": "string", "description": "新增的关联域名或 URL，例如 openwrt.lan" },
                    "vaultPath": { "type": "string" }
                }
            }
        },
        {
            "name": "vault_delete_item",
            "description": "将指定记录软删除移入回收站（不会物理销毁，可随时恢复）。",
            "inputSchema": {
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "string", "description": "记录 UUID" },
                    "vaultPath": { "type": "string" }
                }
            }
        },
        {
            "name": "vault_restore_item",
            "description": "将软删除回收站中的记录恢复为正常可用状态。",
            "inputSchema": {
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "string", "description": "记录 UUID" },
                    "vaultPath": { "type": "string" }
                }
            }
        },
        {
            "name": "vault_list_history",
            "description": "查看条目变更与删除的历史快照列表，支持获取 historyId 用于误操作回滚。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "itemId": { "type": "string", "description": "可选：仅查看某条记录的历史" },
                    "limit": { "type": "integer", "description": "返回条数上限，默认 20" },
                    "vaultPath": { "type": "string" }
                }
            }
        },
        {
            "name": "vault_rollback_history",
            "description": "将条目一键回滚恢复到指定的历史快照版本 (historyId)。",
            "inputSchema": {
                "type": "object",
                "required": ["historyId"],
                "properties": {
                    "historyId": { "type": "string", "description": "历史快照 UUID" },
                    "vaultPath": { "type": "string" }
                }
            }
        },
        {
            "name": "vault_import_json",
            "description": "导入兼容旧版 demo.json 的 JSON 数据（支持单对象或对象数组）。",
            "inputSchema": {
                "type": "object",
                "required": ["jsonText"],
                "properties": {
                    "jsonText": { "type": "string", "description": "JSON 字符串内容" },
                    "vaultPath": { "type": "string" }
                }
            }
        },
        {
            "name": "vault_export_json",
            "description": "将当前保险库中的全部有效站点元数据导出为兼容 demo.json 的标准 JSON 数组（不含任何密码明文）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "vaultPath": { "type": "string" }
                }
            }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use uuid::Uuid;

    #[test]
    fn mcp_crud_history_rollback_and_zero_password_exposure() {
        let dir = std::env::temp_dir().join(format!("keyvault_mcp_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("mcp_test.keyvault.db");

        let vault_secret = "McpVaultSecret_TestOnly";
        let master_secret = "SuperSensitiveMasterPwd_NeverExpose_9988!";

        let session =
            VaultSession::create_new(&vault_path, vault_secret, master_secret).unwrap();
        // 添加一条固定密码 + TOTP 记录以验证 MCP 绝不会泄露固定密码或 TOTP 种子
        session
            .save_custom_item_with_totp(
                None,
                ItemMeta {
                    web_name: "Internal Portal".to_string(),
                    web_addr: "https://portal.internal".to_string(),
                    login_name: "staff_01".to_string(),
                    ..Default::default()
                },
                Some("TopSecretFixedPwd_7766!"),
                keyvault_core::TotpUpdate::Set("JBSWY3DPEHPK3PXP".to_string()),
                "test",
            )
            .unwrap();
        drop(session);

        std::env::set_var("KEYVAULT_VAULT_SECRET", vault_secret);

        // 1. initialize & tools/list
        let init_resp = handle_request(json!(1), "initialize", &json!({"protocolVersion": "2024-11-05"}));
        assert!(init_resp.error.is_none());
        let list_tools_resp = handle_request(json!(2), "tools/list", &json!({}));
        let tools_arr = list_tools_resp.result.unwrap()["tools"].as_array().unwrap().len();
        assert!(tools_arr >= 12);

        // 2. 通过 MCP 创建派生记录
        let vault_path_str = vault_path.to_string_lossy().to_string();
        let create_out = dispatch_tool(
            "vault_create_item",
            &json!({
                "vaultPath": vault_path_str,
                "webName": "Evernote",
                "webAddr": "https://evernote.com/",
                "loginName": "userId",
                "passwordLength": "811",
                "memo": "MCP Created"
            }),
        )
        .unwrap();
        let created_id = create_out["item"]["id"].as_str().unwrap().to_string();

        // 3. 搜索与列表脱敏检查（确保既不包含主密码，也不包含派生密码、自定义固定密码或 TOTP 种子）
        let all_out = dispatch_tool("vault_list_items", &json!({ "vaultPath": vault_path_str })).unwrap();
        let serialized = serde_json::to_string(&all_out).unwrap();
        assert!(!serialized.contains(master_secret));
        assert!(!serialized.contains("TopSecretFixedPwd_7766!"));
        assert!(!serialized.contains("JBSWY3DPEHPK3PXP"));
        assert!(!serialized.contains("totpCode"));
        assert!(serialized.contains("\"hasTotp\":true"));
        assert_eq!(all_out["count"], 2);

        // 4. 轮换代数 + 历史回滚 + 软删除与恢复
        let rot_out = dispatch_tool(
            "vault_rotate_password",
            &json!({ "vaultPath": vault_path_str, "id": created_id }),
        )
        .unwrap();
        assert_eq!(rot_out["item"]["meta"]["updateTime"], 2);

        let hist_out = dispatch_tool(
            "vault_list_history",
            &json!({ "vaultPath": vault_path_str, "itemId": created_id }),
        )
        .unwrap();
        let hist_id = hist_out["history"][0]["historyId"].as_str().unwrap().to_string();

        let rb_out = dispatch_tool(
            "vault_rollback_history",
            &json!({ "vaultPath": vault_path_str, "historyId": hist_id }),
        )
        .unwrap();
        assert_eq!(rb_out["item"]["meta"]["updateTime"], 1);

        dispatch_tool(
            "vault_delete_item",
            &json!({ "vaultPath": vault_path_str, "id": created_id }),
        )
        .unwrap();
        let after_del = dispatch_tool("vault_list_items", &json!({ "vaultPath": vault_path_str })).unwrap();
        assert_eq!(after_del["count"], 1);

        dispatch_tool(
            "vault_restore_item",
            &json!({ "vaultPath": vault_path_str, "id": created_id }),
        )
        .unwrap();
        let after_restore = dispatch_tool("vault_list_items", &json!({ "vaultPath": vault_path_str })).unwrap();
        assert_eq!(after_restore["count"], 2);
    }
}
