use serde::{de, Deserialize, Deserializer, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PasswordMode {
    Derived,
    Custom,
}

impl PasswordMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            PasswordMode::Derived => "derived",
            PasswordMode::Custom => "custom",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "custom" => PasswordMode::Custom,
            _ => PasswordMode::Derived,
        }
    }
}

/// 站点条目的非密码元数据（由系统密钥环中的保险库密钥加密保护）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemMeta {
    pub web_name: String,
    pub web_addr: String,
    pub login_name: String,
    #[serde(default = "default_password_length")]
    pub password_length: String,
    #[serde(default)]
    pub allow_spec: String,
    #[serde(default)]
    pub key_type: String,
    #[serde(default = "default_update_time")]
    pub update_time: u32,
    #[serde(default)]
    pub memo: String,
    #[serde(default)]
    pub web_icon: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub favorite: bool,
}

fn default_password_length() -> String {
    "811".to_string()
}

fn default_update_time() -> u32 {
    1
}

impl Default for ItemMeta {
    fn default() -> Self {
        Self {
            web_name: String::new(),
            web_addr: String::new(),
            login_name: String::new(),
            password_length: default_password_length(),
            allow_spec: String::new(),
            key_type: String::new(),
            update_time: default_update_time(),
            memo: String::new(),
            web_icon: String::new(),
            category: String::new(),
            favorite: false,
        }
    }
}

/// 脱敏后的条目摘要（供桌面端列表与 MCP 安全使用，绝不包含密码明文或固定密码密文）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultItemSummary {
    pub id: String,
    pub mode: PasswordMode,
    pub meta: ItemMeta,
    pub has_custom_password: bool,
    pub is_deleted: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// 历史快照记录（用于审计与防 AI/人工误改误删一键回滚）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    pub history_id: String,
    pub item_id: String,
    pub action: String,
    pub source: String,
    pub mode: PasswordMode,
    pub meta: ItemMeta,
    pub has_custom_password: bool,
    pub recorded_at: String,
}

/// 兼容旧版 `demo.json` 及导出 JSON 的数据结构（同时支持单对象或数组导入）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyJsonRecord {
    #[serde(rename = "enName", default)]
    pub en_name: String,
    #[serde(rename = "cnName", default)]
    pub cn_name: String,
    #[serde(rename = "webAddr", default)]
    pub web_addr: String,
    #[serde(rename = "userID", default)]
    pub user_id: String,
    #[serde(
        rename = "updateTime",
        default = "default_update_time",
        deserialize_with = "deserialize_u32_flexible"
    )]
    pub update_time: u32,
    #[serde(rename = "keyLen", default = "default_password_length")]
    pub key_len: String,
    #[serde(rename = "allowSpec", default)]
    pub allow_spec: String,
    #[serde(rename = "keyType", default)]
    pub key_type: String,
    #[serde(rename = "webIcon", default)]
    pub web_icon: String,
    #[serde(rename = "Memo", default)]
    pub memo: String,
}

impl LegacyJsonRecord {
    pub fn into_item_meta(self) -> ItemMeta {
        let combined_name = match (self.en_name.trim(), self.cn_name.trim()) {
            ("", "") => String::new(),
            (en, "") => en.to_string(),
            ("", cn) => cn.to_string(),
            (en, cn) => format!("{en}{cn}"),
        };
        ItemMeta {
            web_name: combined_name,
            web_addr: self.web_addr,
            login_name: self.user_id,
            password_length: if self.key_len.trim().is_empty() {
                default_password_length()
            } else {
                self.key_len
            },
            allow_spec: self.allow_spec,
            key_type: self.key_type,
            update_time: if self.update_time == 0 {
                1
            } else {
                self.update_time
            },
            memo: self.memo,
            web_icon: self.web_icon,
            category: String::new(),
            favorite: false,
        }
    }

    pub fn from_summary(item: &VaultItemSummary) -> Self {
        Self {
            en_name: item.meta.web_name.clone(),
            cn_name: String::new(),
            web_addr: item.meta.web_addr.clone(),
            user_id: item.meta.login_name.clone(),
            update_time: item.meta.update_time,
            key_len: item.meta.password_length.clone(),
            allow_spec: item.meta.allow_spec.clone(),
            key_type: item.meta.key_type.clone(),
            web_icon: item.meta.web_icon.clone(),
            memo: item.meta.memo.clone(),
        }
    }
}

fn deserialize_u32_flexible<'de, D>(deserializer: D) -> std::result::Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StrOrNum {
        Num(u32),
        Str(String),
    }

    match StrOrNum::deserialize(deserializer)? {
        StrOrNum::Num(n) => Ok(if n == 0 { 1 } else { n }),
        StrOrNum::Str(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(1);
            }
            trimmed
                .parse::<u32>()
                .map(|n| if n == 0 { 1 } else { n })
                .map_err(de::Error::custom)
        }
    }
}
