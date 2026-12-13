use thiserror::Error;

#[derive(Debug, Error)]
pub enum KeyVaultError {
    #[error("无效的主密码（主密码校验指纹不匹配）")]
    InvalidMasterPassword,

    #[error("无效的保险库密钥（无法解密保险库元数据；旧版升级库请填原配置文件密码，而非主密码）")]
    InvalidVaultKey,

    #[error("保险库尚未解锁，请先输入主密码")]
    VaultLocked,

    #[error("密码派生失败：{0}")]
    PasswordGeneration(String),

    #[error("密码学处理错误：{0}")]
    Crypto(String),

    #[error("数据库操作错误：{0}")]
    Database(#[from] rusqlite::Error),

    #[error("序列化/反序列化错误：{0}")]
    Serialization(#[from] serde_json::Error),

    #[error("系统密钥环访问错误：{0}")]
    Keyring(String),

    #[error("文件读写错误：{0}")]
    Io(#[from] std::io::Error),

    #[error("记录不存在：{0}")]
    NotFound(String),

    #[error("参数校验失败：{0}")]
    InvalidInput(String),
}

pub type Result<T> = std::result::Result<T, KeyVaultError>;
