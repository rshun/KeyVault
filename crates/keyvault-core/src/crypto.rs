use crate::error::{KeyVaultError, Result};
use aes::Aes256;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use md5::{Digest as _, Md5};
use rand::{rngs::OsRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

const BLOB_VERSION_V2: u8 = 0x02;
const NONCE_LEN: usize = 12;
pub const SALT_LEN: usize = 16;
const VERIFIER_MAGIC: &[u8] = b"KEYVAULT_V2_VERIFIER_MAGIC_OK";

pub const DOMAIN_VAULT_KEY: &[u8] = b"keyvault.v2.domain.vault-meta-key";
pub const DOMAIN_MASTER_KEY: &[u8] = b"keyvault.v2.domain.master-secret-key";

type Aes256CbcDec = cbc::Decryptor<Aes256>;

/// 驻留内存的 256-bit 派生对称密钥，离开作用域时自动物理擦除内存字节。
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DerivedKey([u8; 32]);

impl DerivedKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

pub fn generate_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// 使用 Argon2id 从口令 + 随机盐 + 域分离标签派生 32 字节密钥。
pub fn derive_key_argon2id(
    secret: &str,
    salt: &[u8; SALT_LEN],
    domain_tag: &[u8],
) -> Result<DerivedKey> {
    // m=19456 KiB (19 MiB), t=2, p=1 (OWASP 推荐参数)
    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|e| KeyVaultError::Crypto(format!("Argon2 参数初始化失败: {e}")))?;
    let argon2 = Argon2::new_with_secret(domain_tag, Algorithm::Argon2id, Version::V0x13, params)
        .map_err(|e| KeyVaultError::Crypto(format!("Argon2 域分离初始化失败: {e}")))?;

    let mut out = [0u8; 32];
    argon2
        .hash_password_into(secret.as_bytes(), salt, &mut out)
        .map_err(|e| KeyVaultError::Crypto(format!("Argon2id 密钥派生失败: {e}")))?;

    Ok(DerivedKey(out))
}

/// 使用 AES-256-GCM 认证加密，支持绑定 AAD（如记录 UUID 或配置键名）防止密文跨行替换。
pub fn encrypt_aead(key: &DerivedKey, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|e| KeyVaultError::Crypto(format!("AES-256-GCM 初始化失败: {e}")))?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| KeyVaultError::Crypto("AES-256-GCM 加密失败".to_string()))?;

    let mut out = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
    out.push(BLOB_VERSION_V2);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// 解密并校验 AES-256-GCM 认证标签与 AAD。
pub fn decrypt_aead(key: &DerivedKey, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < 1 + NONCE_LEN + 16 {
        return Err(KeyVaultError::Crypto("密文长度不足或已损坏".to_string()));
    }
    if blob[0] != BLOB_VERSION_V2 {
        return Err(KeyVaultError::Crypto(format!(
            "不支持的密文版本标识: {}",
            blob[0]
        )));
    }

    let nonce = Nonce::from_slice(&blob[1..1 + NONCE_LEN]);
    let ciphertext = &blob[1 + NONCE_LEN..];

    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|e| KeyVaultError::Crypto(format!("AES-256-GCM 初始化失败: {e}")))?;

    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| KeyVaultError::Crypto("AEAD 认证标签校验失败（密钥不匹配或密文被篡改）".to_string()))
}

/// 生成密钥正确性校验块（用于校验主密码或保险库密钥是否正确）。
pub fn create_key_verifier(key: &DerivedKey, context_aad: &[u8]) -> Result<Vec<u8>> {
    encrypt_aead(key, VERIFIER_MAGIC, context_aad)
}

/// 验证派生密钥是否与存储的校验块匹配。
pub fn verify_key_verifier(key: &DerivedKey, verifier_blob: &[u8], context_aad: &[u8]) -> bool {
    match decrypt_aead(key, verifier_blob, context_aad) {
        Ok(plain) => plain.as_slice() == VERIFIER_MAGIC,
        Err(_) => false,
    }
}

/// 兼容解密旧版 `CryptoJS.AES.encrypt(text, passphrase)`（OpenSSL Salted__ + EVP_BytesToKey MD5 + AES-256-CBC）。
/// 仅用于读取迁移旧版 `vaults/*.db` 数据。
pub fn decrypt_legacy_cryptojs_aes(ciphertext_b64: &str, passphrase: &str) -> Result<String> {
    let trimmed = ciphertext_b64.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }

    let raw = BASE64
        .decode(trimmed)
        .map_err(|e| KeyVaultError::Crypto(format!("旧版 Base64 解码失败: {e}")))?;

    if raw.len() < 16 || &raw[..8] != b"Salted__" {
        return Err(KeyVaultError::Crypto(
            "旧版密文缺少 OpenSSL Salted__ 头".to_string(),
        ));
    }

    let salt = &raw[8..16];
    let ciphertext = &raw[16..];
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(KeyVaultError::Crypto(
            "旧版 AES-CBC 密文块长度不合法".to_string(),
        ));
    }

    let (mut key, mut iv) = evp_bytes_to_key_md5(passphrase.as_bytes(), salt);
    let mut buf = ciphertext.to_vec();

    let decrypt_res = Aes256CbcDec::new(&key.into(), &iv.into())
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| KeyVaultError::InvalidVaultKey);

    key.zeroize();
    iv.zeroize();

    let decrypted_slice = decrypt_res?;
    String::from_utf8(decrypted_slice.to_vec())
        .map_err(|_| KeyVaultError::InvalidVaultKey)
}

fn evp_bytes_to_key_md5(passphrase: &[u8], salt: &[u8]) -> ([u8; 32], [u8; 16]) {
    let mut derived = Vec::with_capacity(48);
    let mut prev: Vec<u8> = Vec::new();

    while derived.len() < 48 {
        let mut hasher = Md5::new();
        if !prev.is_empty() {
            hasher.update(&prev);
        }
        hasher.update(passphrase);
        hasher.update(salt);
        prev = hasher.finalize().to_vec();
        derived.extend_from_slice(&prev);
    }

    let mut key = [0u8; 32];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&derived[..32]);
    iv.copy_from_slice(&derived[32..48]);
    derived.zeroize();
    prev.zeroize();
    (key, iv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decrypts_legacy_cryptojs_sample() {
        let sample = "U2FsdGVkX19KQCCbtuYEu3cscXU03/NPqaIGZC/L7SGSDw07yvfkIse1soo/j5uI";
        let plain = decrypt_legacy_cryptojs_aes(sample, "TestConfigPwd_Placeholder")
            .expect("should decrypt legacy CryptoJS AES ciphertext");
        assert_eq!(plain, "Evernote_中文测试");

        assert!(decrypt_legacy_cryptojs_aes(sample, "WrongPassword").is_err());
    }

    #[test]
    fn argon2id_domain_separation_and_aead_aad_work() {
        let salt = generate_salt();
        let k_vault = derive_key_argon2id("SameInputForTest", &salt, DOMAIN_VAULT_KEY).unwrap();
        let k_master = derive_key_argon2id("SameInputForTest", &salt, DOMAIN_MASTER_KEY).unwrap();
        assert_ne!(k_vault.as_bytes(), k_master.as_bytes());

        let verifier = create_key_verifier(&k_master, b"master_verifier").unwrap();
        assert!(verify_key_verifier(&k_master, &verifier, b"master_verifier"));
        assert!(!verify_key_verifier(&k_vault, &verifier, b"master_verifier"));
        assert!(!verify_key_verifier(&k_master, &verifier, b"wrong_aad"));

        let cipher = encrypt_aead(&k_vault, b"secret-meta", b"item-uuid-1").unwrap();
        let plain = decrypt_aead(&k_vault, &cipher, b"item-uuid-1").unwrap();
        assert_eq!(plain, b"secret-meta");
        assert!(decrypt_aead(&k_vault, &cipher, b"item-uuid-2").is_err());
    }
}
