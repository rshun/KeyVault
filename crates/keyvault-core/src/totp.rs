use crate::error::{KeyVaultError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256, Sha512};
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

/// RFC 6238 支持的 TOTP 哈希算法。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            TotpAlgorithm::Sha1 => "SHA1",
            TotpAlgorithm::Sha256 => "SHA256",
            TotpAlgorithm::Sha512 => "SHA512",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "" | "SHA1" | "SHA-1" => Ok(TotpAlgorithm::Sha1),
            "SHA256" | "SHA-256" => Ok(TotpAlgorithm::Sha256),
            "SHA512" | "SHA-512" => Ok(TotpAlgorithm::Sha512),
            other => Err(KeyVaultError::InvalidInput(format!(
                "不支持的 TOTP 算法 {other}，仅支持 SHA1 / SHA256 / SHA512"
            ))),
        }
    }
}

/// 标准化后的 TOTP 配置（使用 MasterKey + AES-256-GCM 加密后持久化，内存中销毁时清零密钥）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpConfig {
    pub secret: String,
    #[serde(default = "default_digits")]
    pub digits: u32,
    #[serde(default = "default_period")]
    pub period: u64,
    #[serde(default)]
    pub algorithm: TotpAlgorithm,
}

impl Zeroize for TotpConfig {
    fn zeroize(&mut self) {
        self.secret.zeroize();
        self.digits.zeroize();
        self.period.zeroize();
    }
}

impl Drop for TotpConfig {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// 单次生成的 TOTP 动态验证码及倒计时元数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpCode {
    pub code: String,
    pub remaining_seconds: u64,
    pub period: u64,
    pub digits: u32,
}

fn default_digits() -> u32 {
    6
}

fn default_period() -> u64 {
    30
}

/// 解析用户输入的原始 Base32 密钥或完整 `otpauth://totp/...` URI 为标准化的 `TotpConfig`。
pub fn parse_totp_input(input: &str) -> Result<TotpConfig> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(KeyVaultError::InvalidInput(
            "TOTP 密钥或 otpauth:// 链接不能为空".to_string(),
        ));
    }

    if trimmed
        .get(..10)
        .is_some_and(|p| p.eq_ignore_ascii_case("otpauth://"))
    {
        return parse_otpauth_uri(trimmed);
    }

    if trimmed.contains("://") {
        return Err(KeyVaultError::InvalidInput(
            "仅支持 Base32 密钥或 otpauth://totp/... 链接".to_string(),
        ));
    }

    let secret = normalize_base32_secret(trimmed)?;
    // 提前校验解码有效性，避免无效密文写入库
    let _ = decode_base32(&secret)?;

    Ok(TotpConfig {
        secret,
        digits: 6,
        period: 30,
        algorithm: TotpAlgorithm::Sha1,
    })
}

fn parse_otpauth_uri(raw: &str) -> Result<TotpConfig> {
    let url = Url::parse(raw)
        .map_err(|e| KeyVaultError::InvalidInput(format!("otpauth:// 链接解析失败: {e}")))?;

    if !url.scheme().eq_ignore_ascii_case("otpauth") {
        return Err(KeyVaultError::InvalidInput(
            "无效的 otpauth 协议头".to_string(),
        ));
    }

    match url.host_str() {
        Some(host) if host.eq_ignore_ascii_case("totp") => {}
        Some(host) if host.eq_ignore_ascii_case("hotp") => {
            return Err(KeyVaultError::InvalidInput(
                "暂不支持 HOTP（仅支持基于时间的 TOTP）".to_string(),
            ));
        }
        _ => {
            return Err(KeyVaultError::InvalidInput(
                "otpauth 链接类型必须为 totp（例如 otpauth://totp/...）".to_string(),
            ));
        }
    }

    let mut raw_secret: Option<String> = None;
    let mut digits: u32 = 6;
    let mut period: u64 = 30;
    let mut algorithm = TotpAlgorithm::Sha1;

    for (k, v) in url.query_pairs() {
        match k.to_ascii_lowercase().as_str() {
            "secret" => {
                raw_secret = Some(v.into_owned());
            }
            "digits" => {
                let d: u32 = v.trim().parse().map_err(|_| {
                    KeyVaultError::InvalidInput(format!("TOTP digits 参数不合法: {v}"))
                })?;
                if !(6..=8).contains(&d) {
                    return Err(KeyVaultError::InvalidInput(format!(
                        "TOTP digits 仅支持 6~8 位（收到 {d}）"
                    )));
                }
                digits = d;
            }
            "period" => {
                let p: u64 = v.trim().parse().map_err(|_| {
                    KeyVaultError::InvalidInput(format!("TOTP period 参数不合法: {v}"))
                })?;
                if !(1..=300).contains(&p) {
                    return Err(KeyVaultError::InvalidInput(format!(
                        "TOTP period 必须在 1~300 秒之间（收到 {p}）"
                    )));
                }
                period = p;
            }
            "algorithm" => {
                algorithm = TotpAlgorithm::parse(&v)?;
            }
            _ => {}
        }
    }

    let raw_secret = raw_secret
        .ok_or_else(|| KeyVaultError::InvalidInput("otpauth 链接缺少 secret 参数".to_string()))?;
    let secret = normalize_base32_secret(&raw_secret)?;
    let _ = decode_base32(&secret)?;

    Ok(TotpConfig {
        secret,
        digits,
        period,
        algorithm,
    })
}

/// 标准化 Base32 密钥：忽略空白字符与连字符 `-`，转大写并补齐尾部 `=` 填充位。
pub fn normalize_base32_secret(raw: &str) -> Result<String> {
    let mut cleaned = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() || ch == '-' {
            continue;
        }
        cleaned.push(ch.to_ascii_uppercase());
    }

    if cleaned.is_empty() {
        return Err(KeyVaultError::InvalidInput(
            "TOTP Base32 密钥不能为空".to_string(),
        ));
    }

    let first_pad = cleaned.find('=');
    let data_len = match first_pad {
        Some(idx) => {
            if !cleaned[idx..].chars().all(|c| c == '=') {
                return Err(KeyVaultError::InvalidInput(
                    "TOTP Base32 密钥中 '=' 只能出现在末尾填充位".to_string(),
                ));
            }
            idx
        }
        None => cleaned.len(),
    };

    if data_len == 0 {
        return Err(KeyVaultError::InvalidInput(
            "TOTP Base32 密钥不能为空".to_string(),
        ));
    }

    for ch in cleaned[..data_len].chars() {
        if decode_base32_char(ch).is_none() {
            return Err(KeyVaultError::InvalidInput(format!(
                "TOTP Base32 密钥包含非法字符 '{ch}'"
            )));
        }
    }

    let rem = data_len % 8;
    if matches!(rem, 1 | 3 | 6) {
        return Err(KeyVaultError::InvalidInput(
            "TOTP Base32 密钥长度不符合 RFC 4648 编码规范".to_string(),
        ));
    }

    let expected_pad = if rem == 0 { 0 } else { 8 - rem };
    if let Some(idx) = first_pad {
        let actual_pad = cleaned.len() - idx;
        if actual_pad != expected_pad {
            return Err(KeyVaultError::InvalidInput(
                "TOTP Base32 密钥末尾 '=' 填充数量不合法".to_string(),
            ));
        }
    } else if expected_pad > 0 {
        for _ in 0..expected_pad {
            cleaned.push('=');
        }
    }

    Ok(cleaned)
}

/// 标准 RFC 4648 Base32 解码（忽略空格与 `-`，自动容错无填充输入）。
pub fn decode_base32(input: &str) -> Result<Zeroizing<Vec<u8>>> {
    let normalized = normalize_base32_secret(input)?;
    let data = normalized.trim_end_matches('=');

    let mut out = Zeroizing::new(Vec::with_capacity((data.len() * 5) / 8));
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;

    for ch in data.chars() {
        let val = decode_base32_char(ch)
            .ok_or_else(|| KeyVaultError::InvalidInput("无效的 Base32 字符".to_string()))?;
        buffer = (buffer << 5) | u32::from(val);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }

    if out.is_empty() {
        return Err(KeyVaultError::InvalidInput(
            "解码后的 TOTP 密钥为空".to_string(),
        ));
    }

    Ok(out)
}

fn decode_base32_char(ch: char) -> Option<u8> {
    match ch {
        'A'..='Z' => Some((ch as u8) - b'A'),
        '2'..='7' => Some((ch as u8) - b'2' + 26),
        _ => None,
    }
}

/// 使用当前系统 UTC 时间计算 TOTP 验证码及剩余有效秒数。
pub fn generate_totp_now(config: &TotpConfig) -> Result<TotpCode> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| KeyVaultError::Crypto("系统时钟早于 UNIX 纪元".to_string()))?
        .as_secs();
    generate_totp_at(config, now)
}

/// 按 RFC 6238 使用指定 Unix 时间戳（秒）计算 TOTP 验证码与周期剩余秒数。
pub fn generate_totp_at(config: &TotpConfig, unix_timestamp: u64) -> Result<TotpCode> {
    if !(6..=8).contains(&config.digits) {
        return Err(KeyVaultError::InvalidInput(format!(
            "TOTP digits 仅支持 6~8 位（收到 {}）",
            config.digits
        )));
    }
    if !(1..=300).contains(&config.period) {
        return Err(KeyVaultError::InvalidInput(format!(
            "TOTP period 必须在 1~300 秒之间（收到 {}）",
            config.period
        )));
    }

    let key = decode_base32(&config.secret)?;
    let counter = unix_timestamp / config.period;
    let remaining_seconds = config.period - (unix_timestamp % config.period);
    let code = compute_hotp(&key, counter, config.digits, config.algorithm);

    Ok(TotpCode {
        code,
        remaining_seconds,
        period: config.period,
        digits: config.digits,
    })
}

fn compute_hotp(key: &[u8], counter: u64, digits: u32, algorithm: TotpAlgorithm) -> String {
    let msg = counter.to_be_bytes();
    let mac = match algorithm {
        TotpAlgorithm::Sha1 => hmac_digest::<20, 64>(key, &msg, |d| sha1_digest(d).to_vec()),
        TotpAlgorithm::Sha256 => hmac_digest::<32, 64>(key, &msg, |d| Sha256::digest(d).to_vec()),
        TotpAlgorithm::Sha512 => hmac_digest::<64, 128>(key, &msg, |d| Sha512::digest(d).to_vec()),
    };

    let offset = (mac[mac.len() - 1] & 0x0f) as usize;
    let binary = ((u32::from(mac[offset]) & 0x7f) << 24)
        | (u32::from(mac[offset + 1]) << 16)
        | (u32::from(mac[offset + 2]) << 8)
        | u32::from(mac[offset + 3]);

    let modulo = 10_u32.pow(digits);
    let otp = binary % modulo;
    format!("{otp:0width$}", width = digits as usize)
}

/// 标准 RFC 2104 HMAC 计算，中间密钥填充缓冲区使用后立即清零。
fn hmac_digest<const OUT: usize, const BLOCK: usize>(
    key: &[u8],
    message: &[u8],
    hash_fn: fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let mut k_block = Zeroizing::new(vec![0u8; BLOCK]);
    if key.len() > BLOCK {
        let mut hashed = Zeroizing::new(hash_fn(key));
        k_block[..hashed.len()].copy_from_slice(&hashed);
        hashed.zeroize();
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut i_pad = Zeroizing::new(Vec::with_capacity(BLOCK + message.len()));
    let mut o_pad = Zeroizing::new(Vec::with_capacity(BLOCK + OUT));
    for &b in k_block.iter() {
        i_pad.push(b ^ 0x36);
        o_pad.push(b ^ 0x5c);
    }
    i_pad.extend_from_slice(message);

    let mut inner_hash = Zeroizing::new(hash_fn(&i_pad));
    o_pad.extend_from_slice(&inner_hash);
    inner_hash.zeroize();

    hash_fn(&o_pad)
}

/// 标准 RFC 3174 SHA-1 摘要（零外部 crate 依赖，仅用于 RFC 6238 TOTP HMAC-SHA1）。
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xefcd_ab89;
    let mut h2: u32 = 0x98ba_dcfe;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xc3d2_e1f0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in padded.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_base32_for_test(bytes: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut out = String::new();
        let mut buffer: u32 = 0;
        let mut bits: u8 = 0;
        for &b in bytes {
            buffer = (buffer << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
            }
        }
        if bits > 0 {
            out.push(ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
        }
        while out.len() % 8 != 0 {
            out.push('=');
        }
        out
    }

    #[test]
    fn sha1_matches_fips_180_4_vectors() {
        let digest = sha1_digest(b"abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "a9993e364706816aba3e25717850c26c9cd0d89d");

        let digest_empty = sha1_digest(b"");
        let hex_empty: String = digest_empty.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex_empty, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    }

    #[test]
    fn base32_normalization_and_edge_cases() {
        // RFC 4648 测试向量 "foobar" -> "MZXW6YTBOI======"、"foo" -> "MZXW6==="
        let decoded = decode_base32(" mzxw-6ytb oi ").unwrap();
        assert_eq!(&*decoded, b"foobar");
        assert_eq!(&*decode_base32("MZXW6===").unwrap(), b"foo");

        let cfg = parse_totp_input("jbsw y3dp-ehpk 3pxp").unwrap();
        assert_eq!(cfg.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(cfg.digits, 6);
        assert_eq!(cfg.period, 30);
        assert_eq!(cfg.algorithm, TotpAlgorithm::Sha1);

        // 非法字符、中间 '='、错误填充长度、多字节非 ASCII、空输入均应报错
        assert!(parse_totp_input("   ").is_err());
        assert!(parse_totp_input("中文无效密钥123456").is_err());
        assert!(parse_totp_input("JBSWY3DP=HPK3PXP").is_err());
        assert!(parse_totp_input("JBSWY3DP1890").is_err());
        assert!(parse_totp_input("A").is_err());
        assert!(parse_totp_input("MZXW6==").is_err());
        assert!(parse_totp_input("MZXW6====").is_err());
    }

    #[test]
    fn parses_otpauth_totp_uris_and_rejects_invalid() {
        let cfg = parse_totp_input(
            "otpauth://totp/GitHub:alice@example.com?secret=jbsw%20y3dp-ehpk3pxp&issuer=GitHub&algorithm=SHA256&digits=8&period=60",
        )
        .unwrap();
        assert_eq!(cfg.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(cfg.algorithm, TotpAlgorithm::Sha256);
        assert_eq!(cfg.digits, 8);
        assert_eq!(cfg.period, 60);

        // 默认参数缺省值
        let defaults = parse_totp_input("otpauth://totp/Corp?secret=GEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(defaults.algorithm, TotpAlgorithm::Sha1);
        assert_eq!(defaults.digits, 6);
        assert_eq!(defaults.period, 30);

        // 不支持的 hotp、缺失 secret、非法 digits/period/algorithm
        assert!(parse_totp_input("otpauth://hotp/Test?secret=GEZDGNBVGY3TQOJQ").is_err());
        assert!(parse_totp_input("otpauth://totp/Test?issuer=Test").is_err());
        assert!(parse_totp_input("otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQ&digits=5").is_err());
        assert!(parse_totp_input("otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQ&period=0").is_err());
        assert!(parse_totp_input("otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQ&algorithm=MD5").is_err());
    }

    #[test]
    fn rfc_6238_official_test_vectors_all_algorithms() {
        // RFC 6238 Appendix B 官方测试向量（8 位数字，X=30, T0=0）
        let seed_sha1 = encode_base32_for_test(b"12345678901234567890");
        let seed_sha256 = encode_base32_for_test(b"12345678901234567890123456789012");
        let seed_sha512 = encode_base32_for_test(
            b"1234567890123456789012345678901234567890123456789012345678901234",
        );

        let vectors: &[(u64, &str, &str, &str)] = &[
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];

        for &(ts, exp_sha1, exp_sha256, exp_sha512) in vectors {
            let c1 = TotpConfig {
                secret: seed_sha1.clone(),
                digits: 8,
                period: 30,
                algorithm: TotpAlgorithm::Sha1,
            };
            assert_eq!(generate_totp_at(&c1, ts).unwrap().code, exp_sha1);

            let c2 = TotpConfig {
                secret: seed_sha256.clone(),
                digits: 8,
                period: 30,
                algorithm: TotpAlgorithm::Sha256,
            };
            assert_eq!(generate_totp_at(&c2, ts).unwrap().code, exp_sha256);

            let c5 = TotpConfig {
                secret: seed_sha512.clone(),
                digits: 8,
                period: 30,
                algorithm: TotpAlgorithm::Sha512,
            };
            assert_eq!(generate_totp_at(&c5, ts).unwrap().code, exp_sha512);
        }
    }

    #[test]
    fn remaining_seconds_boundary_calculation() {
        let cfg = parse_totp_input("GEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(generate_totp_at(&cfg, 0).unwrap().remaining_seconds, 30);
        assert_eq!(generate_totp_at(&cfg, 1).unwrap().remaining_seconds, 29);
        assert_eq!(generate_totp_at(&cfg, 29).unwrap().remaining_seconds, 1);
        assert_eq!(generate_totp_at(&cfg, 30).unwrap().remaining_seconds, 30);
    }
}
