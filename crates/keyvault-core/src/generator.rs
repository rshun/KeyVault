use crate::error::{KeyVaultError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384, Sha512};
use url::Url;

const LOOP: usize = 2;
const UPPER_RATIO: f64 = 20.0;
const SHA512_LEN: usize = 129;
const DEFAULT_CODELEN: usize = 512;
const ALPHABET: &[u8; 26] = b"abcdefghijklmnopqrstuvwxyz";
const DIGIT: &[u8; 10] = b"0123456789";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeriveParams<'a> {
    pub web_addr: &'a str,
    pub login_name: &'a str,
    pub password_length: &'a str,
    pub allow_spec: &'a str,
    pub key_type: &'a str,
    pub update_time: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyLenInfo {
    pub alpha_len: usize,
    pub upper_len: usize,
    pub digit_len: usize,
    pub spec_len: usize,
    pub total_len: usize,
}

/// 解析类似 `"811"` / `"1222"` 的密码规则码，与原 C/JS 版 `_splitKeyLen` 严格一致。
pub fn parse_key_len(s: &str) -> KeyLenInfo {
    let chars: Vec<char> = s.chars().collect();
    let mut alpha_len: usize;
    let mut upper_len: usize = 0;
    let mut digit_len: usize;
    let mut spec_len: usize;

    match chars.len() {
        3 => {
            alpha_len = util_ch2num(chars[0]);
            digit_len = util_ch2num(chars[1]);
            spec_len = util_ch2num(chars[2]);
        }
        4 => {
            alpha_len = util_ch2num(chars[0]) * 10 + util_ch2num(chars[1]);
            digit_len = util_ch2num(chars[2]);
            spec_len = util_ch2num(chars[3]);
            if alpha_len > 52 {
                alpha_len = 8;
            }
        }
        _ => {
            alpha_len = 8;
            digit_len = 1;
            spec_len = 1;
        }
    }

    if alpha_len == 0 && digit_len == 0 {
        alpha_len = 8;
        digit_len = 1;
        spec_len = 1;
    }

    if alpha_len + digit_len + spec_len < 6 {
        alpha_len = 8;
        digit_len = 1;
        spec_len = 1;
    }

    let total_len = alpha_len + digit_len + spec_len;
    if alpha_len > 0 {
        for i in 0..total_len {
            if ((i as f64 / total_len as f64) * 100.0) - UPPER_RATIO >= -0.004 {
                upper_len = i;
                alpha_len -= i;
                break;
            }
        }
    }

    KeyLenInfo {
        alpha_len,
        upper_len,
        digit_len,
        spec_len,
        total_len,
    }
}

/// 从网址提取参与密码派生的主机名（与原 JS `generatePasswordWrapper` 中 `new URL` 行为严格对齐）。
pub fn extract_hostname_or_raw(web_addr: &str) -> String {
    let full_url = if web_addr.starts_with("http") {
        web_addr.to_string()
    } else {
        format!("http://{}", web_addr)
    };

    match Url::parse(&full_url) {
        Ok(parsed) => {
            if let Some(host) = parsed.host_str() {
                if let Some(stripped) = host.strip_prefix("www.") {
                    stripped.to_string()
                } else {
                    host.to_string()
                }
            } else {
                web_addr.to_string()
            }
        }
        Err(_) => web_addr.to_string(),
    }
}

/// 高层派生封装：严格复现原版 `generatePasswordWrapper(item, mainPassword)`。
pub fn derive_site_password(params: &DeriveParams<'_>, main_password: &str) -> Result<String> {
    let mut raw_string = extract_hostname_or_raw(params.web_addr);
    raw_string.push_str(main_password);
    raw_string.push_str(params.login_name);

    let effective_update_time = if params.update_time == 0 {
        1
    } else {
        params.update_time
    };
    raw_string.push_str(&effective_update_time.to_string());

    if !params.key_type.is_empty() {
        raw_string.push_str(params.key_type);
    }

    generate_raw(
        &raw_string,
        params.password_length,
        params.allow_spec,
        DEFAULT_CODELEN,
    )
    .ok_or_else(|| {
        KeyVaultError::PasswordGeneration(
            "输入组合长度超出 KeyMaster 派生上限（0 < UTF-16 长度 < 129）".to_string(),
        )
    })
}

/// 底层算法核心：与原版 `PasswordGenerator.generate` 100% 对齐。
pub fn generate_raw(s: &str, pwdlen: &str, spec: &str, codelen: usize) -> Option<String> {
    let utf16_len = s.encode_utf16().count();
    if utf16_len == 0 || utf16_len >= SHA512_LEN {
        return None;
    }

    let key_info = parse_key_len(pwdlen);
    let password_len = key_info.total_len;
    if codelen <= password_len {
        return None;
    }

    let (digit_str, alpha_str) = raw_code(s);
    let code = base_code(&digit_str, &alpha_str, password_len);
    let mut code_array: Vec<char> = code.chars().collect();

    code_array = convert(
        &digit_str,
        &alpha_str,
        code_array,
        key_info.spec_len,
        password_len,
        1,
    );
    code_array = convert(
        &digit_str,
        &alpha_str,
        code_array,
        key_info.digit_len,
        password_len,
        2,
    );
    code_array = convert(
        &digit_str,
        &alpha_str,
        code_array,
        key_info.upper_len,
        password_len,
        3,
    );

    if key_info.alpha_len > 0 {
        code_array = low_str_pos(code_array);
    }

    let spec_chars: Vec<char> = spec.chars().collect();
    if !spec_chars.is_empty() {
        code_array = apply_spec_str(code_array, &spec_chars);
    }

    Some(code_array.into_iter().collect())
}

fn util_ch2num(c: char) -> usize {
    match c {
        '1'..='9' => (c as u8 - b'0') as usize,
        _ => 0,
    }
}

fn is_ascii_alpha(c: char) -> bool {
    c.is_ascii_alphabetic()
}

fn is_ascii_digit(c: char) -> bool {
    c.is_ascii_digit()
}

fn is_ascii_lower(c: char) -> bool {
    c.is_ascii_lowercase()
}

fn util_sha384_hex(data: &str) -> String {
    let mut hasher = Sha384::new();
    hasher.update(data.as_bytes());
    hex::encode(hasher.finalize())
}

fn util_sha512_hex(data: &str) -> String {
    let mut hasher = Sha512::new();
    hasher.update(data.as_bytes());
    hex::encode(hasher.finalize())
}

fn util_invert(s1: &str, len: usize) -> String {
    let chars: Vec<char> = s1.chars().collect();
    let mut s_len = chars.len();
    if s_len == 0 || len <= 1 {
        return String::new();
    }
    if s_len >= len {
        s_len = len - 1;
    }
    chars[..s_len].iter().rev().collect()
}

fn util_sumchar(s: &str) -> usize {
    s.chars().map(util_ch2num).sum()
}

fn util_gdigit(s: &str) -> usize {
    s.encode_utf16().map(|u| u as usize).sum()
}

fn util_galpha(v: usize) -> char {
    ALPHABET[v % 26] as char
}

fn util_char2spec(c: char) -> char {
    match c {
        '1' => '!',
        '2' => '@',
        '3' => '#',
        '4' => '$',
        '5' => '%',
        '6' => ';',
        '7' => ':',
        '8' => '+',
        '9' => '(',
        '0' => ')',
        _ => c,
    }
}

fn rm_dup_str(current: &[char], slen: usize) -> char {
    let unused: Vec<char> = ALPHABET
        .iter()
        .map(|&b| b as char)
        .filter(|c| !current.contains(c))
        .collect();

    let mut v: usize = 1;
    for (i, &ch) in current.iter().enumerate() {
        v = v.wrapping_add((ch as usize).wrapping_mul(i + slen));
    }

    if unused.is_empty() {
        // 确定性兜底（修复旧版超过 26 位字母时退化为非确定性 Math.random 的缺陷）
        return ALPHABET[v % ALPHABET.len()] as char;
    }
    unused[v % unused.len()]
}

fn rm_dup_digit(current: &[char], slen: usize) -> char {
    let unused: Vec<char> = DIGIT
        .iter()
        .map(|&b| b as char)
        .filter(|d| !current.iter().any(|c| is_ascii_digit(*c) && c == d))
        .collect();

    let mut v: usize = 1;
    for (i, &ch) in current.iter().enumerate() {
        v = v.wrapping_add((ch as usize).wrapping_mul(i + slen));
    }

    if unused.is_empty() {
        return DIGIT[v % DIGIT.len()] as char;
    }
    unused[v % unused.len()]
}

fn split_string(s: &str) -> (String, String) {
    let mut digit = String::with_capacity(s.len());
    let mut alphabet = String::with_capacity(s.len());
    for ch in s.chars() {
        if is_ascii_digit(ch) {
            digit.push(ch);
        }
        if is_ascii_alpha(ch) {
            alphabet.push(ch);
        }
    }
    (digit, alphabet)
}

fn raw_code(s: &str) -> (String, String) {
    let mut temp2 = s.to_string();
    for _ in 0..LOOP {
        let temp1 = util_sha384_hex(&temp2);
        temp2 = util_invert(&temp1, SHA512_LEN);
        let temp1_sha512 = util_sha512_hex(&temp2);
        temp2 = util_invert(&temp1_sha512, SHA512_LEN);
    }
    split_string(&temp2)
}

fn base_code(p: &str, q: &str, len: usize) -> String {
    let mut new_chars: Vec<char> = Vec::with_capacity(len);
    let mut p_ptr = 0usize;
    let mut q_ptr = 0usize;

    for i in 0..len {
        let p_sub = p.get(p_ptr..).unwrap_or("");
        let q_sub = q.get(q_ptr..).unwrap_or("");
        let mut ch = util_galpha(util_sumchar(p_sub) + util_gdigit(q_sub));
        if new_chars.len() < 26 && new_chars.contains(&ch) {
            ch = rm_dup_str(&new_chars, len);
        }
        new_chars.push(ch);
        if i % 2 == 0 {
            p_ptr += 1;
        } else {
            q_ptr += 1;
        }
    }

    new_chars.into_iter().collect()
}

fn convert(
    p: &str,
    q: &str,
    mut dst_array: Vec<char>,
    len: usize,
    pwd_len: usize,
    flag: u8,
) -> Vec<char> {
    if len == 0 || p.is_empty() {
        return dst_array;
    }

    let p_bytes = p.as_bytes();
    let p_len = p_bytes.len();

    if len == pwd_len {
        for i in 0..len {
            let p_sub = p.get(i..).unwrap_or("");
            let q_sub = q.get(i..).unwrap_or("");
            let mut ch = if i % 2 != 0 {
                let idx = (util_sumchar(p_sub) * util_gdigit(q_sub)) % p_len;
                p_bytes[idx] as char
            } else {
                let diff = (util_gdigit(q_sub) as i64) - (util_sumchar(p_sub) as i64);
                let rem = diff % (p_len as i64);
                let idx = if rem < 0 { rem + p_len as i64 } else { rem } as usize;
                p_bytes[idx] as char
            };

            if dst_array.contains(&ch) {
                ch = rm_dup_digit(&dst_array, len);
            }
            dst_array[i] = ch;
        }
    } else {
        let mut i = 0usize;
        let mut p_ptr = 0usize;
        let mut q_ptr = 0usize;
        while i < len {
            let p_sub = p.get(p_ptr..).unwrap_or("");
            let q_sub = q.get(q_ptr..).unwrap_or("");
            if p_sub.is_empty() || q_sub.is_empty() {
                break;
            }
            let j = (util_sumchar(p_sub) + util_gdigit(q_sub)) % pwd_len;
            if is_ascii_lower(dst_array[j]) {
                i += 1;
                match flag {
                    1 => {
                        if let Some(&rep_byte) = p_sub.as_bytes().get(j) {
                            dst_array[j] = util_char2spec(rep_byte as char);
                        }
                    }
                    2 => {
                        if let Some(&rep_byte) = p_sub.as_bytes().get(j) {
                            dst_array[j] = rep_byte as char;
                        }
                    }
                    3 => {
                        dst_array[j] = dst_array[j].to_ascii_uppercase();
                    }
                    _ => {}
                }
            }
            p_ptr += 1;
            q_ptr += 1;
        }
    }

    dst_array
}

fn low_str_pos(mut s_array: Vec<char>) -> Vec<char> {
    if s_array.is_empty() || is_ascii_alpha(s_array[0]) {
        return s_array;
    }
    if let Some(first_letter_idx) = s_array.iter().position(|&c| is_ascii_alpha(c)) {
        if first_letter_idx > 0 {
            s_array.swap(0, first_letter_idx);
        }
    }
    s_array
}

fn apply_spec_str(s_array: Vec<char>, spec_chars: &[char]) -> Vec<char> {
    if spec_chars.is_empty() {
        return s_array;
    }
    s_array
        .into_iter()
        .enumerate()
        .map(|(index, ch)| {
            if is_ascii_digit(ch) || is_ascii_alpha(ch) {
                ch
            } else if !spec_chars.contains(&ch) {
                spec_chars[index % spec_chars.len()]
            } else {
                ch
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_MASTER: &str = "TestMasterKey_Placeholder_2026!";

    #[test]
    fn matches_legacy_js_golden_vectors() {
        let cases = [
            (
                DeriveParams {
                    web_addr: "https://evernote.com/",
                    login_name: "userId",
                    password_length: "811",
                    allow_spec: "",
                    key_type: "",
                    update_time: 1,
                },
                "lgnej5M;qK",
            ),
            (
                DeriveParams {
                    web_addr: "https://www.github.com/login",
                    login_name: "dev_handle",
                    password_length: "1222",
                    allow_spec: "!@#$%",
                    key_type: "git",
                    update_time: 3,
                },
                "p@7gw0tX$mRcVnuY",
            ),
            (
                DeriveParams {
                    web_addr: "dash.cloudflare.com",
                    login_name: "ops@example.com",
                    password_length: "1022",
                    allow_spec: "!@#",
                    key_type: "",
                    update_time: 2,
                },
                "Tkn2L8piomG@q@",
            ),
            (
                DeriveParams {
                    web_addr: "not a valid url",
                    login_name: "admin",
                    password_length: "",
                    allow_spec: "",
                    key_type: "ssh",
                    update_time: 1,
                },
                "e0bVYrhu;n",
            ),
            (
                DeriveParams {
                    web_addr: "https://bank.example.com:8443/path",
                    login_name: "alice",
                    password_length: "620",
                    allow_spec: "",
                    key_type: "",
                    update_time: 5,
                },
                "uMwq3o2C",
            ),
            (
                DeriveParams {
                    web_addr: "https://pin.example.com",
                    login_name: "bob",
                    password_length: "080",
                    allow_spec: "",
                    key_type: "",
                    update_time: 1,
                },
                "20196547",
            ),
        ];

        for (params, expected) in cases {
            let actual = derive_site_password(&params, TEST_MASTER)
                .expect("password generation should succeed");
            assert_eq!(
                actual, expected,
                "Mismatch for web_addr={}",
                params.web_addr
            );
        }
    }
}
