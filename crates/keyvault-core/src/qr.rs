use crate::error::{KeyVaultError, Result};
use crate::totp::{parse_totp_input, TotpAlgorithm};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use image::imageops::FilterType;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

const MAX_QR_IMAGE_BYTES: usize = 15 * 1024 * 1024;
const QUIET_ZONE_PAD: usize = 24;

/// 从本地二维码图片离线解析出的 2FA / TOTP 结果（销毁时自动清零内存中的密钥文本）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodedTotpQr {
    /// 可直接用于保存条目的标准化输入（保留合法 `otpauth://totp/...` 或标准化 Base32 密钥）
    pub totp_input: String,
    /// 从 `otpauth://` 提取的服务商名称（可选）
    pub issuer: Option<String>,
    /// 从 `otpauth://` 提取的账号标识（可选）
    pub account: Option<String>,
    pub digits: u32,
    pub period: u64,
    pub algorithm: TotpAlgorithm,
}

impl Zeroize for DecodedTotpQr {
    fn zeroize(&mut self) {
        self.totp_input.zeroize();
        if let Some(ref mut iss) = self.issuer {
            iss.zeroize();
        }
        if let Some(ref mut acc) = self.account {
            acc.zeroize();
        }
        self.digits.zeroize();
        self.period.zeroize();
    }
}

impl Drop for DecodedTotpQr {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// 从本地图片文件路径离线识别 2FA / TOTP 二维码。
pub fn decode_totp_qr_file(path: &Path) -> Result<DecodedTotpQr> {
    let meta = fs::metadata(path)
        .map_err(|e| KeyVaultError::InvalidInput(format!("读取二维码图片失败: {e}")))?;
    if meta.len() == 0 {
        return Err(KeyVaultError::InvalidInput("二维码图片文件为空".to_string()));
    }
    if meta.len() > MAX_QR_IMAGE_BYTES as u64 {
        return Err(KeyVaultError::InvalidInput(
            "图片体积超过 15MB 限制，请裁剪二维码区域后重试".to_string(),
        ));
    }
    let bytes = Zeroizing::new(
        fs::read(path)
            .map_err(|e| KeyVaultError::InvalidInput(format!("读取二维码图片失败: {e}")))?,
    );
    decode_totp_qr_bytes(&bytes)
}

/// 从 Base64 字符串或 `data:image/...;base64,...` Data URL 离线识别 2FA / TOTP 二维码。
pub fn decode_totp_qr_base64(data_or_base64: &str) -> Result<DecodedTotpQr> {
    let trimmed = data_or_base64.trim();
    if trimmed.is_empty() {
        return Err(KeyVaultError::InvalidInput("未收到图片数据".to_string()));
    }
    let b64_part = match trimmed.find(";base64,") {
        Some(idx) if trimmed[..idx].starts_with("data:") => &trimmed[idx + 8..],
        _ => trimmed,
    };
    let cleaned: Zeroizing<String> = Zeroizing::new(
        b64_part
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect(),
    );
    if cleaned.len() > (MAX_QR_IMAGE_BYTES * 4 / 3) + 64 {
        return Err(KeyVaultError::InvalidInput(
            "粘贴的图片体积超过 15MB 限制，请仅框选二维码区域截图".to_string(),
        ));
    }
    let bytes = Zeroizing::new(
        BASE64_STD
            .decode(cleaned.as_bytes())
            .map_err(|_| KeyVaultError::InvalidInput("图片 Base64 数据格式无效".to_string()))?,
    );
    decode_totp_qr_bytes(&bytes)
}

/// 从内存图像字节流（支持 PNG / JPEG / WebP / BMP）离线识别 2FA / TOTP 二维码。
///
/// 内置多通道容错：
/// 1. Alpha 透明通道白底合成 + 自动补齐 Quiet Zone 白边 + 小尺寸图片最近邻放大（兼容紧贴边缘的截图与透明底二维码）；
/// 2. 深色模式反色扫描（兼容黑底白码网页截图）；
/// 3. 透明底白码合成反色扫描；
/// 4. 超高分辨率（4K 全屏截图）降采样二次扫描。
pub fn decode_totp_qr_bytes(image_bytes: &[u8]) -> Result<DecodedTotpQr> {
    if image_bytes.is_empty() {
        return Err(KeyVaultError::InvalidInput("二维码图片数据为空".to_string()));
    }
    if image_bytes.len() > MAX_QR_IMAGE_BYTES {
        return Err(KeyVaultError::InvalidInput(
            "图片体积超过 15MB 限制，请裁剪二维码区域后重试".to_string(),
        ));
    }

    let dyn_img = image::load_from_memory(image_bytes).map_err(|_| {
        KeyVaultError::InvalidInput(
            "不支持的图片格式或图片已损坏（支持 PNG / JPG / WebP / BMP）".to_string(),
        )
    })?;

    let mut non_totp_reason: Option<String> = None;

    if let Some(found) = scan_dynamic_image(&dyn_img, &mut non_totp_reason) {
        return Ok(found);
    }

    let (w, h) = (dyn_img.width(), dyn_img.height());
    if w > 1600 || h > 1600 {
        let resized = dyn_img.resize(1280, 1280, FilterType::Triangle);
        if let Some(found) = scan_dynamic_image(&resized, &mut non_totp_reason) {
            return Ok(found);
        }
    }

    if let Some(reason) = non_totp_reason {
        return Err(KeyVaultError::InvalidInput(reason));
    }

    Err(KeyVaultError::InvalidInput(
        "未在图片中识别到二维码，请确保截图清晰且完整包含二维码方块".to_string(),
    ))
}

fn scan_dynamic_image(
    dyn_img: &image::DynamicImage,
    non_totp_reason: &mut Option<String>,
) -> Option<DecodedTotpQr> {
    let rgba = dyn_img.to_rgba8();
    let (w, h) = (rgba.width() as usize, rgba.height() as usize);
    if w == 0 || h == 0 {
        return None;
    }

    let raw = rgba.as_raw();
    let mut white_bg = Zeroizing::new(Vec::with_capacity(w * h));
    let mut has_transparency = false;

    for px in raw.chunks_exact(4) {
        let (r, g, b, a) = (
            u32::from(px[0]),
            u32::from(px[1]),
            u32::from(px[2]),
            u32::from(px[3]),
        );
        if a < 255 {
            has_transparency = true;
        }
        let luma = (299 * r + 587 * g + 114 * b + 500) / 1000;
        let blended_white = ((luma * a + 255 * (255 - a) + 127) / 255) as u8;
        white_bg.push(blended_white);
    }

    // 通道 1：白底合成 + 自动放大极小图 + 四周补齐 Quiet Zone 白边
    if let Some(found) = scan_luma_buffer(w, h, &white_bg, false, non_totp_reason) {
        return Some(found);
    }

    // 通道 2：深色模式反色（黑底白码 -> 白底黑码）
    if let Some(found) = scan_luma_buffer(w, h, &white_bg, true, non_totp_reason) {
        return Some(found);
    }

    // 通道 3：透明底纯白二维码（白字 + 透明底在白底合成下会全白，需黑底合成后反色）
    if has_transparency {
        let mut black_bg = Zeroizing::new(Vec::with_capacity(w * h));
        for px in raw.chunks_exact(4) {
            let (r, g, b, a) = (
                u32::from(px[0]),
                u32::from(px[1]),
                u32::from(px[2]),
                u32::from(px[3]),
            );
            let luma = (299 * r + 587 * g + 114 * b + 500) / 1000;
            let blended_black = ((luma * a + 127) / 255) as u8;
            black_bg.push(blended_black);
        }
        if let Some(found) = scan_luma_buffer(w, h, &black_bg, true, non_totp_reason) {
            return Some(found);
        }
    }

    None
}

fn scan_luma_buffer(
    w: usize,
    h: usize,
    luma: &[u8],
    invert: bool,
    non_totp_reason: &mut Option<String>,
) -> Option<DecodedTotpQr> {
    let min_dim = w.min(h);
    let scale = if min_dim < 260 {
        (280 / min_dim.max(1)).clamp(2, 6)
    } else {
        1
    };

    let sw = w * scale;
    let sh = h * scale;
    let pw = sw + QUIET_ZONE_PAD * 2;
    let ph = sh + QUIET_ZONE_PAD * 2;

    let mut padded = Zeroizing::new(vec![255u8; pw * ph]);
    for y in 0..h {
        let src_row = y * w;
        for x in 0..w {
            let v = luma[src_row + x];
            let out_v = if invert { 255u8.wrapping_sub(v) } else { v };
            let base_y = QUIET_ZONE_PAD + y * scale;
            let base_x = QUIET_ZONE_PAD + x * scale;
            for dy in 0..scale {
                let dst_row = (base_y + dy) * pw + base_x;
                for dx in 0..scale {
                    padded[dst_row + dx] = out_v;
                }
            }
        }
    }

    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(pw, ph, |x, y| padded[y * pw + x]);
    for grid in prepared.detect_grids() {
        let mut raw_bytes = Zeroizing::new(Vec::new());
        if grid.decode_to(&mut *raw_bytes).is_err() {
            continue;
        }
        let Ok(raw_str) = std::str::from_utf8(&raw_bytes) else {
            continue;
        };
        let trimmed = Zeroizing::new(raw_str.trim().to_string());
        if trimmed.is_empty() {
            continue;
        }

        match parse_totp_input(&trimmed) {
            Ok(cfg) => {
                let is_otpauth = trimmed
                    .get(..10)
                    .is_some_and(|p| p.eq_ignore_ascii_case("otpauth://"));
                let (issuer, account) = if is_otpauth {
                    extract_otpauth_label_metadata(&trimmed)
                } else {
                    (None, None)
                };
                let totp_input = if is_otpauth {
                    (*trimmed).clone()
                } else {
                    cfg.secret.clone()
                };
                return Some(DecodedTotpQr {
                    totp_input,
                    issuer,
                    account,
                    digits: cfg.digits,
                    period: cfg.period,
                    algorithm: cfg.algorithm,
                });
            }
            Err(err) => {
                let msg = if trimmed
                    .get(..10)
                    .is_some_and(|p| p.eq_ignore_ascii_case("otpauth://"))
                {
                    err.to_string()
                } else {
                    "已识别到二维码，但该二维码不是有效的两步验证（otpauth://totp/...）密钥"
                        .to_string()
                };
                if non_totp_reason.is_none() {
                    *non_totp_reason = Some(msg);
                }
            }
        }
    }

    None
}

fn extract_otpauth_label_metadata(uri: &str) -> (Option<String>, Option<String>) {
    let Ok(url) = Url::parse(uri) else {
        return (None, None);
    };

    let mut query_issuer: Option<String> = None;
    for (k, v) in url.query_pairs() {
        if k.eq_ignore_ascii_case("issuer") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                query_issuer = Some(trimmed.to_string());
            }
        }
    }

    let raw_label = url.path().trim_start_matches('/');
    let decoded_label = percent_decode_utf8(raw_label);
    let trimmed_label = decoded_label.trim();

    let (label_issuer, label_account) = if let Some((left, right)) = trimmed_label.split_once(':') {
        let l = left.trim();
        let r = right.trim();
        (
            (!l.is_empty()).then(|| l.to_string()),
            (!r.is_empty()).then(|| r.to_string()),
        )
    } else {
        (
            None,
            (!trimmed_label.is_empty()).then(|| trimmed_label.to_string()),
        )
    };

    let issuer = query_issuer.or(label_issuer);
    let account = match (&issuer, label_account) {
        (Some(iss), Some(acc)) if iss.eq_ignore_ascii_case(&acc) => None,
        (_, acc) => acc,
    };

    (issuer, account)
}

fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (from_hex_digit(bytes[i + 1]), from_hex_digit(bytes[i + 2]))
            {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::totp::generate_totp_at;
    use image::{ImageFormat, Rgba, RgbaImage};
    use std::io::Cursor;

    /// 测试专用：零外部依赖构建标准 QR Version 3-L (29x29, Mask 0, Byte Mode) 矩阵（最大容量 53 字节）。
    fn encode_qr_v3_l_matrix(payload: &[u8]) -> [[bool; 29]; 29] {
        assert!(payload.len() <= 53, "Version 3-L supports up to 53 bytes");

        // 1. 组装 55 字节数据码字（Byte mode 0100 + 8-bit length + payload + terminator + 0xEC/0x11 pad）
        let mut bits: Vec<u8> = Vec::with_capacity(55 * 8);
        let push_bits = |out: &mut Vec<u8>, val: u16, count: u8| {
            for shift in (0..count).rev() {
                out.push(((val >> shift) & 1) as u8);
            }
        };
        push_bits(&mut bits, 0b0100, 4);
        push_bits(&mut bits, payload.len() as u16, 8);
        for &b in payload {
            push_bits(&mut bits, u16::from(b), 8);
        }
        let rem_to_cap = (55 * 8usize).saturating_sub(bits.len());
        for _ in 0..rem_to_cap.min(4) {
            bits.push(0);
        }
        while bits.len() % 8 != 0 {
            bits.push(0);
        }
        let mut data_cw = Vec::with_capacity(55);
        for chunk in bits.chunks_exact(8) {
            let mut b = 0u8;
            for &bit in chunk {
                b = (b << 1) | bit;
            }
            data_cw.push(b);
        }
        let pads = [0xECu8, 0x11u8];
        let mut pad_idx = 0;
        while data_cw.len() < 55 {
            data_cw.push(pads[pad_idx % 2]);
            pad_idx += 1;
        }

        // 2. 计算 GF(256) (0x11D) 15 字节 Reed-Solomon 纠错码字
        let gf_mul = |mut a: u8, mut b: u8| -> u8 {
            let mut p = 0u8;
            for _ in 0..8 {
                if (b & 1) != 0 {
                    p ^= a;
                }
                let hi = (a & 0x80) != 0;
                a <<= 1;
                if hi {
                    a ^= 0x1d;
                }
                b >>= 1;
            }
            p
        };
        let mut gen = vec![1u8];
        let mut alpha_pow = 1u8;
        for _ in 0..15 {
            let mut next = vec![0u8; gen.len() + 1];
            for (i, &c) in gen.iter().enumerate() {
                next[i] ^= c;
                next[i + 1] ^= gf_mul(c, alpha_pow);
            }
            gen = next;
            alpha_pow = gf_mul(alpha_pow, 2);
        }
        let mut ecc = vec![0u8; 15];
        for &byte in &data_cw {
            let factor = byte ^ ecc[0];
            ecc.remove(0);
            ecc.push(0);
            for i in 0..15 {
                ecc[i] ^= gf_mul(gen[i + 1], factor);
            }
        }

        let mut all_bits: Vec<bool> = Vec::with_capacity(70 * 8 + 7);
        for b in data_cw.into_iter().chain(ecc.into_iter()) {
            for shift in (0..8).rev() {
                all_bits.push(((b >> shift) & 1) != 0);
            }
        }
        all_bits.extend(std::iter::repeat_n(false, 7));

        // 3. 构建 29x29 功能图案与掩码 0 数据模块
        let mut mat = [[false; 29]; 29];
        let mut reserved = [[false; 29]; 29];

        let put_finder =
            |mat: &mut [[bool; 29]; 29], res: &mut [[bool; 29]; 29], r0: i32, c0: i32| {
                for dr in -1..=7 {
                    for dc in -1..=7 {
                        let (r, c) = (r0 + dr, c0 + dc);
                        if (0..29).contains(&r) && (0..29).contains(&c) {
                            let dark = (0..=6).contains(&dr)
                                && (0..=6).contains(&dc)
                                && (dr == 0
                                    || dr == 6
                                    || dc == 0
                                    || dc == 6
                                    || ((2..=4).contains(&dr) && (2..=4).contains(&dc)));
                            mat[r as usize][c as usize] = dark;
                            res[r as usize][c as usize] = true;
                        }
                    }
                }
            };
        put_finder(&mut mat, &mut reserved, 0, 0);
        put_finder(&mut mat, &mut reserved, 0, 22);
        put_finder(&mut mat, &mut reserved, 22, 0);

        // Alignment pattern at (22, 22)
        for dr in -2i32..=2 {
            for dc in -2i32..=2 {
                let (r, c) = ((22 + dr) as usize, (22 + dc) as usize);
                mat[r][c] = dr.abs().max(dc.abs()) != 1;
                reserved[r][c] = true;
            }
        }

        // Timing patterns
        for i in 8..21 {
            mat[6][i] = i % 2 == 0;
            reserved[6][i] = true;
            mat[i][6] = i % 2 == 0;
            reserved[i][6] = true;
        }

        // Dark module & format info reservation
        mat[21][8] = true;
        reserved[21][8] = true;
        for i in 0..9 {
            reserved[8][i] = true;
            reserved[i][8] = true;
        }
        for i in 0..8 {
            reserved[8][28 - i] = true;
            reserved[28 - i][8] = true;
        }

        // Zig-zag data placement with Mask 0: (r + c) % 2 == 0
        let mut bit_idx = 0;
        let mut col = 28i32;
        let mut upward = true;
        while col > 0 {
            if col == 6 {
                col -= 1;
            }
            for step in 0..29 {
                let r = if upward { 28 - step } else { step };
                for dc in 0..2 {
                    let c = (col - dc) as usize;
                    if !reserved[r][c] {
                        let mut bit = all_bits.get(bit_idx).copied().unwrap_or(false);
                        bit_idx += 1;
                        if (r + c) % 2 == 0 {
                            bit = !bit;
                        }
                        mat[r][c] = bit;
                    }
                }
            }
            upward = !upward;
            col -= 2;
        }

        // Format info for ECC Level L (01) + Mask 0 (000) -> 0x77C4 (MSB first: bit 14..=0)
        let fmt: u16 = 0x77c4;
        let fmt_bit = |idx: u8| -> bool { ((fmt >> idx) & 1) != 0 };
        let top_left_rows = [0usize, 1, 2, 3, 4, 5, 7, 8];
        for (i, &r) in top_left_rows.iter().enumerate() {
            mat[r][8] = fmt_bit(i as u8);
        }
        let top_left_cols = [7usize, 5, 4, 3, 2, 1, 0];
        for (i, &c) in top_left_cols.iter().enumerate() {
            mat[8][c] = fmt_bit((8 + i) as u8);
        }
        for i in 0..8 {
            mat[8][28 - i] = fmt_bit(i as u8);
        }
        for i in 0..7 {
            mat[22 + i][8] = fmt_bit((8 + i) as u8);
        }

        mat
    }

    fn render_qr_png(
        matrix: &[[bool; 29]; 29],
        module_px: u32,
        border_modules: u32,
        fg: Rgba<u8>,
        bg: Rgba<u8>,
    ) -> Vec<u8> {
        let total_mods = 29 + border_modules * 2;
        let dim = total_mods * module_px;
        let mut img = RgbaImage::from_pixel(dim, dim, bg);
        for r in 0..29u32 {
            for c in 0..29u32 {
                if matrix[r as usize][c as usize] {
                    let x0 = (border_modules + c) * module_px;
                    let y0 = (border_modules + r) * module_px;
                    for dy in 0..module_px {
                        for dx in 0..module_px {
                            img.put_pixel(x0 + dx, y0 + dy, fg);
                        }
                    }
                }
            }
        }
        let mut out = Vec::new();
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
            .unwrap();
        out
    }

    #[test]
    fn decodes_standard_tight_cropped_dark_mode_and_transparent_qr_images() {
        let uri = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP";
        let mat = encode_qr_v3_l_matrix(uri.as_bytes());

        // 1. 标准白底黑码 PNG + Data URL Base64 输入
        let normal_png = render_qr_png(
            &mat,
            6,
            4,
            Rgba([0, 0, 0, 255]),
            Rgba([255, 255, 255, 255]),
        );
        let data_url = format!("data:image/png;base64,{}", BASE64_STD.encode(&normal_png));
        let parsed = decode_totp_qr_base64(&data_url).unwrap();
        assert_eq!(parsed.totp_input, uri);
        assert_eq!(parsed.issuer.as_deref(), Some("GitHub"));
        assert_eq!(parsed.account.as_deref(), Some("alice"));
        assert_eq!(parsed.digits, 6);
        assert_eq!(parsed.period, 30);
        assert_eq!(parsed.algorithm, TotpAlgorithm::Sha1);

        let cfg = parse_totp_input(&parsed.totp_input).unwrap();
        assert_eq!(generate_totp_at(&cfg, 1_700_000_000).unwrap().code.len(), 6);

        // 2. 紧贴边缘截图（0 白边 + 1px/模块极小分辨率，验证自动放大与 Quiet Zone 补边）
        let tight_tiny_png = render_qr_png(
            &mat,
            1,
            0,
            Rgba([0, 0, 0, 255]),
            Rgba([255, 255, 255, 255]),
        );
        let parsed_tight = decode_totp_qr_bytes(&tight_tiny_png).unwrap();
        assert_eq!(parsed_tight.totp_input, uri);

        // 3. 深色模式截图（黑底白码，验证自动反色识别）
        let dark_mode_png = render_qr_png(
            &mat,
            5,
            2,
            Rgba([245, 245, 245, 255]),
            Rgba([18, 20, 26, 255]),
        );
        let parsed_dark = decode_totp_qr_bytes(&dark_mode_png).unwrap();
        assert_eq!(parsed_dark.totp_input, uri);

        // 4. 透明背景黑码 PNG（验证 Alpha 白底合成不会变全黑）
        let transparent_black_png = render_qr_png(
            &mat,
            5,
            2,
            Rgba([0, 0, 0, 255]),
            Rgba([0, 0, 0, 0]),
        );
        let parsed_trans = decode_totp_qr_bytes(&transparent_black_png).unwrap();
        assert_eq!(parsed_trans.totp_input, uri);

        // 5. 透明背景白码 PNG（验证黑底合成反色通道）
        let transparent_white_png = render_qr_png(
            &mat,
            5,
            2,
            Rgba([255, 255, 255, 255]),
            Rgba([0, 0, 0, 0]),
        );
        let parsed_trans_white = decode_totp_qr_bytes(&transparent_white_png).unwrap();
        assert_eq!(parsed_trans_white.totp_input, uri);
    }

    #[test]
    fn rejects_non_totp_qr_and_invalid_image_bytes() {
        // 普通网页链接二维码应明确提示不是 2FA 密钥
        let web_mat = encode_qr_v3_l_matrix(b"https://github.com/login");
        let web_png = render_qr_png(
            &web_mat,
            5,
            4,
            Rgba([0, 0, 0, 255]),
            Rgba([255, 255, 255, 255]),
        );
        let err = decode_totp_qr_bytes(&web_png).unwrap_err();
        assert!(err.to_string().contains("不是有效的两步验证"));

        // HOTP 二维码应给出明确不支持提示
        let hotp_mat = encode_qr_v3_l_matrix(b"otpauth://hotp/Test?secret=GEZDGNBVGY3TQOJQ");
        let hotp_png = render_qr_png(
            &hotp_mat,
            5,
            4,
            Rgba([0, 0, 0, 255]),
            Rgba([255, 255, 255, 255]),
        );
        let hotp_err = decode_totp_qr_bytes(&hotp_png).unwrap_err();
        assert!(hotp_err.to_string().contains("HOTP"));

        // 损坏图像字节应报错而非 panic
        assert!(decode_totp_qr_bytes(b"not-an-image").is_err());
        assert!(decode_totp_qr_base64("   ").is_err());
    }
}
