//! 网易云音乐 WEAPI 纯 Rust 加密实现：FIPS-197 AES-128-CBC (PKCS#7)、RSA-1024 模幂、
//! Base64 与表单 URL 编码。零外部加密依赖，可直接编译到 `wasm32-unknown-unknown`。

/// WEAPI 第一轮固定 AES-128 密钥。
const PRESET_KEY: &[u8; 16] = b"0CoJUm6Qyw8W8jud";
/// WEAPI 两轮共用的 AES-CBC 初始向量。
const CBC_IV: &[u8; 16] = b"0102030405060708";
/// WEAPI 固定 RSA 公钥指数（65537）。
const RSA_EXPONENT: u32 = 0x010001;
/// WEAPI 固定 RSA-1024 模数（128 字节大端十六进制）。
const RSA_MODULUS_HEX: &str = "00e0b509f6259df8642dbc35662901477df22677ec152b5ff68ace615bb7b725152b3ab17a876aea8a5aa76d2e417629ec4ee341f56135fccf695280104e0312ecbda92557c93870114af6c9d05c4f7f0c3685b7a46bee255932575cce10b424d813cfe4875d3e82047b97ddef52741d546b8e289dc6935b3ece0462db0a22b8e7";

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// 按 payload 内容派生 16 字节合法 ASCII 会话密钥（零 WASI 随机数依赖）。
pub fn derive_secret_key(seed: u64, payload: &str) -> [u8; 16] {
    const ALPHABET: &[u8; 62] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ seed;
    for byte in payload.bytes() {
        state = state.wrapping_mul(0x0000_0100_0000_01b3) ^ u64::from(byte);
    }
    let mut key = [0u8; 16];
    for slot in &mut key {
        // SplitMix64 步进
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        *slot = ALPHABET[(z as usize) % ALPHABET.len()];
    }
    key
}

/// 生成 WEAPI 表单体 `params=...&encSecKey=...`。
pub fn weapi_form_body(json_payload: &str, secret_key: &[u8; 16]) -> String {
    let (params, enc_sec_key) = weapi_encrypt(json_payload, secret_key);
    format!(
        "params={}&encSecKey={}",
        form_urlencode(&params),
        enc_sec_key
    )
}

/// 执行 WEAPI 双轮 AES-128-CBC + RSA-1024 加密，返回 `(params, encSecKey)`。
pub fn weapi_encrypt(json_payload: &str, secret_key: &[u8; 16]) -> (String, String) {
    let step1 = base64_encode(&aes128_cbc_pkcs7(
        json_payload.as_bytes(),
        PRESET_KEY,
        CBC_IV,
    ));
    let params = base64_encode(&aes128_cbc_pkcs7(step1.as_bytes(), secret_key, CBC_IV));
    let mut reversed = *secret_key;
    reversed.reverse();
    let enc_sec_key = rsa_modpow_hex(&reversed, RSA_EXPONENT, RSA_MODULUS_HEX);
    (params, enc_sec_key)
}

pub fn aes128_cbc_pkcs7(plaintext: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Vec<u8> {
    let round_keys = aes128_expand_key(key);
    let pad = 16 - (plaintext.len() % 16);
    let mut padded = Vec::with_capacity(plaintext.len() + pad);
    padded.extend_from_slice(plaintext);
    padded.resize(plaintext.len() + pad, pad as u8);

    let mut out = Vec::with_capacity(padded.len());
    let mut prev = *iv;
    for chunk in padded.chunks_exact(16) {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ prev[i];
        }
        aes128_encrypt_block(&mut block, &round_keys);
        out.extend_from_slice(&block);
        prev = block;
    }
    out
}

fn aes128_expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut words = [[0u8; 4]; 44];
    for i in 0..4 {
        words[i].copy_from_slice(&key[i * 4..i * 4 + 4]);
    }
    for i in 4..44 {
        let mut temp = words[i - 1];
        if i % 4 == 0 {
            temp.rotate_left(1);
            for b in &mut temp {
                *b = SBOX[*b as usize];
            }
            temp[0] ^= RCON[i / 4 - 1];
        }
        for j in 0..4 {
            words[i][j] = words[i - 4][j] ^ temp[j];
        }
    }
    let mut round_keys = [[0u8; 16]; 11];
    for r in 0..11 {
        for c in 0..4 {
            round_keys[r][c * 4..c * 4 + 4].copy_from_slice(&words[r * 4 + c]);
        }
    }
    round_keys
}

pub fn aes128_encrypt_block(state: &mut [u8; 16], round_keys: &[[u8; 16]; 11]) {
    add_round_key(state, &round_keys[0]);
    for rk in &round_keys[1..10] {
        sub_bytes(state);
        shift_rows(state);
        mix_columns(state);
        add_round_key(state, rk);
    }
    sub_bytes(state);
    shift_rows(state);
    add_round_key(state, &round_keys[10]);
}

fn add_round_key(state: &mut [u8; 16], rk: &[u8; 16]) {
    for (s, &k) in state.iter_mut().zip(rk.iter()) {
        *s ^= k;
    }
}

fn sub_bytes(state: &mut [u8; 16]) {
    for b in state.iter_mut() {
        *b = SBOX[*b as usize];
    }
}

fn shift_rows(s: &mut [u8; 16]) {
    // 列主序状态矩阵：row r, col c => index c*4 + r
    let t1 = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t1;

    s.swap(2, 10);
    s.swap(6, 14);

    let t3 = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t3;
}

fn xtime(x: u8) -> u8 {
    let hi = (x & 0x80) != 0;
    let res = x << 1;
    if hi { res ^ 0x1b } else { res }
}

fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        let t = a0 ^ a1 ^ a2 ^ a3;
        s[i] = a0 ^ t ^ xtime(a0 ^ a1);
        s[i + 1] = a1 ^ t ^ xtime(a1 ^ a2);
        s[i + 2] = a2 ^ t ^ xtime(a2 ^ a3);
        s[i + 3] = a3 ^ t ^ xtime(a3 ^ a0);
    }
}

/// 1088 位（17 × u64）小端无符号大整数，专用于 RSA-1024 无溢出模乘与模幂。
#[derive(Clone, Copy, PartialEq, Eq)]
struct BigU1088([u64; 17]);

impl BigU1088 {
    const ZERO: Self = Self([0; 17]);
    const ONE: Self = Self([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut limbs = [0u64; 17];
        for (idx, &byte) in bytes.iter().rev().enumerate() {
            let limb = idx / 8;
            let shift = (idx % 8) * 8;
            if limb < 17 {
                limbs[limb] |= u64::from(byte) << shift;
            }
        }
        Self(limbs)
    }

    fn from_hex(hex: &str) -> Self {
        let trimmed = hex.trim();
        let mut bytes = Vec::with_capacity(trimmed.len().div_ceil(2));
        let mut chars = trimmed.as_bytes();
        if chars.len() % 2 == 1 {
            bytes.push(hex_nibble(chars[0]));
            chars = &chars[1..];
        }
        for pair in chars.chunks_exact(2) {
            bytes.push((hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]));
        }
        Self::from_be_bytes(&bytes)
    }

    fn ge(&self, other: &Self) -> bool {
        for i in (0..17).rev() {
            if self.0[i] != other.0[i] {
                return self.0[i] > other.0[i];
            }
        }
        true
    }

    fn add_assign(&mut self, other: &Self) {
        let mut carry = 0u128;
        for i in 0..17 {
            let sum = u128::from(self.0[i]) + u128::from(other.0[i]) + carry;
            self.0[i] = sum as u64;
            carry = sum >> 64;
        }
    }

    fn sub_assign(&mut self, other: &Self) {
        let mut borrow = 0u128;
        for i in 0..17 {
            let lhs = u128::from(self.0[i]);
            let rhs = u128::from(other.0[i]) + borrow;
            if lhs >= rhs {
                self.0[i] = (lhs - rhs) as u64;
                borrow = 0;
            } else {
                self.0[i] = ((1u128 << 64) + lhs - rhs) as u64;
                borrow = 1;
            }
        }
    }

    fn shl1(&mut self) {
        let mut carry = 0u64;
        for limb in &mut self.0 {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
    }

    fn bit(&self, bit_idx: usize) -> bool {
        let limb = bit_idx / 64;
        let offset = bit_idx % 64;
        limb < 17 && ((self.0[limb] >> offset) & 1) != 0
    }

    fn mul_mod(a: &Self, b: &Self, m: &Self) -> Self {
        let mut acc = Self::ZERO;
        let mut base = *a;
        while base.ge(m) {
            base.sub_assign(m);
        }
        for bit_idx in 0..1024 {
            if b.bit(bit_idx) {
                acc.add_assign(&base);
                if acc.ge(m) {
                    acc.sub_assign(m);
                }
            }
            base.shl1();
            if base.ge(m) {
                base.sub_assign(m);
            }
        }
        acc
    }

    fn pow_mod(base: &Self, mut exp: u32, m: &Self) -> Self {
        let mut result = Self::ONE;
        let mut cur = *base;
        while cur.ge(m) {
            cur.sub_assign(m);
        }
        while exp > 0 {
            if (exp & 1) != 0 {
                result = Self::mul_mod(&result, &cur, m);
            }
            exp >>= 1;
            if exp > 0 {
                cur = Self::mul_mod(&cur, &cur, m);
            }
        }
        result
    }

    fn to_hex_256(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(256);
        for limb_idx in (0..16).rev() {
            let limb = self.0[limb_idx];
            for shift in (0..16).rev() {
                let nibble = ((limb >> (shift * 4)) & 0xf) as usize;
                out.push(HEX[nibble] as char);
            }
        }
        out
    }
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

pub fn rsa_modpow_hex(msg: &[u8], exp: u32, modulus_hex: &str) -> String {
    let base = BigU1088::from_be_bytes(msg);
    let modulus = BigU1088::from_hex(modulus_hex);
    BigU1088::pow_mod(&base, exp, &modulus).to_hex_256()
}

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn form_urlencode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            other => {
                out.push('%');
                out.push(HEX[(other >> 4) as usize] as char);
                out.push(HEX[(other & 0xf) as usize] as char);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        BigU1088, aes128_encrypt_block, aes128_expand_key, base64_encode, derive_secret_key,
        weapi_encrypt, weapi_form_body,
    };

    #[test]
    fn aes128_matches_nist_fips_197_appendix_c1() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let mut block = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let rk = aes128_expand_key(&key);
        aes128_encrypt_block(&mut block, &rk);
        assert_eq!(
            block,
            [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a,
            ]
        );
    }

    #[test]
    fn rsa_modpow_matches_known_values() {
        // 经典 RSA 小向量：65^17 mod 3233 = 2790，3^17 mod 3233 = 1211
        let modulus = BigU1088::from_be_bytes(&3233u16.to_be_bytes());
        assert_eq!(
            BigU1088::pow_mod(&BigU1088::from_be_bytes(&[65]), 17, &modulus).0[0],
            2790
        );
        assert_eq!(
            BigU1088::pow_mod(&BigU1088::from_be_bytes(&[3]), 17, &modulus).0[0],
            1211
        );
    }

    #[test]
    fn weapi_encrypt_produces_valid_params_and_256_hex_enc_sec_key() {
        let key = *b"0123456789abcdef";
        let (params, enc_sec_key) = weapi_encrypt(r#"{"type":1}"#, &key);
        assert!(!params.is_empty());
        assert_eq!(enc_sec_key.len(), 256);
        assert!(enc_sec_key.bytes().all(|b| b.is_ascii_hexdigit()));

        let body = weapi_form_body(r#"{"s":"夜航星"}"#, &derive_secret_key(7, "test"));
        assert!(body.starts_with("params="));
        assert!(body.contains("&encSecKey="));
        assert_eq!(base64_encode(b"Capstan"), "Q2Fwc3Rhbg==");
    }
}
