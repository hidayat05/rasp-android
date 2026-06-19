const KEY: u8 = 0xA3;

pub struct ObfStr(pub Vec<u8>);

impl ObfStr {
    pub fn reveal(&self) -> String {
        self.0.iter().map(|&b| (b ^ KEY) as char).collect()
    }
}

#[macro_export]
macro_rules! xstr {
    ($s:literal) => {{
        let raw = $s.as_bytes();
        let enc: Vec<u8> = raw.iter().map(|&b| b ^ 0xA3).collect();
        $crate::obfuscate::ObfStr(enc)
    }};
}

pub(crate) use xstr;

pub fn decrypt_bytes(data: &[u8]) -> Vec<u8> {
    data.iter().map(|&b| b ^ KEY).collect()
}

pub fn encrypt_bytes(data: &[u8]) -> Vec<u8> {
    data.iter().map(|&b| b ^ KEY).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xstr_roundtrip() {
        let s = xstr!("hello");
        assert_eq!(s.reveal(), "hello");
    }

    #[test]
    fn test_xstr_empty() {
        let s = xstr!("");
        assert_eq!(s.reveal(), "");
    }

    #[test]
    fn test_xstr_special_chars() {
        let s = xstr!("com/example/rasp/NativeBridge");
        assert_eq!(s.reveal(), "com/example/rasp/NativeBridge");
    }

    #[test]
    fn test_xstr_signature() {
        let s = xstr!("([B)[B");
        assert_eq!(s.reveal(), "([B)[B");
    }

    #[test]
    fn test_xstr_unicode() {
        let s = xstr!("abc123!@#");
        assert_eq!(s.reveal(), "abc123!@#");
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let data = b"hello world";
        let enc = encrypt_bytes(data);
        assert_ne!(enc, data);
        let dec = decrypt_bytes(&enc);
        assert_eq!(dec, data);
    }

    #[test]
    fn test_encrypt_decrypt_empty() {
        let data = b"";
        let enc = encrypt_bytes(data);
        assert!(enc.is_empty());
        let dec = decrypt_bytes(&enc);
        assert!(dec.is_empty());
    }

    #[test]
    fn test_encrypt_decrypt_binary() {
        let data = &[0x00, 0xFF, 0xA3, 0x5C, 0x00];
        let enc = encrypt_bytes(data);
        assert_eq!(enc.len(), data.len());
        let dec = decrypt_bytes(&enc);
        assert_eq!(dec, data);
    }

    #[test]
    fn test_encrypt_deterministic() {
        let data = b"test";
        assert_eq!(encrypt_bytes(data), encrypt_bytes(data));
    }

    #[test]
    fn test_xstr_encrypted_bytes_not_equal_plain() {
        let s = xstr!("secret");
        assert_ne!(s.0, b"secret");
    }

    #[test]
    fn test_reveal_multiple_times() {
        let s = xstr!("hello");
        assert_eq!(s.reveal(), "hello");
        assert_eq!(s.reveal(), "hello");
    }

    #[test]
    fn test_encrypt_decrypt_all_bytes() {
        let data: Vec<u8> = (0..=255).collect();
        let enc = encrypt_bytes(&data);
        let dec = decrypt_bytes(&enc);
        assert_eq!(dec, data);
    }

    #[test]
    fn test_encrypt_decrypt_double_encrypt() {
        let data = b"double";
        let enc = encrypt_bytes(data);
        let enc2 = encrypt_bytes(&enc);
        assert_eq!(enc2, data);
    }
}
