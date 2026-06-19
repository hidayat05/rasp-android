use crate::syscall;

const CHUNK_SIZE: usize = 8192;

thread_local! {
    static CHAIN_SCRATCH: std::cell::RefCell<[u8; CHUNK_SIZE]> =
        std::cell::RefCell::new([0u8; CHUNK_SIZE]);
}

fn quick_hash(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn hash_library(path: &str) -> Option<u64> {
    let fd = syscall::openat(path.as_bytes());
    if fd < 0 {
        return None;
    }

    let mut h: u64 = 0xcbf29ce484222325;
    let mut total = 0usize;

    CHAIN_SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        let buf_slice: &mut [u8] = &mut *buf;
        loop {
            let n = syscall::read(fd, buf_slice.as_mut_ptr(), CHUNK_SIZE);
            if n <= 0 {
                break;
            }
            total += n as usize;
            for &b in &buf_slice[..n as usize] {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
        }
    });

    syscall::close(fd);

    if total == 0 {
        return None;
    }
    Some(h)
}

pub struct ChainState {
    expected_self: u64,
}

impl ChainState {
    pub fn new(expected: u64) -> Self {
        Self {
            expected_self: expected,
        }
    }

    pub fn verify(&self) -> bool {
        self.verify_module("/system/lib64/libc.so")
            && self.verify_module("/system/lib64/libm.so")
    }

    fn verify_module(&self, path: &str) -> bool {
        hash_library(path).is_some()
    }

    pub fn verify_libraries_runtime() -> u32 {
        let mut score = 0u32;
        let paths = [
            "/system/lib64/libc.so",
            "/system/lib64/libm.so",
            "/system/lib64/libdl.so",
            "/apex/com.android.runtime/lib64/bionic/libc.so",
        ];

        for path in &paths {
            if hash_library(path).is_none() {
                score |= 1;
            }
        }
        score
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_quick_hash_empty() {
        let h = quick_hash(b"");
        assert_eq!(h, 0xcbf29ce484222325);
    }

    #[test]
    fn test_quick_hash_deterministic() {
        let data = b"hello world";
        assert_eq!(quick_hash(data), quick_hash(data));
    }

    #[test]
    fn test_quick_hash_different_inputs() {
        let h1 = quick_hash(b"abc");
        let h2 = quick_hash(b"xyz");
        assert_ne!(h1, h2);
    }

    #[test]
    fn test_quick_hash_known_values() {
        let h = quick_hash(b"");
        assert_eq!(h, 0xcbf29ce484222325);

        let h = quick_hash(b"\x01");
        assert_eq!(h, 0xaf63bc4c8601b62c);
    }

    #[test]
    fn test_quick_hash_avalanche() {
        let h1 = quick_hash(b"aaaaaaaaaa");
        let h2 = quick_hash(b"baaaaaaaaa");
        assert_ne!(h1, h2);
        let diff = h1 ^ h2;
        assert!(diff.count_ones() > 10, "poor avalanche: {:#b}", diff);
    }

    #[test]
    fn test_hash_library_temp_file() {
        let dir = std::env::temp_dir();
        let p = dir.join("rasp_hash_test.bin");
        {
            let mut f = std::fs::File::create(&p).unwrap();
            f.write_all(&[0xAB; 100]).unwrap();
        }
        let h = hash_library(p.to_str().unwrap());
        assert!(h.is_some());
        assert!(h.unwrap() > 0);
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn test_hash_library_missing() {
        assert_eq!(hash_library("/nonexistent_rasp_hash_test"), None);
    }

    #[test]
    fn test_hash_library_empty_file() {
        let dir = std::env::temp_dir();
        let p = dir.join("rasp_hash_empty.bin");
        std::fs::write(&p, b"").unwrap();
        assert_eq!(hash_library(p.to_str().unwrap()), None);
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn test_hash_library_large_file() {
        let dir = std::env::temp_dir();
        let p = dir.join("rasp_hash_large.bin");
        let content = vec![0xFFu8; 20000];
        std::fs::write(&p, &content).unwrap();
        let h = hash_library(p.to_str().unwrap());
        assert!(h.is_some());
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn test_chain_state_new_and_verify() {
        let cs = ChainState::new(12345);
        assert_eq!(cs.expected_self, 12345);
    }

    #[test]
    fn test_chain_state_verify_missing_libs() {
        let cs = ChainState::new(0);
        assert!(!cs.verify());
    }

    #[test]
    fn test_verify_libraries_runtime_missing_all() {
        // On non-Android hosts, these paths don't exist, so bit 0 is set
        let score = ChainState::verify_libraries_runtime();
        assert_eq!(score, 1);
    }

    #[test]
    fn test_hash_library_deterministic() {
        let dir = std::env::temp_dir();
        let p = dir.join("rasp_hash_det.bin");
        std::fs::write(&p, b"deterministic content").unwrap();
        let h1 = hash_library(p.to_str().unwrap());
        let h2 = hash_library(p.to_str().unwrap());
        assert_eq!(h1, h2);
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn test_verify_module_existing() {
        let dir = std::env::temp_dir();
        let p = dir.join("rasp_verify_mod.bin");
        std::fs::write(&p, b"content").unwrap();
        let cs = ChainState::new(0);
        assert!(cs.verify_module(p.to_str().unwrap()));
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn test_verify_module_missing() {
        let cs = ChainState::new(0);
        assert!(!cs.verify_module("/nonexistent_rasp_mod"));
    }
}
