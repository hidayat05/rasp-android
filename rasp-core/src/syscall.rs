#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
mod arch {
    const AT_FDCWD: i64 = -100;
    const __NR_OPENAT: i64 = 257;
    const __NR_READ: i64 = 63;
    const __NR_CLOSE: i64 = 57;
    const __NR_GETPID: i64 = 172;

    pub fn openat(path: &[u8]) -> i64 {
        let cstr = match std::ffi::CString::new(path) {
            Ok(c) => c,
            Err(_) => return -1,
        };
        let fd: i64;
        unsafe {
            core::arch::asm!(
                "mov x0, {dirfd}",
                "mov x1, {path}",
                "mov x2, {flags}",
                "mov x3, {mode}",
                "mov x8, {nr}",
                "svc #0",
                "mov {fd}, x0",
                dirfd = in(reg) AT_FDCWD,
                path = in(reg) cstr.as_ptr(),
                flags = in(reg) 0i64,
                mode = in(reg) 0i64,
                nr = in(reg) __NR_OPENAT,
                fd = out(reg) fd,
                out("x0") _, out("x1") _, out("x2") _, out("x3") _, out("x8") _,
            );
        }
        fd
    }

    pub fn read(fd: i64, buf: *mut u8, count: usize) -> i64 {
        let n: i64;
        unsafe {
            core::arch::asm!(
                "mov x0, {fd}",
                "mov x1, {buf}",
                "mov x2, {count}",
                "mov x8, {nr}",
                "svc #0",
                "mov {n}, x0",
                fd = in(reg) fd,
                buf = in(reg) buf,
                count = in(reg) count,
                nr = in(reg) __NR_READ,
                n = out(reg) n,
                out("x0") _, out("x1") _, out("x2") _, out("x8") _,
            );
        }
        n
    }

    pub fn close(fd: i64) -> i64 {
        let ret: i64;
        unsafe {
            core::arch::asm!(
                "mov x0, {fd}",
                "mov x8, {nr}",
                "svc #0",
                "mov {ret}, x0",
                fd = in(reg) fd,
                nr = in(reg) __NR_CLOSE,
                ret = out(reg) ret,
                out("x0") _, out("x8") _,
            );
        }
        ret
    }

    pub fn getpid() -> i64 {
        let pid: i64;
        unsafe {
            core::arch::asm!(
                "mov x8, {nr}",
                "svc #0",
                "mov {pid}, x0",
                nr = in(reg) __NR_GETPID,
                pid = out(reg) pid,
                out("x0") _, out("x8") _,
            );
        }
        pid
    }
}

#[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
mod arch {
    use libc;

    pub fn openat(path: &[u8]) -> i64 {
        let cstr = match std::ffi::CString::new(path) {
            Ok(c) => c,
            Err(_) => return -1,
        };
        unsafe { libc::open(cstr.as_ptr(), libc::O_RDONLY) as i64 }
    }

    pub fn read(fd: i64, buf: *mut u8, count: usize) -> i64 {
        unsafe { libc::read(fd as i32, buf as *mut libc::c_void, count) as i64 }
    }

    pub fn close(fd: i64) -> i64 {
        unsafe { libc::close(fd as i32) as i64 }
    }

    pub fn getpid() -> i64 {
        unsafe { libc::getpid() as i64 }
    }
}

#[cfg(not(test))]
pub use arch::*;

#[cfg(test)]
pub(crate) use test_arch::*;

#[cfg(test)]
pub(crate) mod test_arch {
    use libc;

    pub fn openat(path: &[u8]) -> i64 {
        let cstr = match std::ffi::CString::new(path) {
            Ok(c) => c,
            Err(_) => return -1,
        };
        unsafe { libc::open(cstr.as_ptr(), libc::O_RDONLY) as i64 }
    }

    pub fn read(fd: i64, buf: *mut u8, count: usize) -> i64 {
        unsafe { libc::read(fd as i32, buf as *mut libc::c_void, count) as i64 }
    }

    pub fn close(fd: i64) -> i64 {
        unsafe { libc::close(fd as i32) as i64 }
    }

    pub fn getpid() -> i64 {
        unsafe { libc::getpid() as i64 }
    }
}

pub fn read_file_atomic(path: &[u8], buf: &mut Vec<u8>) -> bool {
    let fd = openat(path);
    if fd < 0 {
        return false;
    }

    let mut tmp = [0u8; 1024];
    loop {
        let n = read(fd, tmp.as_mut_ptr(), tmp.len());
        if n <= 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n as usize]);
    }

    close(fd);
    true
}

pub fn read_small_file(path: &[u8], buf: &mut [u8]) -> Option<usize> {
    let fd = openat(path);
    if fd < 0 {
        return None;
    }
    let n = read(fd, buf.as_mut_ptr(), buf.len());
    close(fd);
    if n <= 0 { None } else { Some(n as usize) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_read_small_file_ok() {
        let dir = std::env::temp_dir();
        let path = dir.join("rasp_test_small.txt");
        std::fs::write(&path, b"hello world").unwrap();
        let p = path.to_str().unwrap();
        let mut buf = [0u8; 64];
        let n = read_small_file(p.as_bytes(), &mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello world");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn test_read_small_file_missing() {
        let mut buf = [0u8; 64];
        assert_eq!(read_small_file(b"/nonexistent/rasp_test_file\0", &mut buf), None);
    }

    #[test]
    fn test_read_file_atomic_ok() {
        let dir = std::env::temp_dir();
        let path = dir.join("rasp_test_atomic.txt");
        let content = b"line1\nline2\nline3\n";
        std::fs::write(&path, content).unwrap();
        let p = path.to_str().unwrap();
        let mut buf = Vec::new();
        assert!(read_file_atomic(p.as_bytes(), &mut buf));
        assert_eq!(buf.as_slice(), content);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn test_read_file_atomic_missing() {
        let mut buf = Vec::new();
        assert!(!read_file_atomic(b"/nonexistent/rasp_test\0", &mut buf));
        assert!(buf.is_empty());
    }

    #[test]
    fn test_read_small_file_empty() {
        let dir = std::env::temp_dir();
        let path = dir.join("rasp_test_empty.txt");
        std::fs::write(&path, b"").unwrap();
        let p = path.to_str().unwrap();
        let mut buf = [0u8; 64];
        assert_eq!(read_small_file(p.as_bytes(), &mut buf), None);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn test_read_file_atomic_large() {
        let dir = std::env::temp_dir();
        let path = dir.join("rasp_test_large.txt");
        let content = vec![b'A'; 5000];
        std::fs::write(&path, &content).unwrap();
        let p = path.to_str().unwrap();
        let mut buf = Vec::new();
        assert!(read_file_atomic(p.as_bytes(), &mut buf));
        assert_eq!(buf.len(), 5000);
        assert_eq!(&buf[..10], &[b'A'; 10]);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn test_openat_null_in_path() {
        let path = b"hello\0world";
        let fd = test_arch::openat(path);
        assert!(fd < 0, "CString should reject interior null");
    }

    #[test]
    fn test_getpid_positive() {
        let pid = test_arch::getpid();
        assert!(pid > 0, "PID should be positive, got {}", pid);
    }
}
