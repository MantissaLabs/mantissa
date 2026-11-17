use std::env;
use std::ffi::{CString, c_char};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;

unsafe extern "C" {
    fn getxattr(path: *const c_char, name: *const c_char, value: *mut u8, size: usize) -> isize;
    fn getuid() -> u32;
    fn getgid() -> u32;
}

/// Reads real guest filesystem attributes without depending on tools inside the application image.
fn attribute(path: &str, name: &str) -> Vec<u8> {
    let path = CString::new(path).unwrap();
    let name = CString::new(name).unwrap();
    let mut value = vec![0u8; 1024];
    let length = unsafe {
        getxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_mut_ptr(),
            value.len(),
        )
    };
    assert!(
        length >= 0,
        "read image attribute {}: {}",
        name.to_string_lossy(),
        std::io::Error::last_os_error()
    );
    value.truncate(length as usize);

    value
}

/// Verifies the filesystem visible after Firecracker boots the automatically prepared ext4 disk.
fn filesystem() {
    let owned = fs::metadata("/owned").unwrap();
    assert_eq!((owned.uid(), owned.gid()), (1234, 5678));
    assert_eq!(owned.mode() & 0o7777, 0o6755);

    assert_eq!(owned.ino(), fs::metadata("/hard").unwrap().ino());
    assert_eq!(
        fs::read_link("/symbolic").unwrap().to_str().unwrap(),
        "/owned"
    );
    assert_eq!(fs::read("/symbolic").unwrap(), b"owned-content");

    assert!(!std::path::Path::new("/remove").exists());
    assert!(!std::path::Path::new("/opaque/old").exists());
    assert_eq!(fs::read("/opaque/new").unwrap(), b"retained");
    assert!(!std::path::Path::new("/.wh.remove").exists());
    assert!(!std::path::Path::new("/opaque/.wh..wh..opq").exists());

    assert_eq!(attribute("/attribute", "user.fixture"), b"preserved");
    assert_eq!(
        attribute("/capability", "security.capability"),
        [1, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );

    let sparse = fs::metadata("/sparse").unwrap();
    assert_eq!(sparse.len(), 16 * 1024 * 1024 + 4);
    assert!(sparse.blocks() * 512 < sparse.len() / 4);

    let mut file = fs::File::open("/sparse").unwrap();
    file.seek(SeekFrom::Start(16 * 1024 * 1024)).unwrap();
    let mut tail = [0; 4];
    file.read_exact(&mut tail).unwrap();
    assert_eq!(tail, *b"tail");

    println!("image-filesystem-ok");
}

/// Reports application defaults identically under Docker and the guest supervisor.
fn main() {
    let mode = env::args().nth(1).unwrap();
    if mode == "filesystem" {
        filesystem();
        return;
    }

    let first = env::var("FIRST").unwrap();
    let second = env::var("SECOND").unwrap();
    let directory = env::current_dir().unwrap();
    let uid = unsafe { getuid() };
    let gid = unsafe { getgid() };

    println!(
        "{mode}:{first}:{second}:{}:{uid}:{gid}",
        directory.display()
    );
}
