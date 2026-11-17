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
    check_file_capabilities();

    let sparse = fs::metadata("/sparse").unwrap();
    let tail_offset = 16 * 1024 * 1024;
    let expected_tail = b"tail";
    // Unix file metadata counts allocated storage in 512-byte units.
    let allocated_bytes = sparse.blocks() * 512;

    assert_eq!(sparse.len(), tail_offset + expected_tail.len() as u64);
    assert!(
        allocated_bytes < sparse.len() / 4,
        "sparse file allocated {allocated_bytes} bytes for {} logical bytes",
        sparse.len()
    );

    let mut file = fs::File::open("/sparse").unwrap();
    file.seek(SeekFrom::Start(tail_offset)).unwrap();
    let mut tail = vec![0; expected_tail.len()];
    file.read_exact(&mut tail).unwrap();

    assert_eq!(tail, expected_tail);

    println!("image-filesystem-ok");
}

/// Decodes the capability attribute into named Linux fields so preservation failures
/// report the grant that changed rather than an unexplained byte-array mismatch.
fn check_file_capabilities() {
    const REVISION_2: u32 = 2 << 24;
    const EFFECTIVE: u32 = 1;
    const CAP_NET_BIND_SERVICE: u32 = 10;

    let capabilities = attribute("/capability", "security.capability");
    assert_eq!(
        capabilities.len(),
        5 * size_of::<u32>(),
        "file capability revision 2 has five words"
    );
    let words: Vec<u32> = capabilities
        .chunks_exact(size_of::<u32>())
        .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
        .collect();
    let [
        revision_and_flags,
        permitted_low,
        inheritable_low,
        permitted_high,
        inheritable_high,
    ] = words.as_slice()
    else {
        unreachable!("capability attribute length was checked above");
    };

    assert_eq!(
        *revision_and_flags,
        REVISION_2 | EFFECTIVE,
        "capability revision and effective flag changed"
    );
    assert_eq!(
        *permitted_low,
        1 << CAP_NET_BIND_SERVICE,
        "CAP_NET_BIND_SERVICE grant changed"
    );
    assert_eq!(*permitted_high, 0, "unexpected capability above 31");
    assert_eq!(
        (*inheritable_low, *inheritable_high),
        (0, 0),
        "file must not grant inheritable capabilities"
    );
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
