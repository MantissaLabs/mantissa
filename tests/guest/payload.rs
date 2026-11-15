use std::env;
use std::fs;
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::process::Command;

/// Exercises guest process, environment, and network behavior without adding
/// test tools to the initramfs.
fn main() {
    if std::env::args().nth(1).as_deref() == Some("network") {
        let _ipv4 = std::net::TcpListener::bind("192.0.2.2:0").unwrap();
        let _ipv6 = std::net::TcpListener::bind("[fd00::2]:0").unwrap();
        let mtu = fs::read_to_string("/sys/class/net/eth0/mtu").unwrap();

        print!("{mtu}");
        return;
    }

    let mode = std::env::args().nth(1);
    if mode.as_deref() == Some("check-dead") {
        let pid = std::env::args().nth(2).unwrap();
        match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => {
                let state = stat.rsplit_once(") ").unwrap().1.as_bytes()[0];

                assert_eq!(state, b'Z', "exec descendant is still running");
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => panic!("inspect exec descendant: {error}"),
        }

        return;
    }

    if mode.as_deref() == Some("check-groups") {
        let groups = fs::read_dir("/proc/1/root/sys/fs/cgroup")
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.as_encoded_bytes().starts_with(b"exec-"))
            .count();

        assert_eq!(groups, 1, "completed exec cgroups were not removed");

        return;
    }

    if matches!(mode.as_deref(), Some("detached" | "detached-wait")) {
        unsafe extern "C" {
            fn setsid() -> i32;
        }

        let mut command = Command::new("/payload");
        command.arg("sleep");

        // A new session escapes process-group signals. Exec ownership must still
        // terminate this descendant before releasing the request's capacity.
        unsafe {
            command.pre_exec(|| {
                if setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }

                Ok(())
            });
        }

        let child = command.spawn().unwrap();
        let pid = child.id();

        println!("{pid}");
        io::stdout().flush().unwrap();

        if mode.as_deref() == Some("detached") {
            return;
        }
    }

    if std::env::args().nth(1).as_deref() == Some("exec") {
        let greeting = env::var("GREETING").unwrap();
        println!("exec:{greeting}");

        let resolver = fs::read_to_string("/etc/resolv.conf").unwrap();
        print!("{resolver}");
        eprintln!("stderr");
        std::process::exit(7);
    }

    if std::env::args().nth(1).is_none() {
        let greeting = env::var("GREETING").unwrap();
        println!("ready:{greeting}");
        io::stdout().flush().unwrap();
    }

    loop {
        std::thread::park();
    }
}
