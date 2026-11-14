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

    if std::env::args().nth(1).as_deref() == Some("detached") {
        unsafe extern "C" {
            fn setsid() -> i32;
        }

        let mut command = Command::new("/payload");
        command.arg("sleep");

        // Detach this child from the exec process group so the test also checks
        // deadlines when a surviving descendant keeps the output pipe open.
        unsafe {
            command.pre_exec(|| {
                setsid();
                Ok(())
            });
        }

        command.spawn().unwrap();
        return;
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
