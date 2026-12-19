use std::env;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::Duration;

/// Exercises guest process, environment, and network behavior without adding
/// test tools to the initramfs.
fn main() {
    let mode = std::env::args().nth(1);

    match mode.as_deref() {
        Some("serve-overlay") => {
            serve_overlay();
            return;
        }
        Some("configuration") => {
            check_configuration();
            return;
        }
        Some("commit-volume-probe") => {
            commit_volume_probe();
            return;
        }
        Some("agent-turn") => {
            agent_turn();
            return;
        }
        Some("write-session-file") => {
            // Leave durability to the guest supervisor when the application exits.
            fs::write("/session-file", b"first run").expect("write the session file");
            return;
        }
        Some("edit-session-file") => {
            let contents = fs::read("/session-file").expect("restore the first run's file");
            assert_eq!(contents, b"first run");

            fs::write("/session-file", b"second run").expect("edit the restored copy");
            return;
        }
        Some("write-restart-marker") => {
            let mut file = fs::File::create("/restart-marker").expect("open private disk marker");
            file.write_all(b"first boot")
                .expect("write private disk marker");
            file.sync_all().expect("flush private disk marker");
            fs::File::open("/")
                .expect("open private disk directory")
                .sync_all()
                .expect("flush private disk directory");
            println!("first boot");
            std::process::exit(7);
        }
        Some("read-restart-marker") => {
            let marker = fs::read("/restart-marker").expect("read marker from the first boot");
            let greeting = env::var("GREETING").expect("read refreshed launch environment");

            assert_eq!(marker, b"first boot");
            assert_eq!(greeting, "second boot");
            println!("{greeting}");
            return;
        }
        Some("main-terminal") => {
            run_main_terminal();
            return;
        }
        Some("check-launch-secrets") => {
            check_launch_secrets();
            return;
        }
        Some("process-limit") => {
            check_process_limit();
            return;
        }
        Some("oom") => {
            const ALLOCATION_BYTES: usize = 1024 * 1024;
            const PAGE_BYTES: usize = 4096;

            let mut allocations = Vec::new();

            loop {
                let mut bytes = vec![0u8; ALLOCATION_BYTES];

                // Dirty every guest page so the cgroup accounts physical memory
                // instead of leaving the allocation backed by shared zero pages.
                for index in (0..bytes.len()).step_by(PAGE_BYTES) {
                    bytes[index] = 1;
                }

                allocations.push(std::hint::black_box(bytes));
            }
        }
        Some("sandbox-read") => {
            assert_eq!(fs::read("permitted").expect("read from the previous command"), b"permitted");
            return;
        }
        Some("sandbox-main" | "sandbox-exec" | "sandbox-terminal-exec") => {
            assert!(fs::write("/forbidden", b"denied").is_err());
            fs::write("/tmp/permitted", b"permitted").unwrap();

            assert!(
                TcpListener::bind("127.0.0.1:0").is_err(),
                "TCP remained available"
            );
            assert!(
                std::net::UdpSocket::bind("127.0.0.1:0").is_err(),
                "UDP remained available"
            );
            assert!(
                fs::OpenOptions::new()
                    .write(true)
                    .open("/mantissa-sandbox-init")
                    .is_err()
            );

            if mode.as_deref() == Some("sandbox-exec") {
                return;
            }
            if mode.as_deref() == Some("sandbox-terminal-exec") {
                assert!(io::stdin().is_terminal(), "exec has no terminal on stdin");
                assert!(io::stdout().is_terminal(), "exec has no terminal on stdout");
                let mut input = String::new();
                io::stdin()
                    .read_to_string(&mut input)
                    .expect("receive stdin and EOF");
                println!("received {} bytes", input.len());

                return;
            }

            println!("sandbox-ready");
            io::stdout().flush().unwrap();
        }
        _ => {}
    }

    if mode.as_deref() == Some("network") {
        check_network();
        return;
    }

    if mode.as_deref() == Some("check-dead") {
        let pid = std::env::args().nth(2).unwrap();

        match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => {
                // The command name can contain spaces and parentheses. The process
                // state is the first field after its final closing parenthesis.
                let (_, fields) = stat.rsplit_once(") ").expect("process command name");
                let state = fields.split_whitespace().next().expect("process state");

                // A zombie has stopped executing and only awaits reaping by PID 1.
                const ZOMBIE_PROCESS_STATE: &str = "Z";

                assert_eq!(
                    state, ZOMBIE_PROCESS_STATE,
                    "exec descendant {pid} is still running: {stat}"
                );
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => panic!("inspect exec descendant: {error}"),
        }

        return;
    }

    if mode.as_deref() == Some("check-isolation") {
        assert!(fs::read_dir("/proc/1/root").is_err());
        assert!(fs::File::open("/proc/1/mem").is_err());
        assert!(!std::path::Path::new("/dev/vda").exists());
        assert!(!std::path::Path::new("/sys/fs/cgroup/cgroup.procs").exists());
        assert!(fs::write("/proc/sys/kernel/core_pattern", b"/tmp/core").is_err());

        let status = fs::read_to_string("/proc/self/status").unwrap();
        assert!(status.lines().any(|line| line == "NoNewPrivs:\t1"));

        let group = fs::read_to_string("/proc/self/cgroup").unwrap();
        assert!(group.contains("/application/exec-"));
        check_pty();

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

    if mode.as_deref() == Some("exec") {
        let greeting = env::var("GREETING").unwrap();
        println!("exec:{greeting}");

        let resolver = fs::read_to_string("/etc/resolv.conf").unwrap();
        print!("{resolver}");
        eprintln!("stderr");
        std::process::exit(7);
    }

    if mode.is_none() {
        let greeting = env::var("GREETING").unwrap();
        println!("ready:{greeting}");
        io::stdout().flush().unwrap();
    }

    loop {
        std::thread::park();
    }
}

/// Makes the original workload acknowledge input and exit when its terminal receives EOF.
fn run_main_terminal() {
    assert!(
        io::stdin().is_terminal(),
        "workload stdin is not a terminal"
    );
    assert!(
        io::stdout().is_terminal(),
        "workload stdout is not a terminal"
    );
    println!("main process ready");

    for line in io::stdin().lock().lines() {
        let line = line.expect("read attached workload input");
        eprintln!("main received: {line}");
    }

    println!("main received EOF");
}

/// Commits both data and its directory entry before the test terminates the VM.
fn commit_volume_probe() {
    use std::os::unix::fs::MetadataExt;

    let metadata = fs::metadata("/data").expect("inspect mounted volume root");
    assert_eq!(metadata.gid(), 2000, "guest did not apply the volume group");
    let mut file = fs::File::create("/data/guest-commit").expect("open replicated-volume probe");
    file.write_all(b"committed by guest\n")
        .expect("write replicated-volume probe");
    file.sync_all().expect("flush replicated-volume data");
    fs::File::open("/data")
        .expect("open replicated-volume directory")
        .sync_all()
        .expect("flush replicated-volume directory");
}

/// Checks launch values inside the real guest before reporting a successful exit.
fn check_launch_secrets() {
    use std::os::unix::fs::MetadataExt;

    let file = "/run/credentials/launch";
    assert_eq!(
        env::var("PASSWORD").expect("guest secret environment"),
        "test-environment-value"
    );
    assert_eq!(
        fs::read(file).expect("read guest secret bind"),
        b"test-file-value"
    );
    assert!(
        fs::write(file, b"overwrite").is_err(),
        "secret bind was writable"
    );

    let metadata = fs::metadata(file).expect("inspect guest secret bind");
    assert_eq!((metadata.uid(), metadata.gid()), (2000, 3000));
    assert_eq!(metadata.mode() & 0o777, 0o440);
}

/// Checks that the host firewall blocks new guest connections, then serves
/// replies to verify that host-initiated connections still work.
fn serve_overlay() {
    let host_socket = env::args()
        .nth(2)
        .expect("host socket reserved by the TAP test")
        .parse()
        .expect("parse host socket");
    let denied = TcpStream::connect_timeout(&host_socket, Duration::from_millis(500));

    assert_eq!(
        denied
            .expect_err("guest reached a protected host socket")
            .kind(),
        io::ErrorKind::TimedOut
    );

    let resolver = env::args()
        .nth(3)
        .expect("DNS endpoint reserved by the TAP test");
    let dns = UdpSocket::bind("0.0.0.0:0").expect("bind DNS probe socket");
    dns.set_read_timeout(Some(Duration::from_secs(2)))
        .expect("bound the DNS probe");
    dns.connect(resolver)
        .expect("connect to the configured resolver");
    let query = b"DNS firewall probe";
    dns.send(query).expect("send the DNS probe");
    let mut reply = [0; 64];
    let len = dns
        .recv(&mut reply)
        .expect("receive a reply from the current resolver");
    assert_eq!(&reply[..len], query);

    let listener = TcpListener::bind("[::]:18081").expect("bind guest overlay listener");

    for connection in listener.incoming() {
        let mut connection = connection.expect("accept overlay probe");
        connection
            .write_all(b"guest overlay\n")
            .expect("reply to overlay probe");
    }
}

/// Checks the addresses and default routes installed by the supervisor, then reports
/// the interface MTU to the host test.
fn check_network() {
    let _ipv4 = TcpListener::bind("192.0.2.2:0").expect("bind configured guest IPv4 address");
    let _ipv6 = TcpListener::bind("[fd00::2]:0").expect("bind configured guest IPv6 address");
    let ipv4_gateway = Ipv4Addr::new(192, 0, 2, 1);
    let ipv6_gateway: Ipv6Addr = "fd00::1".parse().unwrap();

    let ipv4_routes = fs::read_to_string("/proc/net/route").expect("read guest IPv4 routes");
    let has_ipv4_default = ipv4_routes.lines().skip(1).any(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        let [
            interface,
            destination,
            gateway,
            _flags,
            _references,
            _uses,
            _metric,
            netmask,
            ..,
        ] = fields.as_slice()
        else {
            panic!("incomplete IPv4 route: {line}");
        };

        *interface == "eth0"
            && proc_ipv4_address(destination).is_unspecified()
            && proc_ipv4_address(netmask).is_unspecified()
            && proc_ipv4_address(gateway) == ipv4_gateway
    });

    assert!(
        has_ipv4_default,
        "missing IPv4 default route through {ipv4_gateway} on eth0:\n{ipv4_routes}"
    );

    let ipv6_routes = fs::read_to_string("/proc/net/ipv6_route").expect("read guest IPv6 routes");
    let has_ipv6_default = ipv6_routes.lines().any(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        let [
            destination,
            prefix,
            _source,
            _source_prefix,
            gateway,
            _metric,
            _references,
            _uses,
            _flags,
            interface,
        ] = fields.as_slice()
        else {
            panic!("incomplete IPv6 route: {line}");
        };
        let prefix = u8::from_str_radix(prefix, 16).expect("IPv6 route prefix length");

        *interface == "eth0"
            && proc_ipv6_address(destination).is_unspecified()
            && prefix == 0
            && proc_ipv6_address(gateway) == ipv6_gateway
    });

    assert!(
        has_ipv6_default,
        "missing IPv6 default route through {ipv6_gateway} on eth0:\n{ipv6_routes}"
    );

    let mtu = fs::read_to_string("/sys/class/net/eth0/mtu").expect("read guest interface MTU");
    print!("{mtu}");
}

/// Linux exposes IPv4 route addresses as native-endian hexadecimal integers.
/// Decode them so assertions compare ordinary IP addresses on either host architecture.
fn proc_ipv4_address(value: &str) -> Ipv4Addr {
    let address = u32::from_str_radix(value, 16).expect("IPv4 route address");

    Ipv4Addr::from(address.to_ne_bytes())
}

/// Decodes Linux's unseparated IPv6 route text so assertions can compare the
/// configured gateway as an ordinary IP address.
fn proc_ipv6_address(value: &str) -> Ipv6Addr {
    let address = u128::from_str_radix(value, 16).expect("IPv6 route address");

    Ipv6Addr::from(address)
}

/// Checks projected file ownership and actual mount flags from inside an unprivileged
/// application root.
fn check_configuration() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let status = fs::read_to_string("/proc/self/status").unwrap();
    let groups = status
        .lines()
        .find(|line| line.starts_with("Groups:"))
        .unwrap();
    let groups: Vec<u32> = groups
        .split_whitespace()
        .skip(1)
        .map(|group| group.parse().expect("numeric supplementary group"))
        .collect();

    assert!(
        groups.contains(&1234),
        "missing supplementary group 1234: {groups:?}"
    );
    assert!(
        groups.contains(&5678),
        "missing supplementary group 5678: {groups:?}"
    );

    fs::write("/data/persistent", b"persistent").unwrap();
    assert_eq!(fs::read("/data/persistent").unwrap(), b"persistent");
    assert!(fs::write("/archive/forbidden", b"denied").is_err());

    let secret = "/run/credentials/token";

    assert_eq!(fs::read(secret).unwrap(), b"guest-only-secret");
    assert!(fs::write(secret, b"replacement").is_err());
    let metadata = fs::metadata(secret).unwrap();

    assert_eq!(metadata.uid(), 0);
    assert_eq!(metadata.permissions().mode() & 0o777, 0o400);

    let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
    let (options, filesystem) = mounts
        .lines()
        .find_map(|line| {
            let (mount, filesystem) = line.split_once(" - ").expect("mountinfo separator");
            let fields: Vec<_> = mount.split_whitespace().collect();
            let [_id, _parent, _device, _root, target, options, ..] = fields.as_slice() else {
                panic!("incomplete mountinfo entry: {line}");
            };

            (*target == secret).then(|| {
                (
                    *options,
                    filesystem
                        .split_whitespace()
                        .next()
                        .expect("filesystem type"),
                )
            })
        })
        .expect("projected secret mount");

    assert_eq!(filesystem, "tmpfs", "secret must be backed by guest memory");
    assert!(
        options.split(',').any(|option| option == "ro"),
        "secret mount is writable: {options}"
    );
}

/// Reaches the shared pids budget and verifies that the supervisor can still service
/// another request.
fn check_process_limit() {
    let mut children = Vec::new();

    loop {
        match Command::new("/payload").arg("sleep").spawn() {
            Ok(child) => children.push(child),
            Err(error) => {
                assert_eq!(
                    error.kind(),
                    io::ErrorKind::WouldBlock,
                    "expected the guest process budget to reject fork: {error}"
                );

                break;
            }
        }

        assert!(children.len() < 12, "guest process budget was not applied");
    }

    assert!(!children.is_empty());

    for mut child in children {
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

/// Applications receive a private PTY mount while block devices and supervisor controls
/// stay hidden.
fn check_pty() {
    use std::os::fd::AsRawFd;

    unsafe extern "C" {
        fn grantpt(fd: i32) -> i32;
        fn unlockpt(fd: i32) -> i32;
        fn ptsname_r(fd: i32, buffer: *mut std::ffi::c_char, length: usize) -> i32;
    }

    let master = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/ptmx")
        .unwrap();
    let mut name = [0; 128];

    // These libc calls borrow the live master descriptor and write a NUL-terminated
    // slave path into the buffer before Rust opens the slave device.
    unsafe {
        assert_eq!(
            grantpt(master.as_raw_fd()),
            0,
            "grant guest PTY access: {}",
            io::Error::last_os_error()
        );
        assert_eq!(
            unlockpt(master.as_raw_fd()),
            0,
            "unlock guest PTY slave: {}",
            io::Error::last_os_error()
        );
        assert_eq!(
            ptsname_r(master.as_raw_fd(), name.as_mut_ptr(), name.len()),
            0,
            "resolve guest PTY slave path"
        );
    }

    let name = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
        .to_str()
        .unwrap();
    let _slave = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(name)
        .unwrap();
}

/// Make each input depend on files and the run ID from the last successful turn.
fn agent_turn() {
    let input = env::var("MANTISSA_AGENT_INPUT").expect("agent input");
    let restored = env::var("MANTISSA_AGENT_RESTORED_FROM_RUN").ok();
    let previous = fs::read_to_string("/work/run").ok();
    let run = env::var("MANTISSA_AGENT_RUN_ID").expect("agent run ID");
    let session = env::var("MANTISSA_AGENT_SESSION_ID").expect("agent session ID");

    if input.starts_with("child ") {
        // A published disk contains the parent's files. Its run is never a
        // previous turn of the child, even if the child requested local saves.
        assert!(restored.is_none());
        assert_ne!(previous.as_deref().expect("parent run"), run);
        assert_ne!(
            fs::read_to_string("/work/session").expect("parent session"),
            session
        );
        assert_eq!(
            fs::read_to_string("/work/fix.patch").expect("parent patch"),
            "fix"
        );
    } else {
        assert_eq!(
            restored, previous,
            "restore source must match the saved files"
        );
    }

    match input.as_str() {
        "write patch" => {
            assert!(previous.is_none());
            fs::write("/work/fix.patch", "fix").expect("write patch");
        }
        "add test" => {
            assert_eq!(
                fs::read_to_string("/work/fix.patch").expect("read saved patch"),
                "fix"
            );
            fs::write("/work/test", "test").expect("write test");
        }
        "prepare workspace" => {
            fs::write("/work/fix.patch", "fix").expect("save private patch");
            fs::write("/work/repo/version", "initial").expect("save workspace version");
        }
        "child private" => {
            assert_eq!(
                fs::read("/work/repo/version").unwrap_err().kind(),
                io::ErrorKind::NotFound,
                "parent volume data leaked into the snapshot"
            );
        }
        "child edit workspace" => {
            check_workspace("initial");
            fs::write("/work/repo/version", "child").expect("edit shared workspace");
        }
        "fail workspace" | "cancel workspace" => {
            let expected = if input == "fail workspace" {
                "child"
            } else {
                "fail workspace"
            };
            check_workspace(expected);

            // Both writes reach disk before the unsuccessful exit. The next
            // turn must see only the edit on the replicated filesystem.
            for (path, contents) in [
                ("/work/fix.patch", "uncommitted"),
                ("/work/repo/version", input.as_str()),
            ] {
                let mut file = fs::File::create(path).expect("open test file");
                file.write_all(contents.as_bytes())
                    .expect("write test file");
                file.sync_all().expect("sync test file");
            }

            if input == "fail workspace" {
                std::process::exit(7);
            }

            println!("workspace writes synced");
            loop {
                std::thread::park();
            }
        }
        "child verify workspace" | "verify workspace" => check_workspace("cancel workspace"),
        "child edit" => {
            fs::write("/work/fix.patch", "changed").expect("edit child patch");
        }
        "check edit" => {
            assert_eq!(
                fs::read_to_string("/work/fix.patch").expect("child patch"),
                "changed"
            );
        }
        "child fail" | "fail" => {
            fs::write("/work/fix.patch", "bad change").expect("overwrite candidate");
            std::process::exit(7);
        }
        "check files" => {
            assert_eq!(
                fs::read_to_string("/work/fix.patch").expect("read saved patch"),
                "fix"
            );
            assert_eq!(
                fs::read_to_string("/work/test").expect("read saved test"),
                "test"
            );
        }
        _ => panic!("unexpected agent input {input}"),
    }

    fs::write("/work/session", session).expect("record the producing session");
    fs::write("/work/run", run).expect("record the producing run");
}

/// Compare the current volume with the last successful private save.
fn check_workspace(expected: &str) {
    assert_eq!(
        fs::read_to_string("/work/repo/version").expect("workspace version"),
        expected
    );
    assert_eq!(
        fs::read_to_string("/work/fix.patch").expect("private patch"),
        "fix"
    );
}
