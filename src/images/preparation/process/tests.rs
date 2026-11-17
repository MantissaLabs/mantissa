use super::*;

/// Empty and null Docker fields must produce the same defaults as absent OCI fields.
#[test]
#[cfg(target_os = "linux")]
fn docker_null_process_defaults_are_supported() {
    let config: ImageConfiguration = serde_json::from_value(serde_json::json!({
        "Entrypoint": null,
        "Cmd": null,
        "Env": null,
        "User": null,
        "WorkingDir": null,
        "StopSignal": null,
        "Volumes": null,
    }))
    .unwrap();
    let root = tempfile::tempdir().unwrap();

    let process = config.resolve(root.path()).unwrap();

    assert_eq!((process.uid, process.gid), (0, 0));
    assert_eq!(process.working_directory, "/");
    assert_eq!(process.stop_signal, libc::SIGTERM);
    assert!(process.arguments(&[]).is_err());
}

/// Workload commands replace Cmd while image entrypoints and named environment overrides survive.
#[test]
fn command_and_environment_match_docker_overrides() {
    let process = ImageProcess {
        entrypoint: vec!["/entry".into()],
        command: vec!["default".into()],
        env: vec!["A=original".into(), "B=retained".into()],
        ..Default::default()
    };

    assert_eq!(process.arguments(&[]).unwrap(), ["/entry", "default"]);
    assert_eq!(
        process.arguments(&["override".into()]).unwrap(),
        ["/entry", "override"]
    );
    assert_eq!(
        process
            .environment(&["A=first".into(), "A=last".into(), "C=new=value".into()])
            .unwrap(),
        ["A=last", "B=retained", "C=new=value"]
    );
    assert!(process.environment(&["MISSING".into()]).is_err());
    assert!(process.environment(&["NUL=value\0".into()]).is_err());
}

/// Image accounts determine numeric ownership and supplementary groups without host account lookup.
#[test]
#[cfg(target_os = "linux")]
fn users_groups_and_image_root_symlinks_are_resolved() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("accounts")).unwrap();
    std::fs::write(
        root.path().join("accounts/passwd"),
        "1234:x:9000:9000::/other:/bin/sh\napp:x:1234:5678::/work:/bin/sh\n",
    )
    .unwrap();
    std::fs::write(
        root.path().join("accounts/group"),
        "app:x:5678:\nextra:x:42:app\nother:x:99:other\n",
    )
    .unwrap();
    std::os::unix::fs::symlink("/accounts", root.path().join("etc")).unwrap();
    let mut config = ImageConfiguration {
        user: "app".into(),
        working_dir: "/work".into(),
        stop_signal: "SIGINT".into(),
        ..Default::default()
    };

    let process = config.resolve(root.path()).unwrap();

    assert_eq!((process.uid, process.gid), (1234, 5678));
    assert_eq!(process.supplementary_gids, [42]);
    assert_eq!(process.working_directory, "/work");
    assert_eq!(process.stop_signal, libc::SIGINT);

    config.user = "1234".into();
    let process = config.resolve(root.path()).unwrap();

    assert_eq!((process.uid, process.gid), (1234, 5678));
    assert_eq!(process.supplementary_gids, [42]);

    config.user = "1234:other".into();
    let process = config.resolve(root.path()).unwrap();

    assert_eq!((process.uid, process.gid), (1234, 99));
    assert!(process.supplementary_gids.is_empty());

    config.user = "9999".into();
    let process = config.resolve(root.path()).unwrap();

    assert_eq!((process.uid, process.gid), (9999, 0));

    config.user = "missing".into();

    assert!(
        config.resolve(root.path()).is_err(),
        "missing image user must be rejected"
    );

    config.user = "1234:missing".into();

    assert!(
        config.resolve(root.path()).is_err(),
        "missing image group must be rejected"
    );

    let reserved_linux_id = u32::MAX;
    let oversized_linux_id = u64::from(u32::MAX) + 1;
    let invalid_users = [
        reserved_linux_id.to_string(),
        oversized_linux_id.to_string(),
        format!("1234:{reserved_linux_id}"),
    ];

    for user in invalid_users {
        config.user = user;

        assert!(
            config.resolve(root.path()).is_err(),
            "accepted invalid image user {}",
            config.user
        );
    }
}

/// Unsupported health checks, signals, and relative directories fail before extraction.
#[test]
fn unsupported_process_behavior_is_rejected() {
    for value in [
        serde_json::json!({
            "WorkingDir": "relative",
        }),
        serde_json::json!({
            "StopSignal": "NOT_A_SIGNAL",
        }),
        serde_json::json!({
            "Healthcheck": {
                "Test": ["CMD", "probe"],
            },
        }),
    ] {
        let config: ImageConfiguration = serde_json::from_value(value.clone()).unwrap();

        assert!(
            config.validate_microvm().is_err(),
            "accepted unsupported process configuration: {value}"
        );
    }

    let config: ImageConfiguration = serde_json::from_value(serde_json::json!({
        "Healthcheck": {
            "Test": ["NONE"],
        },
    }))
    .unwrap();

    config
        .validate_microvm()
        .expect("explicitly disabled image health check is supported");
}
