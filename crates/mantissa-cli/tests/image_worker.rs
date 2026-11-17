use std::process::Command;

/// The private worker mode must validate its request before CLI configuration or daemon startup.
#[test]
fn image_worker_dispatches_before_loading_node_configuration() {
    let directory = tempfile::tempdir().expect("create isolated CLI working directory");
    let config = directory.path().join("mantissa.ron");
    std::fs::write(&config, "invalid = [").expect("write deliberately invalid node configuration");

    let output = Command::new(env!("CARGO_BIN_EXE_mantissa"))
        .arg("--mantissa-image-worker")
        .env("MANTISSA_STATE_DIR", directory.path())
        .current_dir(directory.path())
        .output()
        .expect("run the Mantissa worker entry point");

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());

    let error = String::from_utf8(output.stderr).expect("worker diagnostic encoding");
    assert!(
        error.contains("image worker requires a stage and isolation paths"),
        "unexpected worker error: {error}"
    );

    assert_eq!(
        std::fs::read_dir(directory.path())
            .expect("inspect CLI working directory")
            .count(),
        1
    );
}
