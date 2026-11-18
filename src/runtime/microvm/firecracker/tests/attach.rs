use tokio::sync::mpsc;

use super::*;

/// Adopts a running terminal, detaches its input owner, and sends EOF from a later attachment.
#[tokio::test]
async fn firecracker_runtime_attaches_to_the_existing_main_terminal() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;
    let backend = fixture.backend().await?;
    let mut request = fixture.request("main-terminal").await?;
    request.command = Some(vec!["main-terminal".into()]);
    request.tty = true;
    request.open_stdin = true;
    request.required_features = vec!["tty".into(), "attach".into()];
    let handle = backend.create_instance(request).await?;
    let started = async {
        backend.prepare_instance(&handle).await?;
        backend.configure_instance_networks(&handle, &[]).await?;
        backend.start_instance(&handle).await?;

        let instance = backend.instance(&handle)?;
        let instance = instance.lock().await;
        Ok::<_, anyhow::Error>(instance.state.guest_pid)
    }
    .await;
    if started.is_err() {
        fixture.cleanup(&backend).await?;
    }
    let pid = started?;

    drop(backend);
    fixture.reopen_images();
    let backend = fixture.backend().await?;
    let result = async {
        let info = backend.inspect_instance(&handle).await?;
        assert_eq!(info.config.tty, Some(true));

        tokio::time::timeout(Duration::from_secs(8), async {
            assert_snapshot_follows_terminal_output(&backend, &handle).await?;
            interact_with_terminal(&backend, &handle, "first input", false).await?;

            let instance = backend.instance(&handle)?;
            assert_eq!(instance.lock().await.state.guest_pid, pid);

            interact_with_terminal(&backend, &handle, "second input", true).await
        })
        .await
        .context("main terminal did not complete both attachments")?
    }
    .await;
    let cleanup = fixture.cleanup(&backend).await;

    result.and(cleanup)
}

/// Checks that a logs-only attachment returns a finite snapshot of combined PTY output.
async fn assert_snapshot_follows_terminal_output(
    backend: &FirecrackerRuntimeBackend,
    handle: &str,
) -> Result<()> {
    let (output, mut frames) = mpsc::channel(1);
    let ready = RuntimeLogsOptions {
        follow: true,
        ..Default::default()
    };
    let (_, first) = tokio::join!(
        backend.stream_instance_logs(handle, &ready, output),
        async move {
            frames
                .recv()
                .await
                .context("main terminal readiness output")
        },
    );
    ensure!(
        first?.message.ends_with(b"main process ready\r\n"),
        "unexpected main terminal readiness output"
    );

    let (output, mut frames) = mpsc::channel(1);
    let (_, input) = mpsc::channel(1);
    let options = RuntimeAttachOptions {
        logs: true,
        stream: false,
        stdout: false,
        stderr: true,
        ..Default::default()
    };
    let (result, snapshot) = tokio::join!(
        backend.attach_instance(handle, &options, output, input),
        read_terminal(&mut frames, None),
    );
    result?;
    assert_eq!(snapshot?, "main process ready\r\n");

    Ok(())
}

/// Couples one stdin write to visible application output before detaching or sending EOF.
async fn interact_with_terminal(
    backend: &FirecrackerRuntimeBackend,
    handle: &str,
    text: &str,
    eof: bool,
) -> Result<()> {
    let (input, input_rx) = mpsc::channel(1);
    let (output, mut frames) = mpsc::channel(1);
    let options = RuntimeAttachOptions {
        tty_width: Some(100),
        tty_height: Some(35),
        ..Default::default()
    };
    let expected = format!("main received: {text}\r\n");
    input.send(format!("{text}\n").into_bytes()).await?;

    let (result, transcript) = tokio::join!(
        backend.attach_instance(handle, &options, output, input_rx),
        async move {
            let mut transcript = read_terminal(&mut frames, Some(&expected)).await?;
            ensure!(
                transcript.ends_with(&expected),
                "workload did not receive attached input: {transcript:?}"
            );

            if eof {
                drop(input);
                transcript.push_str(&read_terminal(&mut frames, None).await?);
                ensure!(
                    transcript.ends_with("main received EOF\r\n"),
                    "workload did not receive EOF: {transcript:?}"
                );
            } else {
                // Leave stdin open when the reader disconnects.
                drop(frames);
            }

            Ok::<_, anyhow::Error>(transcript)
        },
    );
    result?;
    transcript?;

    Ok(())
}

/// Collects terminal data until a complete reply or the end of the attachment.
async fn read_terminal(
    frames: &mut mpsc::Receiver<RuntimeLogFrame>,
    end: Option<&str>,
) -> Result<String> {
    let mut bytes = Vec::new();
    while let Some(frame) = frames.recv().await {
        assert_eq!(frame.stream, RuntimeLogStream::Console);
        bytes.extend(frame.message);
        if end.is_some_and(|end| bytes.ends_with(end.as_bytes())) {
            break;
        }
    }

    Ok(String::from_utf8(bytes)?)
}
