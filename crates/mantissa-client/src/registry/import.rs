use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::rc::Rc;

use anyhow::{Context, Result, ensure};
use mantissa_protocol::registry_capnp::{
    IMAGE_IMPORT_CHUNK_BYTES, ImageImportStage, image_import_progress, image_import_source,
    imported_image,
};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::Mutex;
use tokio_util::io::SyncIoBridge;

use super::local_admin;
use crate::config::ClientConfig;

/// The registry reference, exact digest, and image holders confirmed by publication.
#[derive(Debug)]
pub struct ImportedImage {
    pub reference: String,
    pub digest: String,
    pub copies: u16,
}

/// Describes the work in progress and its byte count when the daemon can measure it.
#[derive(Clone, Copy, Debug)]
pub struct ImageImportUpdate {
    pub stage: ImageImportStage,
    pub bytes: u64,
    pub total_bytes: Option<u64>,
}

struct ProgressReceiver<F>(F);

impl<F: Fn(ImageImportUpdate) + 'static> image_import_progress::Server for ProgressReceiver<F> {
    /// Delivers daemon progress to the caller without changing the final import response.
    async fn update(
        self: Rc<Self>,
        params: image_import_progress::UpdateParams,
        _results: image_import_progress::UpdateResults,
    ) -> capnp::Result<()> {
        let input = params.get()?;
        let total = input.get_total_bytes();
        (self.0)(ImageImportUpdate {
            stage: input.get_stage()?,
            bytes: input.get_bytes(),
            total_bytes: (total != 0).then_some(total),
        });

        Ok(())
    }
}

struct ArchiveSource<R> {
    reader: Mutex<R>,
}

impl<R: AsyncRead + Unpin + 'static> image_import_source::Server for ArchiveSource<R> {
    /// Returns one bounded chunk from the operator's host without exposing a filesystem path.
    async fn read(
        self: Rc<Self>,
        _params: image_import_source::ReadParams,
        mut results: image_import_source::ReadResults,
    ) -> capnp::Result<()> {
        let mut bytes = vec![0; IMAGE_IMPORT_CHUNK_BYTES as usize];
        let size = self
            .reader
            .lock()
            .await
            .read(&mut bytes)
            .await
            .map_err(|error| capnp::Error::failed(format!("read OCI archive: {error}")))?;
        results.get().set_data(&bytes[..size]);

        Ok(())
    }
}

/// Sends local files over the admin socket or asks the daemon to fetch an upstream reference.
pub async fn import_image(
    config: &ClientConfig,
    source: &Path,
    destination: &str,
) -> Result<ImportedImage> {
    import(config, source, destination, None).await
}

/// Reports transfer and publication progress while importing through the same admin socket.
pub async fn import_image_with_progress(
    config: &ClientConfig,
    source: &Path,
    destination: &str,
    report: impl Fn(ImageImportUpdate) + 'static,
) -> Result<ImportedImage> {
    let receiver = capnp_rpc::new_client(ProgressReceiver(report));
    import(config, source, destination, Some(receiver)).await
}

/// Selects the archive or upstream import so both source types use the same progress receiver.
async fn import(
    config: &ClientConfig,
    source: &Path,
    destination: &str,
    progress: Option<image_import_progress::Client>,
) -> Result<ImportedImage> {
    let metadata = match tokio::fs::symlink_metadata(source).await {
        Ok(metadata) => metadata,
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound && !is_explicit_local_path(source) =>
        {
            let reference = source
                .to_str()
                .context("upstream image reference must be UTF-8")?;
            return import_upstream(config, reference, destination, progress).await;
        }
        Err(error) => {
            return Err(error).with_context(|| format!("open image source {}", source.display()));
        }
    };
    if metadata.is_file() {
        let file = tokio::fs::File::open(source).await?;
        return stream_archive(config, destination, file, metadata.len(), progress).await;
    }
    ensure!(
        metadata.is_dir(),
        "image source must be an OCI archive or layout directory"
    );

    let (input, output) = tokio::io::duplex(IMAGE_IMPORT_CHUNK_BYTES as usize);
    let layout = source.to_owned();
    let pack = tokio::task::spawn_blocking(move || pack_layout(&layout, SyncIoBridge::new(output)));
    let (imported, packed) = tokio::join!(
        stream_archive(config, destination, input, 0, progress),
        pack
    );
    let packed = packed?;
    if let Err(error) = packed {
        // A closed pipe follows a rejected import. Keep the daemon's validation error in that case.
        let closed = error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::BrokenPipe);
        if !closed || imported.is_ok() {
            return Err(error);
        }
    }

    imported
}

/// Keeps the caller's file stream available until the daemon finishes the import request.
async fn stream_archive(
    config: &ClientConfig,
    destination: &str,
    reader: impl AsyncRead + Unpin + 'static,
    archive_bytes: u64,
    progress: Option<image_import_progress::Client>,
) -> Result<ImportedImage> {
    let admin = local_admin(config).await?;
    let source = archive_source(reader);
    let mut request = admin.import_image_request();
    let mut input = request.get();
    input.set_destination(destination);
    input.set_source(source);
    input.set_archive_bytes(archive_bytes);
    if let Some(progress) = progress {
        input.set_progress(progress);
    }

    let response = request.send().promise.await?;
    read_imported_image(response.get()?.get_image()?)
}

/// Lets the daemon read a local archive over the admin socket in fixed-size chunks.
pub(super) fn archive_source(
    reader: impl AsyncRead + Unpin + 'static,
) -> image_import_source::Client {
    capnp_rpc::new_client(ArchiveSource {
        reader: Mutex::new(reader),
    })
}

/// Treats a missing archive or explicit path as a local file error.
pub(super) fn is_explicit_local_path(path: &Path) -> bool {
    if path.is_absolute() || path.starts_with(".") || path.starts_with("..") {
        return true;
    }

    path.extension().is_some_and(|extension| extension == "tar")
}

/// Sends an upstream reference to the daemon, which pulls the image with
/// its own credentials and publishes it to the cluster.
async fn import_upstream(
    config: &ClientConfig,
    source: &str,
    destination: &str,
    progress: Option<image_import_progress::Client>,
) -> Result<ImportedImage> {
    let admin = local_admin(config).await?;
    let mut request = admin.import_upstream_image_request();
    let mut input = request.get();
    input.set_destination(destination);
    input.set_source(source);
    if let Some(progress) = progress {
        input.set_progress(progress);
    }

    let response = request.send().promise.await?;
    read_imported_image(response.get()?.get_image()?)
}

/// Returns the same image identity and copy count for archive and upstream imports.
fn read_imported_image(image: imported_image::Reader<'_>) -> Result<ImportedImage> {
    Ok(ImportedImage {
        reference: image.get_reference()?.to_string()?,
        digest: image.get_digest()?.to_string()?,
        copies: image.get_copies(),
    })
}

/// Streams only regular OCI layout files and skips unrelated files in the source directory.
fn pack_layout(layout: &Path, output: impl Write) -> Result<()> {
    let mut archive = tar::Builder::new(output);
    for name in ["index.json", "oci-layout"] {
        append_file(&mut archive, &layout.join(name), Path::new(name))?;
    }
    let blobs = layout.join("blobs");
    ensure!(
        fs::symlink_metadata(&blobs)?.is_dir(),
        "OCI layout blobs must be a directory"
    );
    let relative = Path::new("blobs/sha256");
    let sha256 = layout.join(relative);
    ensure!(
        fs::symlink_metadata(&sha256)?.is_dir(),
        "OCI SHA-256 blobs must be a directory"
    );
    for blob in fs::read_dir(sha256)? {
        let blob = blob?;
        append_file(&mut archive, &blob.path(), &relative.join(blob.file_name()))?;
    }
    archive.finish()?;

    Ok(())
}

/// Rejects links so importing a directory cannot read files outside its OCI layout.
fn append_file(archive: &mut tar::Builder<impl Write>, source: &Path, name: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(source)
        .with_context(|| format!("open OCI layout file {}", source.display()))?;
    ensure!(
        metadata.is_file(),
        "OCI layout file {} must be a regular file",
        source.display()
    );
    let mut header = tar::Header::new_ustar();
    header.set_size(metadata.len());
    header.set_mode(0o644);
    archive.append_data(&mut header, name, File::open(source)?)?;

    Ok(())
}
