use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::TryStreamExt;
use http::header::{
    AUTHORIZATION, CONTENT_LENGTH, COOKIE, HeaderValue, LINK, LOCATION, PROXY_AUTHORIZATION,
};
use http_body_util::{BodyExt, StreamBody};
use mantissa_registry::{IMAGE_ADMISSION_HEADER, IMAGE_RETIRING_HEADER};
use oci_client::transport::{self, Body, EffectiveUrl};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::config::{ImagesConfig, RegistryConfig};
use super::{ImageError, ImageResult};
use crate::server::registry_cluster::RegistryCluster;

const MAX_ATTACHMENT_PAGES: usize = 1024;

/// Sends OCI requests to an external registry with limits on access and transfer size.
#[derive(Clone)]
pub(super) struct RegistryTransport {
    client: reqwest::Client,
    origin: reqwest::Url,
    authentication_hosts: Vec<String>,
    limits: Arc<ImagesConfig>,
    transfers: Arc<Semaphore>,
    admission: bool,
    importing_image: bool,
}

impl RegistryTransport {
    /// Builds one credential scope, including explicit authentication hosts and private CAs.
    pub(super) async fn new(
        registry: &str,
        configuration: &RegistryConfig,
        limits: Arc<ImagesConfig>,
        transfers: Arc<Semaphore>,
    ) -> ImageResult<Self> {
        let scheme = if configuration.allow_http {
            "http"
        } else {
            "https"
        };
        let origin = reqwest::Url::parse(&format!("{scheme}://{registry}"))
            .map_err(|_| ImageError::Unsupported("invalid registry host".into()))?;

        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(limits.deadline_secs));

        for path in &configuration.certificate_authorities {
            let pem = super::read_file(path, 1 << 20).await.map_err(|_| {
                ImageError::Authorization("cannot read registry certificate authority".into())
            })?;
            let certificates = reqwest::Certificate::from_pem_bundle(&pem).map_err(|_| {
                ImageError::Authorization("invalid registry certificate authority".into())
            })?;

            for certificate in certificates {
                builder = builder.add_root_certificate(certificate);
            }
        }

        let client = builder
            .build()
            .map_err(|_| ImageError::Transport("cannot construct registry transport".into()))?;

        Ok(Self {
            client,
            origin,
            authentication_hosts: configuration.authentication_hosts.clone(),
            limits,
            transfers,
            admission: false,
            importing_image: false,
        })
    }

    /// Asks a Mantissa registry to check retirement while a workload is being accepted.
    pub(super) fn for_admission(mut self) -> Self {
        self.admission = true;
        self
    }

    /// Makes upstream imports read the full list of attachments, including signatures.
    pub(super) fn for_import(mut self) -> Self {
        self.importing_image = true;

        self
    }

    /// Limits OCI credentials to the registry origin and its approved HTTPS token services.
    fn credential_destination(&self, url: &reqwest::Url) -> bool {
        if url.origin() == self.origin.origin() {
            return true;
        }

        if url.scheme() != "https" {
            return false;
        }

        let authority = url.authority();

        // Docker Hub short names resolve to its index host. Both Hub registry hosts
        // use the same token service.
        let docker_hub_registry = matches!(
            self.origin.authority(),
            "index.docker.io" | "registry-1.docker.io"
        );
        if docker_hub_registry && authority == "auth.docker.io" {
            return true;
        }

        self.authentication_hosts
            .iter()
            .any(|allowed| allowed == authority)
    }

    /// Keeps redirects bounded and removes credentials permanently after crossing an origin.
    pub(super) async fn send(
        &self,
        request: transport::Request,
    ) -> Result<transport::Response, transport::BoxError> {
        let (parts, body) = request.into_parts();
        let mut url = reqwest::Url::parse(&parts.uri.to_string())?;
        if !url.username().is_empty()
            || url.password().is_some()
            || !self.credential_destination(&url)
        {
            return Err(Box::new(ImageError::Authorization(
                "registry selected an untrusted authentication host".into(),
            )));
        }

        let limit = response_limit(&self.limits, url.path());

        let body = body.collect().await?.to_bytes();
        if body.len() > 64 * 1024 {
            return Err(Box::new(ImageError::Limit("registry request body".into())));
        }

        let permit = self.transfers.clone().acquire_owned().await?;
        let mut headers = parts.headers;
        let same_origin = url.origin() == self.origin.origin();
        let collection = url
            .path()
            .strip_prefix("/v2/")
            .and_then(|path| path.rsplit('/').nth(1));
        if self.admission && same_origin && collection == Some("manifests") {
            headers.insert(IMAGE_ADMISSION_HEADER, HeaderValue::from_static("1"));
        }

        for redirects in 0..=self.limits.max_redirects {
            let response = self
                .client
                .request(parts.method.clone(), url.clone())
                .headers(headers.clone())
                .body(body.clone())
                .send()
                .await
                .map_err(|_| ImageError::Transport("registry request failed".into()))?;

            if response.status().is_redirection() {
                if redirects == self.limits.max_redirects {
                    return Err(Box::new(ImageError::Limit("registry redirects".into())));
                }

                let location = response
                    .headers()
                    .get(LOCATION)
                    .ok_or_else(|| {
                        ImageError::Verification("redirect without a destination".into())
                    })?
                    .to_str()?;
                let next = url.join(location)?;

                if next.scheme() != "https"
                    && (next.scheme() != "http" || next.origin() != self.origin.origin())
                {
                    return Err(Box::new(ImageError::Authorization(
                        "registry redirect would use an untrusted plaintext connection".into(),
                    )));
                }
                if !next.username().is_empty() || next.password().is_some() {
                    return Err(Box::new(ImageError::Authorization(
                        "registry redirect contains credentials".into(),
                    )));
                }
                if next.origin() != url.origin() {
                    headers.remove(http::header::HOST);
                    headers.remove(AUTHORIZATION);
                    headers.remove(PROXY_AUTHORIZATION);
                    headers.remove(COOKIE);
                    headers.remove(IMAGE_ADMISSION_HEADER);
                }
                if !body.is_empty() && !self.credential_destination(&next) {
                    return Err(Box::new(ImageError::Authorization(
                        "registry request body cannot cross its credential scope".into(),
                    )));
                }

                url = next;
                continue;
            }

            let retiring = response
                .headers()
                .get(IMAGE_RETIRING_HEADER)
                .is_some_and(|value| value == "1");
            if retiring
                && headers.contains_key(IMAGE_ADMISSION_HEADER)
                && response.status() == http::StatusCode::CONFLICT
            {
                return Err(Box::new(ImageError::Authorization(
                    "image digest is being retired".into(),
                )));
            }

            let attachment_request = url.path().contains("/referrers/");
            let has_more_pages =
                response.status().is_success() && response.headers().contains_key(LINK);
            if self.importing_image && attachment_request && has_more_pages {
                return self
                    .collect_attachment_pages(response, url, headers, limit, permit)
                    .await;
            }

            let limit = if response.status().is_success() {
                limit
            } else {
                limit.min(64 * 1024)
            };
            if response
                .content_length()
                .is_some_and(|length| length > limit)
            {
                return Err(Box::new(ImageError::Limit(
                    "registry response bytes".into(),
                )));
            }

            let mut target = http::Response::builder().status(response.status());
            if let Some(headers) = target.headers_mut() {
                *headers = response.headers().clone();
                headers.remove(CONTENT_LENGTH);
            }

            let stream = bounded_body(response, permit, limit);
            let mut target = target.body(Body::wrap(StreamBody::new(stream)))?;
            target
                .extensions_mut()
                .insert(EffectiveUrl(url.as_str().parse()?));

            return Ok(target);
        }

        Err(Box::new(ImageError::Limit("registry redirects".into())))
    }

    /// Fetches the remaining pages of an image's attachments, such as signatures.
    /// Combines the pages so the OCI client receives one complete list for import.
    ///
    /// Every page must list attachments for the same image on the same registry.
    /// This keeps credentials on that registry. The byte limit covers all pages.
    async fn collect_attachment_pages(
        &self,
        mut response: reqwest::Response,
        mut url: reqwest::Url,
        headers: http::HeaderMap,
        limit: u64,
        _transfer_permit: OwnedSemaphorePermit,
    ) -> Result<transport::Response, transport::BoxError> {
        let registry_origin = url.origin();
        let attachment_path = url.path().to_owned();
        let first_page_url: http::Uri = url.as_str().parse()?;
        let mut visited = HashSet::new();
        let mut remaining_bytes = limit;
        let mut attachments = Vec::new();

        let last_page = loop {
            if visited.len() >= MAX_ATTACHMENT_PAGES || !visited.insert(url.clone()) {
                return Err(Box::new(ImageError::Limit(
                    "upstream referrer pages".into(),
                )));
            }
            let next = next_attachment_page_url(response.headers(), &url)?;
            let mut stream = response.bytes_stream();
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.try_next().await? {
                remaining_bytes = remaining_bytes
                    .checked_sub(chunk.len() as u64)
                    .ok_or_else(|| ImageError::Limit("upstream referrer listing bytes".into()))?;
                bytes.extend_from_slice(&chunk);
            }
            let mut page: oci_client::manifest::OciImageIndex = serde_json::from_slice(&bytes)?;
            attachments.append(&mut page.manifests);

            let Some(next) = next else {
                break page;
            };
            let same_listing = next.origin() == registry_origin && next.path() == attachment_path;
            let has_embedded_credentials = !next.username().is_empty() || next.password().is_some();
            if !same_listing || has_embedded_credentials {
                return Err(Box::new(ImageError::Authorization(
                    "referrers page changed repository or registry".into(),
                )));
            }

            url = next;
            response = self
                .client
                .get(url.clone())
                .headers(headers.clone())
                .send()
                .await?;
            if !response.status().is_success() {
                return Err(Box::new(ImageError::Transport(
                    "upstream referrers page could not be read".into(),
                )));
            }
        };

        let combined = oci_client::manifest::OciImageIndex {
            manifests: attachments,
            ..last_page
        };
        let body = Body::from_bytes(serde_json::to_vec(&combined)?);
        let mut response = http::Response::new(body);
        response
            .extensions_mut()
            .insert(EffectiveUrl(first_page_url));

        Ok(response)
    }
}

/// Resolves the registry's next-page link so the caller can check its destination
/// before sending another request.
fn next_attachment_page_url(
    headers: &http::HeaderMap,
    current: &reqwest::Url,
) -> Result<Option<reqwest::Url>, transport::BoxError> {
    let Some(link) = headers.get(LINK) else {
        return Ok(None);
    };
    let value = link.to_str()?.trim();
    let Some((target, relation)) = value.split_once('>') else {
        return Err(Box::new(ImageError::Verification(
            "invalid upstream referrers continuation".into(),
        )));
    };
    let target = target
        .strip_prefix('<')
        .ok_or_else(|| ImageError::Verification("invalid upstream referrers link URL".into()))?;
    let relation = relation.trim().strip_prefix(';').map(str::trim);
    if !matches!(relation, Some("rel=\"next\"" | "rel=next")) {
        return Err(Box::new(ImageError::Verification(
            "invalid upstream referrers link relation".into(),
        )));
    }

    Ok(Some(current.join(target)?))
}

/// Sends an OCI read through Mantissa's peer connections and applies the same
/// transfer limits used for an external registry.
pub(super) async fn send_managed_registry_request(
    registry: &RegistryCluster,
    repository: &str,
    request: transport::Request,
    limits: Arc<ImagesConfig>,
    transfers: Arc<Semaphore>,
    admission: bool,
) -> Result<transport::Response, transport::BoxError> {
    let (mut parts, _) = request.into_parts();
    let path = parts.uri.path();
    let limit = response_limit(&limits, path);
    if admission && path.contains("/manifests/") {
        parts
            .headers
            .insert(IMAGE_ADMISSION_HEADER, HeaderValue::from_static("1"));
    }
    let permit = transfers.acquire_owned().await?;
    let request = http::Request::from_parts(parts, axum::body::Body::empty());
    let response = match registry
        .read_for_local_image_service(repository, request)
        .await
    {
        Ok(response) => response,
        Err(error) => mantissa_registry::registry_error(error),
    };
    if admission && response.headers().contains_key(IMAGE_RETIRING_HEADER) {
        return Err(Box::new(ImageError::Authorization(
            "image digest is being retired".into(),
        )));
    }
    let (parts, body) = response.into_parts();
    let stream = body.into_data_stream();
    let stream = futures::stream::try_unfold(
        (stream, permit, 0u64),
        move |(mut stream, permit, received)| async move {
            let Some(data) = stream.try_next().await? else {
                return Ok::<_, transport::BoxError>(None);
            };
            let received = received + data.len() as u64;
            if received > limit {
                return Err(Box::new(ImageError::Limit(
                    "registry response bytes".into(),
                )));
            }

            Ok(Some((
                http_body::Frame::data(data),
                (stream, permit, received),
            )))
        },
    );

    Ok(http::Response::from_parts(
        parts,
        Body::wrap(StreamBody::new(stream)),
    ))
}

/// Gives manifests, attachments, and blobs their configured byte limits.
/// Other responses, such as registry login replies, use the smaller default.
fn response_limit(limits: &ImagesConfig, path: &str) -> u64 {
    if path.contains("/blobs/") {
        return limits
            .max_layer_bytes
            .max(limits.max_config_bytes)
            .max(1 << 20);
    }
    if path.contains("/manifests/") || path.contains("/referrers/") {
        return limits.max_manifest_bytes;
    }

    64 * 1024
}

/// Holds transfer admission until EOF or cancellation and rejects bodies larger than their limit.
fn bounded_body(
    response: reqwest::Response,
    permit: OwnedSemaphorePermit,
    limit: u64,
) -> impl futures::Stream<Item = Result<http_body::Frame<Bytes>, transport::BoxError>> + Send {
    futures::stream::try_unfold(
        (response.bytes_stream(), permit, 0u64),
        move |(mut stream, permit, received)| async move {
            match stream.try_next().await {
                Err(_) => Err(
                    Box::new(ImageError::Transport("registry body interrupted".into()))
                        as transport::BoxError,
                ),
                Ok(None) => Ok(None),
                Ok(Some(bytes)) => {
                    let received = received
                        .checked_add(bytes.len() as u64)
                        .filter(|size| *size <= limit)
                        .ok_or_else(|| {
                            Box::new(ImageError::Limit("registry response bytes".into()))
                                as transport::BoxError
                        })?;
                    Ok(Some((
                        http_body::Frame::data(bytes),
                        (stream, permit, received),
                    )))
                }
            }
        },
    )
}

#[cfg(test)]
mod tests;
