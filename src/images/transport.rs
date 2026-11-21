use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::TryStreamExt;
use http::header::{
    AUTHORIZATION, CONTENT_LENGTH, COOKIE, HeaderValue, LOCATION, PROXY_AUTHORIZATION,
};
use http_body_util::{BodyExt, StreamBody};
use mantissa_registry::{IMAGE_ADMISSION_HEADER, IMAGE_RETIRING_HEADER};
use oci_client::transport::{self, Body, EffectiveUrl};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::config::{ImagesConfig, RegistryConfig};
use super::{ImageError, ImageResult};

/// Applies bounded transport to the maintained OCI client's complete registry requests.
#[derive(Clone)]
pub(super) struct RegistryTransport {
    client: reqwest::Client,
    origin: reqwest::Url,
    authentication_hosts: Vec<String>,
    limits: Arc<ImagesConfig>,
    transfers: Arc<Semaphore>,
    admission: bool,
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
        })
    }

    /// Asks a Mantissa registry to check retirement while a workload is being accepted.
    pub(super) fn for_admission(mut self) -> Self {
        self.admission = true;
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

        let limit = if url.path().contains("/blobs/") {
            self.limits
                .max_layer_bytes
                .max(self.limits.max_config_bytes)
                .max(1 << 20)
        } else if url.path().contains("/manifests/") || url.path().contains("/referrers/") {
            self.limits.max_manifest_bytes
        } else {
            64 * 1024
        };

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
