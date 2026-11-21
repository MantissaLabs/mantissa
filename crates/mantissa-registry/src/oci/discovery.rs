use axum::Json;
use axum::extract::Request;
use axum::http::{Method, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use super::error::{ApiError, ApiResult};
use super::{Action, OCI_INDEX, Registry, query, set_header};
use crate::{Digest, Error, Referrer};

const DEFAULT_TAG_PAGE: usize = 100;
const MAX_TAG_PAGE: usize = 1000;
const REFERRER_PAGE: usize = 100;
const FILTERS_APPLIED: &str = "oci-filters-applied";

type TagFilter = dyn Fn(&str) -> crate::Result<bool> + Send + Sync;
type ReferrerFilter = dyn Fn(Digest) -> crate::Result<bool> + Send + Sync;

/// Lets the registry catalog hide deleted attachments while their files await cleanup.
pub fn filter_referrer_list(
    request: &mut Request,
    visible: impl Fn(Digest) -> crate::Result<bool> + Send + Sync + 'static,
) {
    let filter: Arc<ReferrerFilter> = Arc::new(visible);
    request.extensions_mut().insert(filter);
}

/// Applies the cluster catalog's visibility rules to a holder's local tag list.
pub fn filter_tag_list(
    request: &mut Request,
    visible: impl Fn(&str) -> crate::Result<bool> + Send + Sync + 'static,
) {
    let filter: Arc<TagFilter> = Arc::new(visible);
    request.extensions_mut().insert(filter);
}

#[derive(Deserialize, Serialize)]
struct TagQuery {
    n: Option<usize>,
    last: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReferrerQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    artifact_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last: Option<String>,
}

#[derive(Serialize)]
struct TagList<'a> {
    name: &'a str,
    tags: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReferrerIndex {
    schema_version: u8,
    media_type: &'static str,
    manifests: Vec<Referrer>,
}

impl Registry {
    /// Lists the caller's repository tags and supplies a cursor when more names are available.
    pub(super) async fn tags(&self, repository: &str, request: Request) -> ApiResult<Response> {
        if request.method() != Method::GET {
            return Err(ApiError::method("GET"));
        }
        self.require(request.headers(), &[(repository, Action::Pull)])
            .await?;
        let parameters: TagQuery = query(&request)?;
        let limit = parameters.n.unwrap_or(DEFAULT_TAG_PAGE).min(MAX_TAG_PAGE);
        let mut lookup = limit;
        if limit > 0 {
            lookup += 1;
        }

        let name = repository.to_owned();
        let visibility = request.extensions().get::<Arc<TagFilter>>().cloned();
        let mut tags = self
            .storage(move |store| {
                let Some(visibility) = visibility else {
                    return store.tags(&name, parameters.last.as_deref(), lookup);
                };
                store.visible_tags(&name, parameters.last.as_deref(), lookup, |tag| {
                    visibility(tag)
                })
            })
            .await?
            .ok_or_else(|| ApiError::missing("NAME_UNKNOWN", "unknown repository"))?;
        let next = if tags.len() > limit {
            tags.truncate(limit);
            tags.last().cloned()
        } else {
            None
        };

        let mut response = Json(TagList {
            name: repository,
            tags,
        })
        .into_response();
        if let Some(last) = next {
            let parameters = TagQuery {
                n: Some(limit),
                last: Some(last),
            };
            next_link(
                &mut response,
                &format!("/v2/{repository}/tags/list"),
                &parameters,
            )?;
        }

        Ok(response)
    }

    /// Lists attached artifacts from this repository even if the referenced subject is absent.
    pub(super) async fn referrers(
        &self,
        repository: &str,
        digest: &str,
        request: Request,
    ) -> ApiResult<Response> {
        if request.method() != Method::GET {
            return Err(ApiError::method("GET"));
        }
        self.require(request.headers(), &[(repository, Action::Pull)])
            .await?;
        let digest: Digest = digest.parse()?;
        let parameters: ReferrerQuery = query(&request)?;
        let after = parameters
            .last
            .as_deref()
            .map(str::parse::<Digest>)
            .transpose()?;
        let filter = parameters.artifact_type.clone();
        let visible = request.extensions().get::<Arc<ReferrerFilter>>().cloned();
        let name = repository.to_owned();

        let page = self
            .storage(move |store| {
                store.visible_referrers(
                    &name,
                    digest,
                    after,
                    filter.as_deref(),
                    REFERRER_PAGE,
                    |digest| match &visible {
                        Some(visible) => visible(digest),
                        None => Ok(true),
                    },
                )
            })
            .await?;
        let next = if page.more {
            let last = page
                .entries
                .last()
                .ok_or(Error::State("referrer page has no cursor"))?;
            Some(last.digest.to_string())
        } else {
            None
        };

        let mut response = Json(ReferrerIndex {
            schema_version: 2,
            media_type: OCI_INDEX,
            manifests: page.entries,
        })
        .into_response();
        set_header(&mut response, header::CONTENT_TYPE, OCI_INDEX)?;
        if parameters.artifact_type.is_some() {
            set_header(
                &mut response,
                header::HeaderName::from_static(FILTERS_APPLIED),
                "artifactType",
            )?;
        }
        if let Some(last) = next {
            let parameters = ReferrerQuery {
                last: Some(last),
                ..parameters
            };
            next_link(
                &mut response,
                &format!("/v2/{repository}/referrers/{digest}"),
                &parameters,
            )?;
        }

        Ok(response)
    }
}

/// Preserves cursor values and filters without embedding raw query text into a header.
fn next_link(response: &mut Response, path: &str, parameters: &impl Serialize) -> ApiResult<()> {
    let query = serde_urlencoded::to_string(parameters).map_err(ApiError::worker)?;
    let link = format!("<{path}?{query}>; rel=\"next\"");

    set_header(response, header::LINK, &link)
}
use std::sync::Arc;
