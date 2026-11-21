use std::io;
use std::sync::Arc;

use axum::Json;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::error::{ApiError, ApiResult};
use super::{Access, Registry};
use crate::{
    Action, GrantReader, GrantSpec,
    grants::{active_grant, authenticate_grant, now},
    manifest::validate_repository,
};

const TOKEN_LIFETIME: u64 = 300;
const TOKEN_TYPE: &str = "mantissa-registry+jwt";
const MAX_TOKEN_BYTES: usize = 16 * 1024;

pub(super) type Permission<'a> = (&'a str, Action);

type View = dyn Fn() -> String + Send + Sync;
type IssuerKey = dyn Fn(Uuid) -> Option<[u8; 32]> + Send + Sync;

/// Issues registry-only tokens using a node identity and the currently trusted peer keys.
#[derive(Clone)]
pub struct RegistryAuth(Arc<Authority>);

struct Authority {
    store: Box<dyn GrantReader>,
    audience: String,
    issuer: Uuid,
    signer: EncodingKey,
    view: Box<View>,
    issuer_key: Box<IssuerKey>,
}

#[derive(Serialize, Deserialize)]
struct Claims {
    iss: Uuid,
    sub: Uuid,
    aud: String,
    view: String,
    iat: u64,
    nbf: u64,
    exp: u64,
    access: Vec<Scope>,
}

#[derive(Serialize, Deserialize)]
struct Scope {
    #[serde(rename = "type")]
    resource: Resource,
    name: String,
    actions: Vec<Action>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Resource {
    Repository,
}

#[derive(Serialize)]
struct TokenResponse {
    token: String,
    expires_in: u64,
}

impl RegistryAuth {
    /// Binds token signing to the local member key and verification to the active member directory.
    pub fn new(
        store: impl GrantReader + 'static,
        audience: String,
        issuer: Uuid,
        signing_key: &SigningKey,
        view: impl Fn() -> String + Send + Sync + 'static,
        issuer_key: impl Fn(Uuid) -> Option<[u8; 32]> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let private_key = signing_key.to_pkcs8_der().map_err(io::Error::other)?;

        Ok(Self(Arc::new(Authority {
            store: Box::new(store),
            audience,
            issuer,
            signer: EncodingKey::from_ed_der(private_key.as_bytes()),
            view: Box::new(view),
            issuer_key: Box::new(issuer_key),
        })))
    }

    /// Shares the advertised HTTPS origin between token validation and upload locations.
    pub(crate) fn origin(&self) -> &str {
        &self.0.audience
    }

    /// Requires both the token and the current grant to allow every requested operation.
    pub(super) async fn require(
        &self,
        headers: &HeaderMap,
        required: &[Permission<'_>],
    ) -> ApiResult<Uuid> {
        let Some(token) = authorization(headers, "Bearer") else {
            return Err(self.challenge(required));
        };
        let auth = self.clone();
        let token = token.to_owned();
        let policy = tokio::task::spawn_blocking(move || auth.live_policy(&token))
            .await
            .map_err(ApiError::worker)??;
        let (claims, grant) = policy.ok_or_else(|| self.challenge(required))?;

        if claims.view != (self.0.view)() {
            return Err(self.challenge(required));
        }

        for (repository, action) in required {
            if !grant.allows(repository, *action) {
                return Err(ApiError::denied());
            }

            let has_scope = claims
                .access
                .iter()
                .any(|scope| scope.name == *repository && scope.actions.contains(action));
            if !has_scope {
                return Err(self.challenge(required));
            }
        }

        Ok(claims.sub)
    }

    /// Reads the grant on every authenticated request, including pings and cached layer reads.
    fn live_policy(&self, token: &str) -> crate::Result<Option<(Claims, GrantSpec)>> {
        let Some(claims) = self.claims(token) else {
            return Ok(None);
        };
        let Some(grant) = active_grant(self.0.store.as_ref(), &claims.view, claims.sub)? else {
            return Ok(None);
        };
        if claims.exp > grant.expires_at {
            return Ok(None);
        }

        Ok(Some((claims, grant)))
    }

    /// Rejects every other credential type and resolves issuer keys without trusting the token.
    fn claims(&self, token: &str) -> Option<Claims> {
        let header = jsonwebtoken::decode_header(token).ok()?;
        if header.typ.as_deref() != Some(TOKEN_TYPE) || header.alg != Algorithm::EdDSA {
            return None;
        }

        let issuer = Uuid::parse_str(header.kid.as_deref()?).ok()?;
        let key = (self.0.issuer_key)(issuer)?;
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.set_required_spec_claims(&["exp", "nbf", "sub", "iss", "aud"]);
        validation.set_audience(&[&self.0.audience]);
        validation.set_issuer(&[issuer.to_string()]);
        let data =
            jsonwebtoken::decode::<Claims>(token, &DecodingKey::from_ed_der(&key), &validation)
                .ok()?;

        let claims = data.claims;
        let current_time = now();
        if claims.exp <= current_time || claims.iat > current_time {
            return None;
        }
        if claims.exp > claims.iat.saturating_add(TOKEN_LIFETIME) {
            return None;
        }

        Some(claims)
    }

    /// Exchanges the login secret for the intersection of requested and allowed permissions.
    fn exchange(&self, password: &str, query: TokenQuery) -> ApiResult<TokenResponse> {
        if query.service.as_deref() != Some(&self.0.audience) {
            return Err(ApiError::invalid_request("invalid registry token service"));
        }

        let view = (self.0.view)();
        let (id, grant) = authenticate_grant(self.0.store.as_ref(), &view, password)?
            .ok_or_else(ApiError::login_required)?;
        let access = query
            .scopes
            .into_iter()
            .filter_map(|mut scope| {
                scope
                    .actions
                    .retain(|action| grant.allows(&scope.name, *action));
                if scope.actions.is_empty() {
                    return None;
                }

                Some(scope)
            })
            .collect();

        let iat = now();
        let exp = grant.expires_at.min(iat.saturating_add(TOKEN_LIFETIME));
        if exp <= iat || view != (self.0.view)() {
            return Err(ApiError::login_required());
        }

        let claims = Claims {
            iss: self.0.issuer,
            sub: id,
            aud: self.0.audience.clone(),
            view,
            iat,
            nbf: iat,
            exp,
            access,
        };
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some(TOKEN_TYPE.into());
        header.kid = Some(self.0.issuer.to_string());
        let token =
            jsonwebtoken::encode(&header, &claims, &self.0.signer).map_err(ApiError::worker)?;

        Ok(TokenResponse {
            token,
            expires_in: exp - iat,
        })
    }

    /// Tells clients which token endpoint and repository scopes to use when retrying.
    fn challenge(&self, required: &[Permission<'_>]) -> ApiError {
        let origin = &self.0.audience;
        let mut challenge = format!("Bearer realm=\"{origin}/token\",service=\"{origin}\"");
        if !required.is_empty() {
            let scopes = required
                .iter()
                .map(|(repository, action)| format!("repository:{repository}:{}", action.as_str()))
                .collect::<Vec<_>>()
                .join(" ");
            challenge.push_str(&format!(",scope=\"{scopes}\""));
        }

        ApiError::unauthorized(&challenge)
    }
}

struct TokenQuery {
    service: Option<String>,
    scopes: Vec<Scope>,
}

impl TokenQuery {
    /// Accepts repeated scope parameters and space-separated scopes used by OCI clients.
    fn parse(raw: &str) -> ApiResult<Self> {
        if raw.len() > MAX_TOKEN_BYTES {
            return Err(ApiError::invalid_request(
                "registry token query is too large",
            ));
        }

        let mut query = Self {
            service: None,
            scopes: Vec::new(),
        };
        for (key, value) in url::form_urlencoded::parse(raw.as_bytes()) {
            match key.as_ref() {
                "service" => {
                    if query.service.replace(value.into_owned()).is_some() {
                        return Err(ApiError::invalid_request(
                            "duplicate registry token service",
                        ));
                    }
                }
                "scope" => {
                    for scope in value.split_ascii_whitespace() {
                        if query.scopes.len() >= crate::grants::MAX_REPOSITORIES {
                            return Err(ApiError::invalid_request(
                                "too many registry token scopes",
                            ));
                        }
                        if let Some(scope) = Scope::parse(scope) {
                            query.scopes.push(scope);
                        }
                    }
                }
                _ => {}
            }
        }

        Ok(query)
    }
}

impl Scope {
    /// Keeps repository scope only and disregards actions outside the registry permission model.
    fn parse(scope: &str) -> Option<Self> {
        let (resource, value) = scope.split_once(':')?;
        if resource != "repository" {
            return None;
        }

        let (repository, actions) = value.split_once(':')?;
        validate_repository(repository).ok()?;
        let actions = [Action::Pull, Action::Push, Action::Delete]
            .into_iter()
            .filter(|action| {
                actions
                    .split(',')
                    .any(|requested| requested == action.as_str())
            })
            .collect();

        Some(Self {
            resource: Resource::Repository,
            name: repository.into(),
            actions,
        })
    }
}

/// Authenticates the password over TLS and marks the response as private to this request.
pub(super) async fn token(
    State(registry): State<Registry>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let Access::Tls(auth) = registry.access else {
        return Err(ApiError::endpoint());
    };
    let value = authorization(&headers, "Basic").ok_or_else(ApiError::login_required)?;
    let login = Zeroizing::new(
        STANDARD
            .decode(value)
            .map_err(|_| ApiError::login_required())?,
    );
    let query = TokenQuery::parse(query.as_deref().unwrap_or_default())?;
    let response = tokio::task::spawn_blocking(move || {
        let (user, password) = std::str::from_utf8(&login)
            .ok()
            .and_then(|value| value.split_once(':'))
            .ok_or_else(ApiError::login_required)?;
        if user != "mantissa" {
            return Err(ApiError::login_required());
        }

        auth.exchange(password, query)
    })
    .await
    .map_err(ApiError::worker)??;

    Ok(([(header::CACHE_CONTROL, "no-store")], Json(response)).into_response())
}

/// Accepts one bounded authorization header so a proxy cannot submit conflicting credentials.
fn authorization<'a>(headers: &'a HeaderMap, scheme: &str) -> Option<&'a str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() || value.len() > MAX_TOKEN_BYTES {
        return None;
    }

    let (actual, token) = value.split_once(' ')?;
    actual.eq_ignore_ascii_case(scheme).then_some(token)
}
