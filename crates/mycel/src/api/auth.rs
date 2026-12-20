//! Who calls ([`Caller`], [`Principal`]) and what a route needs
//! ([`Access`]).

use std::net::SocketAddr;

use axum::{
    extract::{FromRequestParts, RawPathParams, Request},
    http::{HeaderMap, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use uuid::Uuid;

use super::{Api, ApiError};
use crate::store::{ApiToken, EdgeNode, Scope, check_owner};

/// How a request reached the API; set by the listener, never by the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    /// The local socket (peer checked) or the CLI in-process: admin.
    Local,
    /// TCP: needs a token.
    Remote(SocketAddr),
    /// TCP with an edge client certificate (chain checked in the TLS
    /// handshake): its edge ID and the certificate's SHA-256.
    Edge { id: Uuid, cert_sha256: String },
}

/// The edge behind a `/v1/edge/*` request, once its certificate checked
/// out against the store.
#[derive(Debug, Clone)]
pub struct EdgeCaller {
    pub edge: EdgeNode,
    pub cert_sha256: String,
}

/// Who a request acts as, once authenticated.
#[derive(Debug, Clone)]
pub enum Principal {
    Local,
    Token(ApiToken),
}

impl Principal {
    pub fn has(&self, scope: Scope) -> bool {
        match self {
            Self::Local => true,
            Self::Token(token) => token.has(scope),
        }
    }

    pub fn may_act_for(&self, owner: &str) -> bool {
        match self {
            Self::Local => true,
            Self::Token(token) => token.owner.as_deref().is_none_or(|o| o == owner),
        }
    }

    /// `owner` is a valid owner this principal may act for.
    pub(super) fn ensure_may_act_for(&self, owner: &str) -> Result<(), ApiError> {
        check_owner(owner)?;
        if !self.may_act_for(owner) {
            return Err(ApiError::forbidden(format!(
                "the token is not for owner {owner}"
            )));
        }
        Ok(())
    }

    /// Not bound to one owner: the socket, or an `owner:any` token.
    pub fn may_act_for_any(&self) -> bool {
        match self {
            Self::Local => true,
            Self::Token(token) => token.owner.is_none(),
        }
    }

    /// For `created_by`.
    pub(super) fn label(&self) -> String {
        match self {
            Self::Local => "local".into(),
            Self::Token(token) => format!("token:{}", token.id),
        }
    }
}

/// What a route needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Anyone (health check).
    Public,
    /// Any valid caller.
    Authenticated,
    /// A caller holding this scope (and, with `{owner}` in the path, allowed
    /// to act for that owner).
    Scope(Scope),
    /// As [`Access::Scope`], and not bound to one owner (the local socket
    /// or an `owner:any` token), also where `{owner}` is in the path: an
    /// owner-bound token is refused even for its own owner.
    AnyOwner(Scope),
    /// An enrolled edge (client certificate, not a token).
    Edge,
}

/// Authenticates the caller and checks the route's [`Access`]. Handlers get
/// the [`Principal`] as an extension, edge routes the [`EdgeCaller`]; a
/// public route called without a token gets neither.
pub(super) async fn authorize(api: Api, access: Access, request: Request, next: Next) -> Response {
    match check_access(&api, access, request).await {
        Ok(request) => next.run(request).await,
        Err(err) => err.into_response(),
    }
}

async fn check_access(api: &Api, access: Access, request: Request) -> Result<Request, ApiError> {
    let (mut parts, body) = request.into_parts();
    let caller = parts.extensions.get::<Caller>().cloned();
    if access == Access::Edge {
        let Some(Caller::Edge { id, cert_sha256 }) = caller else {
            return Err(ApiError::unauthorized(
                "this needs an edge's client certificate (mTLS)",
            ));
        };
        let edge = api
            .store
            .authenticate_edge(id, &cert_sha256)
            .await?
            .ok_or_else(|| {
                ApiError::forbidden(
                    "this edge certificate is not valid any more (edge deleted or enrolled again)",
                )
            })?;
        parts.extensions.insert(EdgeCaller { edge, cert_sha256 });
        return Ok(Request::from_parts(parts, body));
    }
    let principal = match caller {
        Some(Caller::Local) => Some(Principal::Local),
        _ => match bearer(&parts.headers) {
            Some(token) => match api.store.authenticate(token).await? {
                Some(token) => Some(Principal::Token(token)),
                None => return Err(ApiError::unauthorized("unknown, revoked or expired token")),
            },
            None => None,
        },
    };
    let principal = match (access, principal) {
        (_, Some(principal)) => principal,
        (Access::Public, None) => return Ok(Request::from_parts(parts, body)),
        (_, None) => {
            return Err(ApiError::unauthorized(
                "this needs a token: Authorization: Bearer mycel_…",
            ));
        }
    };
    let (scope, any_owner) = match access {
        Access::Scope(scope) => (Some(scope), false),
        Access::AnyOwner(scope) => (Some(scope), true),
        Access::Public | Access::Authenticated | Access::Edge => (None, false),
    };
    if let Some(scope) = scope {
        if !principal.has(scope) {
            return Err(ApiError::forbidden(format!(
                "the token lacks scope {scope}"
            )));
        }
        let params = RawPathParams::from_request_parts(&mut parts, &())
            .await
            .map_err(|err| ApiError::bad_request(err.body_text()))?;
        match params.iter().find(|(name, _)| *name == "owner") {
            Some((_, owner)) => {
                principal.ensure_may_act_for(owner)?;
                if any_owner && !principal.may_act_for_any() {
                    return Err(ApiError::forbidden(
                        "this needs a token for any owner (or the local socket)",
                    ));
                }
            }
            // Routes across owners (`/v1/tokens`): an owner-bound token
            // must not reach them, whatever its scopes.
            None if !principal.may_act_for_any() => {
                return Err(ApiError::forbidden(
                    "this needs a token for any owner (or the local socket)",
                ));
            }
            None => {}
        }
    }
    parts.extensions.insert(principal);
    Ok(Request::from_parts(parts, body))
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
}
