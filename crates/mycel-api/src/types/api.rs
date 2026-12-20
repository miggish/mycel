//! Bodies around the resources: health, the caller, and errors.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::tokens::ApiToken;

/// `GET /v1/health` (no token needed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    pub ok: bool,
    /// The server's version.
    pub version: String,
}

/// `GET /v1/me`: who the caller is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Me {
    /// `local` or `token`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<ApiToken>,
}

/// The JSON of an error response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// An [`ErrorCode`] as text.
    pub code: String,
    pub message: String,
}

/// The codes of error responses, with their HTTP status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// 400: a malformed body or path, or invalid values.
    BadRequest,
    /// 401: no token, or an unknown, revoked or expired one.
    Unauthorized,
    /// 403: the token lacks the scope or is for another owner.
    Forbidden,
    /// 404: no such route, site, tunnel or token.
    NotFound,
    /// 409: a name or hostname is taken, or something is still in use.
    Conflict,
    /// 409: the owner is frozen (see
    /// [`OwnerStateKind::Frozen`](super::owners::OwnerStateKind::Frozen)); the
    /// message names the state, not the reason.
    OwnerFrozen,
    /// 409: the owner is paused (see
    /// [`OwnerStateKind::Paused`](super::owners::OwnerStateKind::Paused)); the
    /// message names the state, not the reason.
    OwnerPaused,
    /// 409: the owner has as many sites or tunnels as its limit allows (see
    /// [`OwnerLimits`](super::owners::OwnerLimits)).
    LimitReached,
    /// 410: the events cursor is from another store or older than the
    /// events kept: read everything again, then follow the feed from
    /// `after=head`.
    CursorExpired,
    /// 413: the body is larger than the route takes, or the Pages storage
    /// is full.
    TooLarge,
    /// 503: missing setup, such as the CAs.
    Unavailable,
    /// 500: see the server log.
    Internal,
}

impl ErrorCode {
    /// Every code.
    pub const ALL: [Self; 12] = [
        Self::BadRequest,
        Self::Unauthorized,
        Self::Forbidden,
        Self::NotFound,
        Self::Conflict,
        Self::OwnerFrozen,
        Self::OwnerPaused,
        Self::LimitReached,
        Self::CursorExpired,
        Self::TooLarge,
        Self::Unavailable,
        Self::Internal,
    ];

    /// The code as written in [`ErrorBody::code`], e.g. `not_found`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::OwnerFrozen => "owner_frozen",
            Self::OwnerPaused => "owner_paused",
            Self::LimitReached => "limit_reached",
            Self::CursorExpired => "cursor_expired",
            Self::TooLarge => "too_large",
            Self::Unavailable => "unavailable",
            Self::Internal => "internal",
        }
    }

    /// The HTTP status the API answers with.
    pub fn status(self) -> u16 {
        match self {
            Self::BadRequest => 400,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::Conflict | Self::OwnerFrozen | Self::OwnerPaused | Self::LimitReached => 409,
            Self::CursorExpired => 410,
            Self::TooLarge => 413,
            Self::Unavailable => 503,
            Self::Internal => 500,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for ErrorCode {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|c| c.as_str() == text)
            .ok_or_else(|| format!("unknown error code {text:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_parse() {
        for code in ErrorCode::ALL {
            assert_eq!(code.as_str().parse::<ErrorCode>(), Ok(code));
        }
        assert!("teapot".parse::<ErrorCode>().is_err());
    }

    #[test]
    fn error_codes_have_their_status() {
        let status = |code: &str| code.parse::<ErrorCode>().unwrap().status();
        for code in ["owner_frozen", "owner_paused", "limit_reached", "conflict"] {
            assert_eq!(status(code), 409, "{code}");
        }
        assert_eq!(status("cursor_expired"), 410);
        let mut names: Vec<&str> = ErrorCode::ALL.iter().map(|c| c.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), ErrorCode::ALL.len());
    }
}
