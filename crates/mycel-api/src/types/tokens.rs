//! API tokens and their scopes. A token is `mycel_<id>_<secret>` and sent
//! as `Authorization: Bearer …`; the API shows it in full only once.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

/// Prefix of API tokens (recognizable for secret scanners).
pub const TOKEN_PREFIX: &str = "mycel_";

/// What a token may do: `resource:action`. `admin` may do everything,
/// `…:write` includes `…:read`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Scope {
    SitesRead,
    SitesWrite,
    TunnelsRead,
    TunnelsWrite,
    TokensManage,
    Admin,
}

impl Scope {
    /// Every scope, in the order tokens list them.
    pub const ALL: [Self; 6] = [
        Self::SitesRead,
        Self::SitesWrite,
        Self::TunnelsRead,
        Self::TunnelsWrite,
        Self::TokensManage,
        Self::Admin,
    ];

    /// The scope as written in tokens and JSON, e.g. `sites:read`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SitesRead => "sites:read",
            Self::SitesWrite => "sites:write",
            Self::TunnelsRead => "tunnels:read",
            Self::TunnelsWrite => "tunnels:write",
            Self::TokensManage => "tokens:manage",
            Self::Admin => "admin",
        }
    }

    /// Whether holding `self` allows what `needed` allows.
    pub fn grants(self, needed: Self) -> bool {
        self == needed
            || self == Self::Admin
            || matches!(
                (self, needed),
                (Self::SitesWrite, Self::SitesRead) | (Self::TunnelsWrite, Self::TunnelsRead)
            )
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Scope {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|s| s.as_str() == text)
            .ok_or_else(|| {
                let all: Vec<&str> = Self::ALL.iter().map(|s| s.as_str()).collect();
                format!("unknown scope {text:?} (one of {})", all.join(", "))
            })
    }
}

impl TryFrom<String> for Scope {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<Scope> for String {
    fn from(scope: Scope) -> Self {
        scope.as_str().to_owned()
    }
}

/// A token as the API shows it (never with its secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiToken {
    pub id: String,
    pub name: String,
    /// `null` = acts for the owner named in each request (`owner:any`).
    pub owner: Option<String>,
    pub scopes: Vec<Scope>,
    pub created_by: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

impl ApiToken {
    /// Whether one of the token's scopes grants `needed`.
    pub fn has(&self, needed: Scope) -> bool {
        self.scopes.iter().any(|s| s.grants(needed))
    }
}

/// `POST …/tokens`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenRequest {
    pub name: String,
    pub scopes: Vec<Scope>,
    /// Only on `/v1/tokens`: the owner to bind; absent = `owner:any`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// Seconds from now (instead of `expires_at`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<i64>,
}

/// A new token with its secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedToken {
    pub token: ApiToken,
    /// The full token, shown only here.
    pub secret: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_parse_and_grant() {
        for scope in Scope::ALL {
            assert_eq!(scope.as_str().parse::<Scope>(), Ok(scope));
        }
        assert!("sites".parse::<Scope>().is_err());
        assert!(Scope::SitesWrite.grants(Scope::SitesRead));
        assert!(!Scope::SitesRead.grants(Scope::SitesWrite));
        assert!(Scope::Admin.grants(Scope::TokensManage));
        assert!(!Scope::TunnelsWrite.grants(Scope::SitesRead));
    }
}
