//! A site's routes: an ordered list of path patterns, each sending matching
//! requests to the site's origin or to its Pages version. The first match
//! wins; a path no route matches is served as without routes (the Pages
//! version if the site has one ready, else the origin). Answers from the
//! origin through a route are never cached by the edge. A site without an
//! origin takes no routes to it ([`to_origin`]).

use serde::{Deserialize, Serialize};

use super::cache::{check_pattern, glob};

/// Routes per site.
pub const MAX_ROUTES: usize = 100;

/// One route of a site.
///
/// Not `deny_unknown_fields`: routes travel to edges inside the sync, and an
/// edge may run an older Mycel than the API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    /// Path pattern as in cache and header rules: `*` matches any run of
    /// characters (`/` included), everything else matches itself; at most 8
    /// stars. Edges match it against the percent-decoded path without the
    /// query.
    pub path: String,
    pub target: RouteTarget,
}

/// Where a route sends its requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteTarget {
    /// The site's origin, never cached by the edge.
    Origin,
    /// The site's Pages version (the origin while it has none ready; a
    /// site without an origin answers as the edge does without a ready
    /// version).
    Assets,
    /// A target this version does not know: the API refuses it, edges skip
    /// the route.
    #[serde(other)]
    Unknown,
}

impl RouteTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Origin => "origin",
            Self::Assets => "assets",
            Self::Unknown => "unknown",
        }
    }
}

impl std::str::FromStr for RouteTarget {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "origin" => Ok(Self::Origin),
            "assets" => Ok(Self::Assets),
            _ => Err(format!("route target {text:?}: expected origin or assets")),
        }
    }
}

impl std::fmt::Display for RouteTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A route as a client sets it (the `PUT` body, `mycel.json(c)`): unknown
/// keys are refused, so a key from a newer Mycel (e.g. a per-route origin)
/// is never dropped silently. [`Route`] stays lenient for the sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSpec {
    pub path: String,
    pub target: RouteTarget,
}

impl From<RouteSpec> for Route {
    fn from(spec: RouteSpec) -> Self {
        Self {
            path: spec.path,
            target: spec.target,
        }
    }
}

/// The routes of a site as `GET` and `PUT
/// /v1/owners/{owner}/sites/{site}/routes` answer them. Lenient: fields it
/// does not know are ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Routes {
    pub routes: Vec<Route>,
}

/// The `PUT /v1/owners/{owner}/sites/{site}/routes` body: replaces the
/// list. Strict (see [`RouteSpec`]); serializes like [`Routes`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutesSpec {
    pub routes: Vec<RouteSpec>,
}

impl RoutesSpec {
    pub fn into_routes(self) -> Vec<Route> {
        self.routes.into_iter().map(Route::from).collect()
    }
}

/// `serde(deserialize_with)` for an optional route list a client wrote:
/// parsed as [`RouteSpec`]s (unknown keys refused).
pub fn deserialize_specs<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<Route>>, D::Error> {
    let specs = Option::<Vec<RouteSpec>>::deserialize(deserializer)?;
    Ok(specs.map(|list| list.into_iter().map(Route::from).collect()))
}

impl Route {
    /// Whether the pattern matches `path` (without the query).
    pub fn matches(&self, path: &str) -> bool {
        glob(&self.path, path)
    }

    /// Why the route cannot be stored, if it cannot.
    pub fn check(&self) -> Result<(), String> {
        check_pattern(&self.path)?;
        if self.target == RouteTarget::Unknown {
            return Err(format!(
                "route {:?}: target must be origin or assets",
                self.path
            ));
        }
        Ok(())
    }
}

/// Why a route list cannot be stored, if it cannot.
pub fn check(routes: &[Route]) -> Result<(), String> {
    if routes.len() > MAX_ROUTES {
        return Err(format!("at most {MAX_ROUTES} routes per site"));
    }
    routes.iter().try_for_each(Route::check)
}

/// Whether any route sends paths to the site's origin, which a site
/// without an origin cannot have.
pub fn to_origin(routes: &[Route]) -> bool {
    routes
        .iter()
        .any(|route| route.target == RouteTarget::Origin)
}

/// The target of the first route matching `path`; routes with an unknown
/// target are skipped. `None` = no route matches.
pub fn target_for(routes: &[Route], path: &str) -> Option<RouteTarget> {
    routes
        .iter()
        .find(|route| route.target != RouteTarget::Unknown && route.matches(path))
        .map(|route| route.target)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(path: &str, target: RouteTarget) -> Route {
        Route {
            path: path.into(),
            target,
        }
    }

    #[test]
    fn first_match_wins() {
        let routes = vec![
            route("/api/docs/*", RouteTarget::Assets),
            route("/api/*", RouteTarget::Origin),
            route("*.php", RouteTarget::Origin),
        ];
        assert_eq!(
            target_for(&routes, "/api/docs/index.html"),
            Some(RouteTarget::Assets)
        );
        assert_eq!(target_for(&routes, "/api/v1/me"), Some(RouteTarget::Origin));
        assert_eq!(target_for(&routes, "/old/x.php"), Some(RouteTarget::Origin));
        assert_eq!(target_for(&routes, "/api"), None);
        assert_eq!(target_for(&routes, "/dashboard"), None);
        assert_eq!(target_for(&[], "/api/x"), None);
    }

    #[test]
    fn unknown_targets_parse_and_are_skipped() {
        let routes: Vec<Route> = serde_json::from_str(
            r#"[{"path":"/api/*","target":"worker","script":"x"},
                {"path":"/api/*","target":"origin"}]"#,
        )
        .unwrap();
        assert_eq!(routes[0].target, RouteTarget::Unknown);
        assert_eq!(target_for(&routes, "/api/x"), Some(RouteTarget::Origin));
        assert!(routes[0].check().is_err());
        assert!(check(&routes).is_err());
        assert!(check(&routes[1..]).is_ok());
    }

    #[test]
    fn checks() {
        assert!(route("/api/*", RouteTarget::Origin).check().is_ok());
        assert!(route("*", RouteTarget::Assets).check().is_ok());
        assert!(route("api/*", RouteTarget::Origin).check().is_err());
        assert!(route("/api?x=1", RouteTarget::Origin).check().is_err());
        assert!(
            route("/*/*/*/*/*/*/*/*", RouteTarget::Origin)
                .check()
                .is_ok()
        );
        assert!(
            route("/*/*/*/*/*/*/*/*/*", RouteTarget::Origin)
                .check()
                .is_err()
        );
        let many = vec![route("/a", RouteTarget::Origin); MAX_ROUTES + 1];
        assert!(check(&many).is_err());
        assert!(check(&many[1..]).is_ok());
        assert_eq!("origin".parse::<RouteTarget>(), Ok(RouteTarget::Origin));
        assert_eq!("assets".parse::<RouteTarget>(), Ok(RouteTarget::Assets));
        assert!("unknown".parse::<RouteTarget>().is_err());
    }

    #[test]
    fn json_shape() {
        assert_eq!(
            serde_json::to_string(&route("/api/*", RouteTarget::Origin)).unwrap(),
            r#"{"path":"/api/*","target":"origin"}"#
        );
        let routes: Routes =
            serde_json::from_str(r#"{"routes":[{"path":"/","target":"assets"}]}"#).unwrap();
        assert_eq!(routes.routes, [route("/", RouteTarget::Assets)]);
        // Answers are lenient, bodies strict, also inside a route.
        assert!(serde_json::from_str::<Routes>(r#"{"routes":[],"x":1}"#).is_ok());
        assert!(serde_json::from_str::<RoutesSpec>(r#"{"routes":[],"x":1}"#).is_err());
        let extra = r#"{"routes":[{"path":"/api/*","target":"origin","origin":"http://b"}]}"#;
        assert!(serde_json::from_str::<Routes>(extra).is_ok());
        assert!(serde_json::from_str::<RoutesSpec>(extra).is_err());
        let spec: RoutesSpec =
            serde_json::from_str(r#"{"routes":[{"path":"/api/*","target":"origin"}]}"#).unwrap();
        assert_eq!(
            serde_json::to_string(&spec).unwrap(),
            serde_json::to_string(&Routes {
                routes: spec.clone().into_routes()
            })
            .unwrap()
        );
        assert_eq!(spec.into_routes(), [route("/api/*", RouteTarget::Origin)]);
    }
}
