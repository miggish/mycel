//! The command line: options and (sub)commands.

use std::path::PathBuf;

use clap::{Args as ClapArgs, Parser, Subcommand, ValueEnum};
use mycel::{
    sites::Origin,
    store::{DEFAULT_OWNER, Scope},
};
use mycel_api::types::{OriginVerify, Rate, RouteTarget};

use super::token::parse_duration;

/// Config file used when `--config` is not given.
pub(crate) const DEFAULT_CONFIG: &str = "mycel.toml";

/// CDN edge. Without a command it runs the daemon: edge + API, or one of
/// them (`role` in mycel.toml).
///
/// The other commands talk to the API: the running daemon's local socket,
/// or `--api URL --token …` for a remote one. Without a running daemon
/// they work on the store directly.
#[derive(Parser)]
#[command(version)]
pub(crate) struct Args {
    /// Path to the configuration file [default: mycel.toml].
    #[arg(short, long, global = true)]
    pub(crate) config: Option<PathBuf>,
    /// State directory [default: `state_dir` from the configuration].
    #[arg(long, global = true)]
    pub(crate) state_dir: Option<PathBuf>,
    /// Owner of the sites, tunnels and tokens to work on.
    #[arg(long, global = true, env = "MYCEL_OWNER", default_value = DEFAULT_OWNER)]
    pub(crate) owner: String,
    /// A remote Mycel API (`https://…`, or `http://` on loopback) instead
    /// of the local one.
    #[arg(long, global = true, env = "MYCEL_API")]
    pub(crate) api: Option<String>,
    /// API token for `--api`.
    #[arg(long, global = true, env = "MYCEL_TOKEN", hide_env_values = true)]
    pub(crate) token: Option<String>,
    /// PEM file with a CA for `--api` (besides the system roots).
    #[arg(long, global = true, env = "MYCEL_API_CA")]
    pub(crate) api_ca: Option<PathBuf>,
    /// Print the API's JSON instead of text.
    #[arg(long, global = true)]
    pub(crate) json: bool,
    /// Daemon log format: text (colored on a terminal) or json (one object per
    /// line).
    #[arg(long, value_enum, default_value_t = LogFormat::Text)]
    pub(crate) log_format: LogFormat,
    #[command(subcommand)]
    pub(crate) command: Option<Command>,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Check the configuration and the store, and exit.
    Check,
    /// Certificates for visitors (ACME).
    #[command(subcommand)]
    Cert(CertCommand),
    /// Certificate authorities.
    #[command(subcommand)]
    Ca(CaCommand),
    /// Sites: hostnames the edge serves and where it fetches them from.
    #[command(subcommand)]
    Site(SiteCommand),
    /// Origin tunnels.
    #[command(subcommand)]
    Tunnel(TunnelCommand),
    /// API tokens.
    #[command(subcommand)]
    Token(TokenCommand),
    /// Remote edges: nodes with `role = "edge"` that sync from this API.
    #[command(subcommand)]
    Edge(EdgeCommand),
    /// The edges' cache.
    #[command(subcommand)]
    Cache(CacheCommand),
    /// Deploy a project (mycel.json or mycel.jsonc in PROJECT, default:
    /// the current directory). A file with `hostnames` manages its site: its
    /// settings and routes are applied, and the site is created when
    /// missing. Without `hostnames`, only the routes are applied, if given.
    /// Then the static files (`assets`) are uploaded; edges serve them
    /// instead of the origin once they have all of them. With --json: the
    /// Pages version (also when nothing changed), or the site when nothing
    /// is uploaded (no `assets` and no --dir, or --no-upload).
    Deploy(DeployArgs),
    /// Pages: deploy a static build, preview it locally, list versions and
    /// roll back.
    #[command(subcommand)]
    Pages(PagesCommand),
    /// Owners: their state (active, frozen, paused) and limits. Setting
    /// them, and listing owners, needs the local socket or a token for any
    /// owner.
    #[command(subcommand)]
    Owner(OwnerCommand),
    /// The store itself: going back to an older schema.
    #[command(subcommand)]
    Store(StoreCommand),
}

#[derive(Subcommand)]
pub(crate) enum OwnerCommand {
    /// An owner's state and limits.
    Show {
        #[arg(value_name = "OWNER")]
        name: String,
    },
    /// The frozen and paused owners (active ones are not listed).
    List {
        /// Only the owners in this state.
        #[arg(long, value_enum)]
        state: Option<OwnerStateArg>,
    },
    /// An owner's state, or set it. A frozen owner gets nothing new: no
    /// sites, tunnels or Pages uploads, and nothing moves to it. A paused
    /// owner gets nothing new either, and its sites serve the "paused" page.
    /// `active` lifts both.
    State {
        #[arg(value_name = "OWNER")]
        name: String,
        /// The new state [default: only show it].
        #[arg(value_enum)]
        state: Option<OwnerStateArg>,
        /// Why, for operators only: the owner's own tokens never see it.
        #[arg(long, requires = "state")]
        reason: Option<String>,
    },
    /// An owner's limits (its own, the effective ones and what it uses),
    /// or set its own: each option replaces only that limit; `default`
    /// goes back to the node's.
    Limits {
        #[arg(value_name = "OWNER")]
        name: String,
        /// Most sites: a number or `default`.
        #[arg(long, value_parser = parse_limit_count)]
        max_sites: Option<Limit>,
        /// Most tunnels: a number or `default`.
        #[arg(long, value_parser = parse_limit_count)]
        max_tunnels: Option<Limit>,
        /// Pages storage: a size (`512M`, `10G`) or `default`.
        #[arg(long, value_parser = parse_limit_size)]
        pages_storage: Option<Limit>,
        /// Drop all of the owner's own limits: the node's defaults apply.
        #[arg(long, conflicts_with_all = ["max_sites", "max_tunnels", "pages_storage"])]
        reset: bool,
    },
}

/// An owner state on the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum OwnerStateArg {
    Active,
    Frozen,
    Paused,
}

/// One of an owner's own limits on the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Limit {
    /// The node's default.
    Default,
    Set(u64),
}

fn parse_limit_count(text: &str) -> Result<Limit, String> {
    if text == "default" {
        return Ok(Limit::Default);
    }
    text.parse()
        .map(Limit::Set)
        .map_err(|_| format!("bad count {text:?}: a number, or `default`"))
}

fn parse_limit_size(text: &str) -> Result<Limit, String> {
    if text == "default" {
        return Ok(Limit::Default);
    }
    text.parse::<mycel::config::ByteSize>()
        .map(|size| Limit::Set(size.0))
        .map_err(|err| format!("{err}, or `default`"))
}

#[derive(Subcommand)]
pub(crate) enum StoreCommand {
    /// Revert the newest migrations so an older mycel can open the store
    /// again. Lists what it would revert; `--apply` reverts. Every mycel
    /// using the store must be stopped, and a copy of the store taken
    /// first. Only migrations with a verified down migration can be
    /// reverted.
    MigrateDown {
        /// The migration to go back to: its number (`25`) or name
        /// (`m0025_fallbacks_access_rules`).
        #[arg(long, value_name = "MIGRATION")]
        to: String,
        /// Revert them (without: only list what would be reverted).
        #[arg(long)]
        apply: bool,
    },
}

#[derive(clap::Args)]
pub(crate) struct DeployArgs {
    /// The directory with mycel.json(c).
    pub(crate) project: Option<PathBuf>,
    /// The site (name or ID) instead of `site` in the file.
    #[arg(long)]
    pub(crate) site: Option<String>,
    /// The build output instead of `assets.directory` in the file (without
    /// `assets`: uploaded with the default settings).
    #[arg(long)]
    pub(crate) dir: Option<PathBuf>,
    /// Apply the site settings and routes only: upload nothing.
    #[arg(long, conflicts_with = "dir")]
    pub(crate) no_upload: bool,
}

#[derive(Subcommand)]
pub(crate) enum PagesCommand {
    /// Deploy a project's static files (mycel.json or mycel.jsonc in
    /// PROJECT, default: the current directory) to its site; the same as
    /// `mycel deploy`.
    Deploy(DeployArgs),
    /// List the site's Pages versions, newest first (at most 100).
    Versions { site: String },
    /// Serve this version (an earlier one, or a version committed without
    /// activating).
    Activate { site: String, version: String },
    /// Stop serving Pages: the site's origin answers again (the versions
    /// stay).
    Deactivate { site: String },
    /// Serve a project's build output locally as an edge serves it (same
    /// files, path resolution and content types), and print how each
    /// request was answered. The directory is read per request: rebuild
    /// and reload.
    Preview {
        /// The directory with mycel.json(c).
        project: Option<PathBuf>,
        /// The build output instead of `assets.directory` in the file.
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Address to listen on.
        #[arg(long, default_value = "127.0.0.1")]
        host: std::net::IpAddr,
        #[arg(long, default_value_t = 8788)]
        port: u16,
    },
}

#[derive(Subcommand)]
pub(crate) enum CacheCommand {
    /// Drop cached responses of a site on every edge: everything, or one
    /// URL, a URL prefix or a cache tag (`Cache-Tag` response header).
    Purge {
        site: String,
        /// One URL, e.g. `https://example.com/page?x=1`.
        #[arg(long, group = "what")]
        url: Option<String>,
        /// Every URL that starts with this, e.g. `https://example.com/img/`.
        #[arg(long, group = "what")]
        prefix: Option<String>,
        /// Every response that carried this tag.
        #[arg(long, group = "what")]
        tag: Option<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum CacheRuleCommand {
    /// Add a rule: responses on matching paths without their own
    /// Cache-Control or Expires are cached this long (`30s`, `5m`, `2h`,
    /// `7d`, `1y`), or `bypass` never caches them. First match wins.
    Add {
        site: String,
        /// Path pattern; `*` matches anything (`/_next/static/*`, `*.css`,
        /// `*`).
        path: String,
        /// TTL or `bypass`.
        action: String,
        /// Insert at this position (1 = first) [default: last].
        #[arg(long)]
        position: Option<usize>,
    },
    /// Remove the rule at a position (see `list`).
    Remove { site: String, position: usize },
    /// The rules in order.
    List { site: String },
}

#[derive(Subcommand)]
pub(crate) enum HeaderRuleCommand {
    /// Add a rule: responses on matching paths get these headers set
    /// (replacing the origin's) or removed. Every matching rule applies, in
    /// order, so a later rule overrides an earlier one.
    Add {
        site: String,
        /// Path pattern; `*` matches anything (`/*.txt`, `*/__next.*`, `*`).
        path: String,
        /// `Name: value` to set (repeatable).
        #[arg(long = "set", value_name = "NAME: VALUE")]
        set: Vec<String>,
        /// Header name to remove (repeatable).
        #[arg(long = "remove", value_name = "NAME")]
        remove: Vec<String>,
        /// Insert at this position (1 = first) [default: last].
        #[arg(long)]
        position: Option<usize>,
    },
    /// Remove the rule at a position (see `list`).
    Remove { site: String, position: usize },
    /// The rules in order.
    List { site: String },
}

#[derive(Subcommand)]
pub(crate) enum AccessRuleCommand {
    /// Add a rule. A request matches when every condition given holds
    /// (the values of one option are alternatives). Top to bottom: the
    /// first matching --block (403) or --allow (the rest skipped) decides;
    /// a matching --rate counts the request and answers 429 when the client
    /// is over the limit, else the next rules still apply (limits stack).
    /// Limits are counted per edge, by client address (IPv6 by /64).
    #[command(group = clap::ArgGroup::new("action").required(true))]
    Add {
        site: String,
        /// Path pattern; `*` matches anything (`/login`, `/admin/*`).
        #[arg(default_value = "*")]
        path: String,
        /// Request method (repeatable), e.g. `POST`.
        #[arg(long = "method", value_name = "METHOD")]
        methods: Vec<String>,
        /// Client address or network (repeatable): `203.0.113.7`,
        /// `203.0.113.0/24`, `2001:db8::/32`.
        #[arg(long = "ip", value_name = "CIDR")]
        ips: Vec<String>,
        /// Client country, ISO code (repeatable): `DE`. Needs the edges'
        /// GeoIP database; without one such a rule never matches.
        #[arg(long = "country", value_name = "CC")]
        countries: Vec<String>,
        /// Substring of the User-Agent, case-insensitive.
        #[arg(long)]
        user_agent: Option<String>,
        /// Answer 403.
        #[arg(long, group = "action")]
        block: bool,
        /// Let the request through; later rules are skipped.
        #[arg(long, group = "action")]
        allow: bool,
        /// Limit per client: `10/s`, `100/min`, `1000/h`, `20/30s`.
        #[arg(long, group = "action", value_name = "N/PERIOD")]
        rate: Option<Rate>,
        /// Insert at this position (1 = first) [default: last].
        #[arg(long)]
        position: Option<usize>,
    },
    /// Remove the rule at a position (see `list`).
    #[command(visible_alias = "rm")]
    Remove { site: String, position: usize },
    /// The rules in order.
    List { site: String },
}

#[derive(Subcommand)]
pub(crate) enum RouteCommand {
    /// Add a route: requests on matching paths go to the site's origin
    /// (never cached) or to its Pages version. First match wins; paths no
    /// route matches are served from the Pages version if the site has
    /// one, else from the origin.
    Add {
        site: String,
        /// Path pattern; `*` matches anything (`/api/*`, `*.php`).
        path: String,
        /// `origin` or `assets`.
        target: RouteTarget,
        /// Insert at this position (1 = first) [default: last].
        #[arg(long)]
        position: Option<usize>,
    },
    /// Remove the route at a position (see `list`).
    #[command(visible_alias = "rm")]
    Remove { site: String, position: usize },
    /// The routes in order.
    List { site: String },
}

/// The HSTS options of `site create` and `site update`.
#[derive(ClapArgs)]
pub(crate) struct HstsArgs {
    /// `Strict-Transport-Security` on the site's HTTPS responses (off
    /// unless asked for). Any `--hsts-*` option turns it on; on `update`,
    /// all of them replace the whole setting (what is not given takes its
    /// default).
    #[arg(long, value_enum)]
    pub hsts: Option<Switch>,
    /// Seconds browsers remember HSTS (default 15552000, 180 days; 0 makes
    /// them forget).
    #[arg(long)]
    pub hsts_max_age: Option<u32>,
    /// HSTS covers every subdomain of the site's names too.
    #[arg(long)]
    pub hsts_include_subdomains: bool,
    /// Ask for the browsers' preload lists (needs
    /// `--hsts-include-subdomains` and a `--hsts-max-age` of at least a
    /// year).
    #[arg(long)]
    pub hsts_preload: bool,
}

/// On or off.
#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Switch {
    On,
    Off,
}

impl Switch {
    pub(crate) fn on(self) -> bool {
        matches!(self, Self::On)
    }
}

#[derive(Subcommand)]
pub(crate) enum EdgeCommand {
    /// Create an edge and print its one-time enrollment token.
    Create {
        name: String,
        /// Its WireGuard mesh address in fe80::/64 [default: the next free
        /// fe80::<n>].
        #[arg(long = "mesh-address")]
        mesh_address: Option<String>,
    },
    /// List the edges.
    List,
    /// Change an edge's WireGuard mesh settings; `<edge>` is a name, an ID or
    /// `local:<pop>` (the API node's own edge).
    Set {
        edge: String,
        /// The new mesh address in fe80::/64.
        #[arg(long = "mesh-address", required = true)]
        mesh_address: Option<String>,
    },
    /// List the WireGuard mesh: every node with its address, key and
    /// endpoints.
    Mesh,
    /// What went over the relay between the edges, per pair (as each edge
    /// counted it), and each edge's relay peers as it last reported them.
    Relay {
        /// How many hours back to show (at most 2160 = 90 days).
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=2160))]
        hours: u32,
    },
    /// Show an edge (name or ID).
    Show { edge: String },
    /// A new one-time enrollment token, e.g. for a replacement machine.
    /// Enrolling with it ends the old machine's certificate.
    Token { edge: String },
    /// Delete an edge; its certificate stops working at once.
    Delete { edge: String },
    /// On the edge node (`role = "edge"`, `[sync]` set): get its
    /// certificates from the API with a token from `mycel edge create`.
    Enroll {
        token: String,
        /// DNS name(s) agents use to reach this edge (its unicast address);
        /// the first one goes into `hypha enroll --server-name`.
        #[arg(long = "server-name", required = true)]
        server_names: Vec<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum CaCommand {
    /// Create both CAs (in the store) and this edge's server certificate
    /// (in the state directory). With CAs in the store already, only the
    /// server certificate; without `--server-name` (an API-only node),
    /// only the CAs.
    Init {
        /// DNS name(s) agents use to reach this edge; the first one goes into
        /// `hypha enroll --server-name`.
        #[arg(long = "server-name")]
        server_names: Vec<String>,
    },
}

/// Hints for the site's owner on error pages.
#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Hints {
    On,
    Off,
    /// The edge's `owner_hints`.
    Default,
}

impl Hints {
    pub(crate) fn value(self) -> Option<bool> {
        match self {
            Self::On => Some(true),
            Self::Off => Some(false),
            Self::Default => None,
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum SiteCommand {
    /// Create a site. The running edge picks it up without a restart.
    Create {
        name: String,
        /// Hostname of the site (repeatable); `*.example.com` matches one
        /// label.
        #[arg(long = "hostname", required = true)]
        hostnames: Vec<String>,
        /// `tunnel:<name>`, `http://host[:port]` or `https://host[:port]`;
        /// left out = none: the site serves its Pages version only.
        #[arg(long)]
        origin: Option<Origin>,
        /// Origin to try when the ones before fail, in order (repeatable, up
        /// to 4; needs --origin).
        #[arg(long = "fallback-origin", value_name = "ORIGIN")]
        fallback_origins: Vec<Origin>,
        /// Certificate check of an `https://` origin: `public` (a
        /// certificate from a public CA, the default) or `none` (any
        /// certificate; anyone on the path can read and change the traffic).
        #[arg(long)]
        origin_verify: Option<OriginVerify>,
        /// Name sent as SNI to an `https://` origin and checked against its
        /// certificate; the origin's host unless given.
        #[arg(long)]
        origin_server_name: Option<String>,
        #[arg(long, value_enum, default_value_t = Hints::Default)]
        owner_hints: Hints,
        /// The edges' cache for this site.
        #[arg(long, value_enum, default_value_t = Switch::On)]
        cache: Switch,
        /// Redirect plain HTTP to HTTPS where the site has a certificate.
        #[arg(long, value_enum, default_value_t = Switch::Off)]
        https_redirect: Switch,
        /// One of the hostnames (not a wildcard): requests for the other
        /// exact hostnames are redirected there (`www.example.com` ->
        /// `example.com`).
        #[arg(long)]
        canonical_hostname: Option<String>,
        /// HTTP/3 (Alt-Svc) for this site.
        #[arg(long, value_enum, default_value_t = Switch::On)]
        http3: Switch,
        #[command(flatten)]
        hsts: HstsArgs,
    },
    /// List the sites.
    List,
    /// Show a site (name or ID).
    Show { site: String },
    /// Change a site; options not given stay.
    Update {
        site: String,
        #[arg(long)]
        name: Option<String>,
        /// Replaces all hostnames (repeatable).
        #[arg(long = "hostname")]
        hostnames: Vec<String>,
        /// `tunnel:<name>`, `http://host[:port]` or `https://host[:port]`.
        #[arg(long, conflicts_with = "no_origin")]
        origin: Option<Origin>,
        /// Remove the origin: the site serves its Pages version only (not
        /// while routes send paths to the origin).
        #[arg(long)]
        no_origin: bool,
        /// Replaces all fallback origins (repeatable, up to 4): tried in order
        /// when the ones before fail.
        #[arg(long = "fallback-origin", value_name = "ORIGIN")]
        fallback_origins: Vec<Origin>,
        /// Removes all fallback origins.
        #[arg(long, conflicts_with = "fallback_origins")]
        no_fallback_origins: bool,
        /// Certificate check of an `https://` origin: `public` (a
        /// certificate from a public CA, the default) or `none` (any
        /// certificate; anyone on the path can read and change the traffic).
        #[arg(long)]
        origin_verify: Option<OriginVerify>,
        /// Name sent as SNI to an `https://` origin and checked against its
        /// certificate; the origin's host unless given
        /// (`""` clears it).
        #[arg(long)]
        origin_server_name: Option<String>,
        #[arg(long, value_enum)]
        owner_hints: Option<Hints>,
        /// The edges' cache for this site.
        #[arg(long, value_enum)]
        cache: Option<Switch>,
        /// Redirect plain HTTP to HTTPS where the site has a certificate.
        #[arg(long, value_enum)]
        https_redirect: Option<Switch>,
        /// One of the hostnames (not a wildcard): requests for the other
        /// exact hostnames are redirected there (`""` removes it).
        #[arg(long)]
        canonical_hostname: Option<String>,
        /// HTTP/3 (Alt-Svc) for this site.
        #[arg(long, value_enum)]
        http3: Option<Switch>,
        #[command(flatten)]
        hsts: HstsArgs,
    },
    /// Delete a site.
    Delete { site: String },
    /// The site is no longer managed by its project file (mycel.jsonc):
    /// plain changes work again, until the next deploy of a file with
    /// `hostnames` takes it back.
    Unlink { site: String },
    /// Cache rules: TTLs for responses without their own, or bypass.
    #[command(subcommand, name = "cache-rule")]
    CacheRule(CacheRuleCommand),
    /// Header rules: response headers to set or remove by path.
    #[command(subcommand, name = "header-rule")]
    HeaderRule(HeaderRuleCommand),
    /// Access rules: block, allow or rate-limit requests by path, method,
    /// client address, country and User-Agent.
    #[command(subcommand)]
    Rule(AccessRuleCommand),
    /// Routes: paths served by the origin or by the Pages version.
    #[command(subcommand)]
    Route(RouteCommand),
}

#[derive(Subcommand)]
pub(crate) enum CertCommand {
    /// The sites' certificates: names covered, expiry, last problem.
    List,
    /// Let the issuer try a site again now (e.g. after fixing DNS).
    Renew { site: String },
}

#[derive(Subcommand)]
pub(crate) enum TunnelCommand {
    /// Create a tunnel and print its one-time enrollment token.
    Create {
        name: String,
        /// Also create a site of the same name for this hostname, with the
        /// tunnel as its origin (repeatable).
        #[arg(long = "hostname")]
        hostnames: Vec<String>,
    },
    /// List the tunnels.
    List,
    /// Show a tunnel (name or ID).
    Show { tunnel: String },
    /// A new one-time enrollment token (another agent, or a lost token).
    Token { tunnel: String },
    /// Rename a tunnel; its sites follow.
    Rename { tunnel: String, new_name: String },
    /// Let agents of the tunnel connect again.
    Enable { tunnel: String },
    /// Refuse the tunnel's agents; its sites show "origin not connected".
    Disable { tunnel: String },
    /// Delete a tunnel (not while a site uses it).
    Delete { tunnel: String },
    /// Hand a tunnel and the sites that use it to another owner (admin; IDs,
    /// certificates and agents stay).
    Move {
        tunnel: String,
        /// The new owner.
        #[arg(long)]
        to: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum TokenCommand {
    /// Create an API token, bound to `--owner` unless `--any-owner`. The
    /// token is shown once.
    Create {
        name: String,
        /// sites:read, sites:write, tunnels:read, tunnels:write,
        /// tokens:manage or admin (repeatable).
        #[arg(long = "scope", required = true)]
        scopes: Vec<Scope>,
        /// Act for the owner named in each request (a service token, e.g.
        /// for a client acting for its users). Needs admin.
        #[arg(long)]
        any_owner: bool,
        /// Lifetime: `90d`, `12h`, `30m` or seconds [default: no expiry].
        #[arg(long, value_parser = parse_duration)]
        expires_in: Option<i64>,
    },
    /// List the tokens of `--owner`, or all with `--all-owners`.
    List {
        #[arg(long)]
        all_owners: bool,
    },
    /// Revoke a token by ID.
    Revoke {
        id: String,
        /// The token is not bound to `--owner` (needs admin).
        #[arg(long)]
        all_owners: bool,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum LogFormat {
    Text,
    Json,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses() {
        use clap::CommandFactory;
        Args::command().debug_assert();
    }

    fn edge_command(args: &[&str]) -> Result<EdgeCommand, clap::Error> {
        let args = ["mycel", "edge"].iter().chain(args).copied();
        Args::try_parse_from(args).map(|args| match args.command {
            Some(Command::Edge(command)) => command,
            _ => unreachable!("an edge command"),
        })
    }

    fn owner_command(args: &[&str]) -> Result<OwnerCommand, clap::Error> {
        let args = ["mycel", "owner"].iter().chain(args).copied();
        Args::try_parse_from(args).map(|args| match args.command {
            Some(Command::Owner(command)) => command,
            _ => unreachable!("an owner command"),
        })
    }

    #[test]
    fn owner_limits_options() {
        match owner_command(&[
            "limits",
            "acme",
            "--max-sites",
            "5",
            "--pages-storage",
            "default",
            "--max-tunnels",
            "default",
        ])
        .unwrap()
        {
            OwnerCommand::Limits {
                name,
                max_sites,
                max_tunnels,
                pages_storage,
                reset,
            } => {
                assert_eq!(name, "acme");
                assert_eq!(max_sites, Some(Limit::Set(5)));
                assert_eq!(max_tunnels, Some(Limit::Default));
                assert_eq!(pages_storage, Some(Limit::Default));
                assert!(!reset);
            }
            _ => panic!("limits"),
        }
        match owner_command(&["limits", "acme", "--pages-storage", "10G"]).unwrap() {
            OwnerCommand::Limits { pages_storage, .. } => {
                assert_eq!(pages_storage, Some(Limit::Set(10 << 30)));
            }
            _ => panic!("limits"),
        }
        assert!(owner_command(&["limits", "acme", "--max-sites", "many"]).is_err());
        assert!(owner_command(&["limits", "acme", "--reset"]).is_ok());
        assert!(owner_command(&["limits", "acme", "--reset", "--max-sites", "1"]).is_err());
    }

    #[test]
    fn owner_state_arguments() {
        match owner_command(&["state", "acme", "frozen", "--reason", "x"]).unwrap() {
            OwnerCommand::State {
                name,
                state,
                reason,
            } => {
                assert_eq!(name, "acme");
                assert_eq!(state, Some(OwnerStateArg::Frozen));
                assert_eq!(reason.as_deref(), Some("x"));
            }
            _ => panic!("state"),
        }
        match owner_command(&["state", "acme"]).unwrap() {
            OwnerCommand::State { state, .. } => assert_eq!(state, None),
            _ => panic!("state"),
        }
        assert!(owner_command(&["state", "acme", "--reason", "x"]).is_err());
        assert!(owner_command(&["state", "acme", "gone"]).is_err());
        assert!(owner_command(&["list", "--state", "paused"]).is_ok());
    }

    #[test]
    fn edge_mesh_commands() {
        match edge_command(&["create", "x", "--mesh-address", "fe80::1:1"]).unwrap() {
            EdgeCommand::Create { name, mesh_address } => {
                assert_eq!(name, "x");
                assert_eq!(mesh_address.as_deref(), Some("fe80::1:1"));
            }
            _ => panic!("create"),
        }
        match edge_command(&["create", "x"]).unwrap() {
            EdgeCommand::Create { mesh_address, .. } => assert_eq!(mesh_address, None),
            _ => panic!("create"),
        }
        match edge_command(&["set", "local:pop-3", "--mesh-address", "fe80::3:1"]).unwrap() {
            EdgeCommand::Set { edge, mesh_address } => {
                assert_eq!(edge, "local:pop-3");
                assert_eq!(mesh_address.as_deref(), Some("fe80::3:1"));
            }
            _ => panic!("set"),
        }
        assert!(matches!(
            edge_command(&["mesh"]).unwrap(),
            EdgeCommand::Mesh
        ));
        assert!(edge_command(&["set", "x"]).is_err());
    }
}
