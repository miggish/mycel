//! The edge's configuration file (`mycel.toml`).

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;

use crate::{
    state::State,
    store::{SQLITE_FILE, Store, StoreError},
};

/// Environment variable that overrides `[store] url` (keeps a Postgres
/// password out of `mycel.toml`).
pub const STORE_URL_ENV: &str = "MYCEL_STORE_URL";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Name of this PoP. Agents see it in `Welcome`, logs show it.
    pub pop: String,
    /// What this node runs [default: all].
    #[serde(default)]
    pub role: Role,
    /// Directory with the SQLite store, the server certificate and the API
    /// socket.
    pub state_dir: PathBuf,
    /// UDP address(es) for agent connections (QUIC). Use this PoP's own
    /// unicast addresses, not the anycast one: a routing change must not move
    /// a long-lived agent connection to another PoP.
    #[serde(default = "default_tunnel_listen")]
    pub tunnel_listen: Listen,
    /// TCP address(es) for visitors over plain HTTP (also answers ACME
    /// HTTP-01 challenges).
    #[serde(default = "default_http_listen")]
    pub http_listen: Listen,
    /// TCP address(es) for visitors over HTTPS. Sites without a certificate
    /// fail the handshake. Redirects to HTTPS name the first one's port.
    #[serde(default = "default_https_listen")]
    pub https_listen: Listen,
    /// Seconds to wait for the origin's response head.
    #[serde(default = "default_response_timeout")]
    pub response_timeout: u64,
    /// Error pages show hints for whoever runs the site (commands, config
    /// files). Turn off on edges that serve other people's sites; a site can
    /// override it (its `owner_hints`).
    #[serde(default = "default_owner_hints")]
    pub owner_hints: bool,
    /// Who runs this Mycel: the name the edge's own pages (errors,
    /// "paused") show, and `GET /v1/info` [default: Mycel]. 1-64
    /// characters, no control characters. The API node's value reaches
    /// every edge with the sync; an edge shows its own until then.
    #[serde(default = "default_operator")]
    pub operator: String,
    /// Where visitors and site owners get help: linked from the edge's own
    /// pages and in `GET /v1/info` [default: none]. An absolute `http://`
    /// or `https://` URL. Synced to the edges as `operator` is.
    pub help_url: Option<String>,
    /// Defaults for every owner's limits; an owner's own (`PUT
    /// /v1/owners/{owner}/limits`) replace them. Read by the API.
    #[serde(default)]
    pub owners: OwnersConfig,
    /// Where visitors' DNS points to reach the edges, for API clients
    /// (`GET /v1/info`); Mycel itself does not use it. Read by the API.
    #[serde(default)]
    pub public: PublicConfig,
    #[serde(default)]
    pub store: StoreConfig,
    #[serde(default)]
    pub api: ApiConfig,
    /// Certificates for visitors from an ACME CA (HTTP-01, and DNS-01 with
    /// `[acme.dns01]`). Without this section none are requested.
    pub acme: Option<AcmeConfig>,
    /// Where a remote edge (`role = "edge"`) gets its config.
    pub sync: Option<SyncConfig>,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub tunnel: TunnelConfig,
    #[serde(default)]
    pub origins: OriginsConfig,
    #[serde(default)]
    pub pages: PagesConfig,
    #[serde(default)]
    pub http3: Http3Config,
    #[serde(default)]
    pub websockets: WebSocketsConfig,
    /// This node's identity in the WireGuard mesh between the edges. Without
    /// this section nothing is reported. Ignored by `role = "api"` (no edge).
    pub mesh: Option<MeshConfig>,
    /// Relaying visitor requests to the edge that holds the tunnel's agent
    /// session (see [`crate::relay`]). Without this section the edge
    /// neither relays nor is a holder for others. Ignored by `role = "api"`
    /// (no edge).
    pub relay: Option<RelayConfig>,
    #[serde(default)]
    pub access: AccessConfig,
}

/// Sites' access rules on this edge: the GeoIP database for country
/// conditions and the rate limiter's size.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessConfig {
    /// MaxMind DB file with `country.iso_code` (DB-IP Lite Country),
    /// reloaded when it changes; without it country conditions never match
    /// \[default: `<state_dir>/geoip/country.mmdb`\].
    pub geoip: Option<PathBuf>,
    /// (Client, rate rule) pairs the limiter keeps, about 64 bytes each;
    /// past that the oldest go and start afresh [default: 100000]. One
    /// site holds at most an eighth of it (at least 1000, never more than
    /// this): past that its own oldest go first, so one site's flood of
    /// distinct clients leaves the others' limits alone.
    #[serde(default = "default_limiter_max_keys")]
    pub limiter_max_keys: usize,
}

impl Default for AccessConfig {
    fn default() -> Self {
        Self {
            geoip: None,
            limiter_max_keys: default_limiter_max_keys(),
        }
    }
}

impl AccessConfig {
    pub fn geoip(&self, state_dir: &Path) -> PathBuf {
        self.geoip
            .clone()
            .unwrap_or_else(|| state_dir.join(crate::access::GEOIP_FILE))
    }
}

fn default_limiter_max_keys() -> usize {
    crate::access::DEFAULT_MAX_KEYS
}

/// One address or several: `"[::]:443"` or `["192.0.2.1:443",
/// "[2001:db8::1]:443"]`. Never empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listen(Vec<SocketAddr>);

impl Listen {
    /// `addrs` must not be empty.
    pub fn new(addrs: Vec<SocketAddr>) -> Result<Self, String> {
        match addrs.is_empty() {
            true => Err("needs at least one address".into()),
            false => Ok(Self(addrs)),
        }
    }

    pub fn addrs(&self) -> &[SocketAddr] {
        &self.0
    }

    pub fn first(&self) -> SocketAddr {
        self.0[0]
    }
}

impl From<SocketAddr> for Listen {
    fn from(addr: SocketAddr) -> Self {
        Self(vec![addr])
    }
}

impl std::str::FromStr for Listen {
    type Err = String;

    /// One address.
    fn from_str(s: &str) -> Result<Self, String> {
        parse_addr(s).map(Self::from)
    }
}

impl std::fmt::Display for Listen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&join_addrs(&self.0))
    }
}

/// `a, b, c`.
pub fn join_addrs(addrs: &[SocketAddr]) -> String {
    addrs
        .iter()
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

impl<'de> Deserialize<'de> for Listen {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Listen;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an address like \"[::]:443\" or a list of them")
            }

            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Listen, E> {
                parse_addr(s).map(Listen::from).map_err(E::custom)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Listen, A::Error> {
                let mut addrs = Vec::new();
                while let Some(s) = seq.next_element::<String>()? {
                    addrs.push(parse_addr(&s).map_err(serde::de::Error::custom)?);
                }
                Listen::new(addrs).map_err(serde::de::Error::custom)
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

fn parse_addr(s: &str) -> Result<SocketAddr, String> {
    s.parse()
        .map_err(|_| format!("bad address {s:?} (e.g. \"192.0.2.1:443\" or \"[::]:443\")"))
}

/// HTTP/3 (QUIC) for visitors, next to HTTPS over TCP. HTTPS responses
/// of sites with `http3` on advertise it (`Alt-Svc`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Http3Config {
    /// [default: false]
    #[serde(default)]
    pub enabled: bool,
    /// UDP address(es). They must not share a port with `tunnel_listen`
    /// on the same address (or a wildcard) [default: the `https_listen`
    /// addresses]. `Alt-Svc` names the first one's port and is sent only on
    /// HTTPS connections to an address an HTTP/3 listener covers on that
    /// port (the same address, `[::]`, or `0.0.0.0` for IPv4).
    pub listen: Option<Listen>,
    /// How long browsers may remember the `Alt-Svc` (its `ma`), in seconds
    /// or with a unit [default: 86400].
    #[serde(default = "default_alt_svc_max_age")]
    pub max_age: Seconds,
}

impl Default for Http3Config {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: None,
            max_age: default_alt_svc_max_age(),
        }
    }
}

fn default_alt_svc_max_age() -> Seconds {
    Seconds(86_400)
}

/// Upgraded connections (WebSockets over HTTP/1.1) to `http://`,
/// `https://` and tunnel origins. The response timeout ends with the 101;
/// the idle timeout takes over.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSocketsConfig {
    /// A connection without bytes either way for this long is closed, in
    /// seconds or with a unit [default: 10m].
    #[serde(default = "default_ws_idle_timeout")]
    pub idle_timeout: Seconds,
    /// Upgraded connections per site on this edge; more get a 503
    /// [default: 1000].
    #[serde(default = "default_ws_max_per_site")]
    pub max_per_site: usize,
}

impl Default for WebSocketsConfig {
    fn default() -> Self {
        Self {
            idle_timeout: default_ws_idle_timeout(),
            max_per_site: default_ws_max_per_site(),
        }
    }
}

fn default_ws_idle_timeout() -> Seconds {
    Seconds(600)
}

fn default_ws_max_per_site() -> usize {
    1000
}

/// Which addresses `http://` and `https://` origins may connect to,
/// checked at connect time (literal hosts, every DNS answer, the connected
/// peer). Tunnels are not affected.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginsConfig {
    /// Origins on loopback, private, link-local and other non-global
    /// addresses (see [`mycel_api::types::addresses::is_global`]). Turn off
    /// on edges that serve other people's sites [default: true].
    #[serde(default = "default_true")]
    pub allow_private: bool,
    /// Networks never connected to, whatever `allow_private` says, e.g.
    /// `["192.0.2.0/24", "2001:db8::/32"]`; a bare address is one host.
    /// IPv4 addresses are also matched as their IPv4-mapped form
    /// (`::ffff:a.b.c.d`), so an IPv6 network covering `::ffff:0:0/96`
    /// (like `::/0`) refuses all IPv4 too [default: none].
    #[serde(default)]
    pub deny: Vec<Cidr>,
}

impl Default for OriginsConfig {
    fn default() -> Self {
        Self {
            allow_private: true,
            deny: Vec::new(),
        }
    }
}

/// An IP network: address and prefix length, e.g. `10.0.0.0/8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Whether `ip` is in the network. IPv4 and IPv4-mapped IPv6
    /// (`::ffff:a.b.c.d`) are the same address here.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let (net, bits) = match self.addr {
            IpAddr::V4(net) => (
                u128::from(net.to_ipv6_mapped()),
                u32::from(self.prefix) + 96,
            ),
            IpAddr::V6(net) => (u128::from(net), u32::from(self.prefix)),
        };
        let ip = match ip {
            IpAddr::V4(ip) => u128::from(ip.to_ipv6_mapped()),
            IpAddr::V6(ip) => u128::from(ip),
        };
        bits == 0 || (net ^ ip) >> (128 - bits) == 0
    }

    /// The address with the host bits cleared.
    fn network(&self) -> IpAddr {
        let keep = |bits: u32, max: u32| {
            if bits == 0 {
                0
            } else {
                u128::MAX << (max - bits)
            }
        };
        match self.addr {
            IpAddr::V4(ip) => {
                let mask = keep(u32::from(self.prefix), 32) as u32;
                IpAddr::V4((u32::from(ip) & mask).into())
            }
            IpAddr::V6(ip) => {
                let mask = keep(u32::from(self.prefix), 128);
                IpAddr::V6((u128::from(ip) & mask).into())
            }
        }
    }
}

impl std::str::FromStr for Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let (addr, prefix) = match s.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (s, None),
        };
        let addr: IpAddr = addr
            .parse()
            .map_err(|_| format!("bad network {s:?} (e.g. 10.0.0.0/8 or fc00::/7)"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(|| format!("bad prefix length in {s:?} (0 to {max})"))?,
        };
        let cidr = Self { addr, prefix };
        let network = cidr.network();
        if network != addr {
            return Err(format!(
                "{s:?} has host bits set; did you mean {network}/{prefix}?"
            ));
        }
        Ok(cidr)
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// What this edge reports for the WireGuard mesh (interface `mycel-mesh` by
/// default, see [`crate::mesh`]). The mesh address is not set here: the API
/// assigns it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshConfig {
    /// This node's own unicast IPv6 address (a literal, not anycast; the
    /// port is anasto's). Peers prefer it. Never detected on its own.
    pub endpoint_v6: Option<Ipv6Addr>,
    /// This node's own unicast IPv4 address, the fallback for peers without
    /// IPv6.
    pub endpoint_v4: Option<Ipv4Addr>,
    /// Unix socket of anasto, the mesh daemon: it gives the WireGuard public
    /// key and port and takes the mesh state
    /// [default: /run/anasto/anasto.sock].
    #[serde(default = "default_mesh_socket")]
    pub socket: PathBuf,
}

fn default_mesh_socket() -> PathBuf {
    PathBuf::from("/run/anasto/anasto.sock")
}

impl MeshConfig {
    fn check(&self) -> Result<(), String> {
        if let Some(ip) = self.endpoint_v6 {
            crate::mesh::check_unicast_v6(ip)
                .map_err(|err| format!("[mesh] endpoint_v6: {err}"))?;
        }
        if let Some(ip) = self.endpoint_v4 {
            crate::mesh::check_unicast_v4(ip)
                .map_err(|err| format!("[mesh] endpoint_v4: {err}"))?;
        }
        Ok(())
    }
}

/// The relay between edges (`mycel-relay/1` over the WireGuard mesh): the
/// edge listens on its own mesh address and dials the other edges on
/// theirs.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    /// The WireGuard mesh interface anasto manages: its index is the scope
    /// of the fe80 addresses [default: mycel-mesh].
    #[serde(default = "default_relay_interface")]
    pub interface: String,
    /// UDP port of the relay. Must be the same on every edge: the edge
    /// list carries no relay port [default: 9536].
    #[serde(default = "default_relay_port")]
    pub port: u16,
    /// Tests only (loopback): fe80 + a scope id cannot run without a
    /// WireGuard interface. Binds here instead of the node's mesh address.
    #[serde(skip)]
    #[doc(hidden)]
    pub listen: Option<SocketAddr>,
    /// Tests only, like `listen`: the peers by PoP, instead of
    /// `[<mesh address>%<ifindex>]:<port>`.
    #[serde(skip)]
    #[doc(hidden)]
    pub peer_addrs: BTreeMap<String, SocketAddr>,
}

fn default_relay_interface() -> String {
    "mycel-mesh".into()
}

fn default_relay_port() -> u16 {
    9536
}

impl RelayConfig {
    fn check(&self) -> Result<(), String> {
        if self.port == 0 {
            return Err("[relay] port = 0: every edge needs the same fixed port".into());
        }
        // The name goes into a path under /sys/class/net.
        let name = &self.interface;
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(format!(
                "[relay] interface = {name:?} is not a network interface name"
            ));
        }
        Ok(())
    }
}

/// How agents find the edges.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelConfig {
    /// `host:port` agents dial first, in the tunnel tokens this node's API
    /// hands out (e.g. a name with every edge's address)
    /// [default: the first edge listener the store knows].
    pub public_endpoint: Option<String>,
    /// `host:port` where agents reach this edge's tunnel listener; they
    /// learn it from any edge [default: `tunnel_listen` as bound, unless it
    /// is a wildcard address].
    pub advertise: Option<String>,
}

/// The cache for visitors (on by default). It stores what the origin's
/// headers or a site's cache rules allow.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    /// [default: true]
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// [default: `cache` in the state directory]
    pub dir: Option<PathBuf>,
    /// Bodies on disk, e.g. `"10G"` [default: 10G]. Eviction (least
    /// recently used first) brings it down to 90 %.
    #[serde(default = "default_max_disk")]
    pub max_disk: ByteSize,
    /// Hot small bodies in RAM [default: 256M].
    #[serde(default = "default_max_ram")]
    pub max_ram: ByteSize,
    /// Bigger responses pass through uncached [default: 1G].
    #[serde(default = "default_max_object")]
    pub max_object: ByteSize,
    /// Bodies up to this size go to RAM [default: 1M].
    #[serde(default = "default_max_ram_object")]
    pub max_ram_object: ByteSize,
    /// Brotli, zstd and gzip copies of compressible bodies, made in the
    /// background after they are stored [default: true].
    #[serde(default = "default_true")]
    pub compress: bool,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            dir: None,
            max_disk: default_max_disk(),
            max_ram: default_max_ram(),
            max_object: default_max_object(),
            max_ram_object: default_max_ram_object(),
            compress: true,
        }
    }
}

impl CacheConfig {
    pub fn dir(&self, state_dir: &Path) -> PathBuf {
        self.dir.clone().unwrap_or_else(|| state_dir.join("cache"))
    }
}

/// Pages: static files deployed to sites and served by the edges.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagesConfig {
    /// Where the API keeps uploaded bodies [default: `pages` in the state
    /// directory]. One API node takes uploads.
    pub dir: Option<PathBuf>,
    /// Where the edge keeps the files of the versions it serves
    /// [default: `assets` in the state directory].
    pub edge_dir: Option<PathBuf>,
    /// Largest file [default: 25M].
    #[serde(default = "default_pages_max_file")]
    pub max_file_size: ByteSize,
    /// Most files in one version [default: 20000].
    #[serde(default = "default_pages_max_files")]
    pub max_files: usize,
    /// Inactive versions a site keeps besides the active one; older ones go
    /// at the next deploy and in the hourly clean-up [default: 20, at most
    /// 100; 0 keeps only the active one].
    #[serde(default = "default_pages_keep_versions")]
    pub keep_versions: usize,
    /// How long an uploaded body that no version uses is kept after its
    /// last upload (or `missing` check) [default: 24h].
    #[serde(default = "default_pages_uncommitted_ttl")]
    pub uncommitted_ttl: Seconds,
    /// Most bytes of bodies one owner keeps; uploads beyond get 413
    /// [default: 1G].
    #[serde(default = "default_pages_max_stored")]
    pub max_stored_per_owner: ByteSize,
}

impl Default for PagesConfig {
    fn default() -> Self {
        Self {
            dir: None,
            edge_dir: None,
            max_file_size: default_pages_max_file(),
            max_files: default_pages_max_files(),
            keep_versions: default_pages_keep_versions(),
            uncommitted_ttl: default_pages_uncommitted_ttl(),
            max_stored_per_owner: default_pages_max_stored(),
        }
    }
}

impl PagesConfig {
    pub fn dir(&self, state_dir: &Path) -> PathBuf {
        self.dir.clone().unwrap_or_else(|| state_dir.join("pages"))
    }

    pub fn edge_dir(&self, state_dir: &Path) -> PathBuf {
        self.edge_dir
            .clone()
            .unwrap_or_else(|| state_dir.join("assets"))
    }
}

fn default_pages_max_file() -> ByteSize {
    ByteSize(mycel_api::types::pages::MAX_FILE_SIZE)
}

fn default_pages_max_files() -> usize {
    20_000
}

fn default_pages_keep_versions() -> usize {
    20
}

fn default_pages_uncommitted_ttl() -> Seconds {
    Seconds(86_400)
}

fn default_pages_max_stored() -> ByteSize {
    ByteSize(1 << 30)
}

/// A duration in seconds: a number, or a string with a unit (`90s`, `30m`,
/// `24h`, `7d`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seconds(pub u64);

impl std::str::FromStr for Seconds {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (digits, factor) = match s.char_indices().last() {
            Some((i, 's')) => (&s[..i], 1),
            Some((i, 'm')) => (&s[..i], 60),
            Some((i, 'h')) => (&s[..i], 3600),
            Some((i, 'd')) => (&s[..i], 86_400),
            _ => (s, 1),
        };
        let n: u64 = digits
            .trim()
            .parse()
            .map_err(|_| format!("bad duration {s:?} (e.g. 30m, 24h or 7d)"))?;
        n.checked_mul(factor)
            .filter(|&secs| i64::try_from(secs).is_ok())
            .map(Self)
            .ok_or_else(|| format!("duration {s:?} too long"))
    }
}

impl<'de> Deserialize<'de> for Seconds {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        number_or_text(deserializer)
    }
}

/// A number or a string, both read with `FromStr` (a number as its
/// digits).
fn number_or_text<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: std::str::FromStr<Err = String>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Number(u64),
        Text(String),
    }
    match Raw::deserialize(deserializer)? {
        Raw::Number(n) => n.to_string().parse(),
        Raw::Text(s) => s.parse(),
    }
    .map_err(serde::de::Error::custom)
}

/// A size in bytes: a number, or a string with a binary suffix (`512K`,
/// `256M`, `10G`, `1T`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteSize(pub u64);

impl std::str::FromStr for ByteSize {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (digits, shift) = match s.char_indices().last() {
            Some((i, 'K' | 'k')) => (&s[..i], 10),
            Some((i, 'M' | 'm')) => (&s[..i], 20),
            Some((i, 'G' | 'g')) => (&s[..i], 30),
            Some((i, 'T' | 't')) => (&s[..i], 40),
            _ => (s, 0),
        };
        let n: u64 = digits
            .trim()
            .parse()
            .map_err(|_| format!("bad size {s:?} (e.g. 512M or 10G)"))?;
        n.checked_mul(1 << shift)
            .map(Self)
            .ok_or_else(|| format!("size {s:?} too big"))
    }
}

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        number_or_text(deserializer)
    }
}

fn default_true() -> bool {
    true
}

fn default_max_disk() -> ByteSize {
    ByteSize(10 << 30)
}

fn default_max_ram() -> ByteSize {
    ByteSize(256 << 20)
}

fn default_max_object() -> ByteSize {
    ByteSize(1 << 30)
}

fn default_max_ram_object() -> ByteSize {
    ByteSize(1 << 20)
}

/// What a node runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Store, API, ACME issuer and edge in one process (self-hosting on
    /// one machine).
    #[default]
    All,
    /// Store, API and ACME issuer; remote edges sync from it.
    Api,
    /// An edge without a store: it syncs from the API in `[sync]` and
    /// serves its last config through API outages.
    Edge,
}

impl Role {
    /// Whether this node has the store (and the API on it).
    pub fn has_store(self) -> bool {
        self != Self::Edge
    }

    /// Whether this node serves visitors and agents.
    pub fn runs_edge(self) -> bool {
        self != Self::Api
    }

    /// As in mycel.toml.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Api => "api",
            Self::Edge => "edge",
        }
    }
}

/// The API a remote edge syncs from, with its client certificate from
/// `mycel edge enroll`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncConfig {
    /// `https://host:port` of the API's TCP listener.
    pub api: String,
    /// PEM file with the CA of the API's certificate [default: the
    /// system's roots].
    pub api_ca: Option<PathBuf>,
}

/// Where and how certificates for visitors are requested.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    /// Directory URL, or `letsencrypt` / `letsencrypt-staging`
    /// [default: `letsencrypt`].
    #[serde(default = "default_acme_directory")]
    pub directory: String,
    /// Contact URLs for the account, e.g. `mailto:ops@example.com`
    /// [default: none].
    #[serde(default)]
    pub contact: Vec<String>,
    /// Renew this many days before a certificate expires [default: 30].
    #[serde(default = "default_renew_before_days")]
    pub renew_before_days: u32,
    /// PEM file with the CA that signs the directory's HTTPS certificate,
    /// for a test CA such as Pebble [default: the system's roots].
    pub directory_ca: Option<PathBuf>,
    /// Wildcard names over DNS-01. Without it they are left out.
    pub dns01: Option<Dns01Config>,
    /// Zone certificates: one certificate for `Z` and `*.Z` per zone the
    /// DNS operator reports, over DNS-01 (so it needs `[acme.dns01]`), and no
    /// certificate of a site's own for the names a live zone certificate
    /// covers [default: false].
    #[serde(default)]
    pub zone_certs: bool,
}

/// DNS-01 through CNAME delegation: Mycel writes the challenge TXT records
/// into one zone of its own over RFC 2136 (signed with TSIG); the owner of
/// a name `*.example.com` points `_acme-challenge.example.com` there with a
/// CNAME (the API shows which, per site).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns01Config {
    /// `host:port` of the zone's primary, which takes the updates.
    pub server: String,
    /// The zone Mycel may write, e.g. `acme.example.net`.
    pub zone: String,
    /// Name of the TSIG key.
    pub tsig_key: String,
    /// `hmac-sha256`, `hmac-sha384` or `hmac-sha512` [default:
    /// hmac-sha256].
    #[serde(default = "default_tsig_algorithm")]
    pub tsig_algorithm: String,
    /// File with the key's secret in base64; not readable by group or
    /// others.
    pub tsig_secret_file: PathBuf,
    /// `host:port` of the resolver for the CNAME check and the zone's NS
    /// records [default: the first nameserver in /etc/resolv.conf].
    pub resolver: Option<String>,
    /// `host:port` of every server that must have the TXT records before
    /// the CA looks [default: the zone's NS records, port 53].
    #[serde(default)]
    pub nameservers: Vec<String>,
    /// Seconds to wait for those servers; then the CA is asked anyway
    /// [default: 120].
    #[serde(default = "default_propagation_timeout")]
    pub propagation_timeout: u64,
}

impl Dns01Config {
    pub fn algorithm(&self) -> Result<crate::dns::tsig::Algorithm, String> {
        self.tsig_algorithm
            .parse()
            .map_err(|err| format!("[acme.dns01] tsig_algorithm: {err}"))
    }

    /// The zone, lowercase without the trailing dot.
    pub fn zone(&self) -> String {
        crate::dns::normalize(&self.zone)
    }

    pub fn propagation_timeout(&self) -> Duration {
        Duration::from_secs(self.propagation_timeout)
    }

    /// Rules serde cannot express (the secret file is read at start).
    fn check(&self) -> Result<(), String> {
        let endpoints = std::iter::once(("server", &self.server))
            .chain(self.resolver.iter().map(|r| ("resolver", r)))
            .chain(self.nameservers.iter().map(|n| ("nameservers", n)));
        for (key, value) in endpoints {
            mycel_tunnel::token::check_endpoint(value)
                .map_err(|err| format!("[acme.dns01] {key}: {err}"))?;
        }
        for (key, value) in [("zone", &self.zone), ("tsig_key", &self.tsig_key)] {
            crate::dns::check_name(value).map_err(|err| format!("[acme.dns01] {key}: {err}"))?;
        }
        if !self.zone().contains('.') {
            return Err(format!(
                "[acme.dns01] zone = \"{}\": use a zone of your own, e.g. acme.example.net",
                self.zone
            ));
        }
        self.algorithm().map(|_| ())
    }
}

fn default_tsig_algorithm() -> String {
    "hmac-sha256".into()
}

fn default_propagation_timeout() -> u64 {
    120
}

impl AcmeConfig {
    pub fn directory_url(&self) -> &str {
        match self.directory.as_str() {
            "letsencrypt" => instant_acme::LetsEncrypt::Production.url(),
            "letsencrypt-staging" => instant_acme::LetsEncrypt::Staging.url(),
            url => url,
        }
    }

    pub fn renew_before(&self) -> Duration {
        Duration::from_secs(u64::from(self.renew_before_days) * 86_400)
    }
}

fn default_acme_directory() -> String {
    "letsencrypt".into()
}

fn default_renew_before_days() -> u32 {
    30
}

/// Where sites, tunnels, tokens and the CAs live.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreConfig {
    /// `sqlite:<path>` or `postgres://…` [default: SQLite `mycel.db` in the
    /// state directory]. `MYCEL_STORE_URL` overrides it.
    pub url: Option<String>,
}

/// The API. The local socket is always on (admin, for the CLI); `listen`
/// adds TCP for remote clients (tokens only).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    /// TCP address(es), a string or a list, one socket each. Plain HTTP only
    /// on loopback; anything else needs `tls_cert` and `tls_key`. They must
    /// not share a port with `http_listen` or `https_listen` on the same
    /// address (or a wildcard).
    pub listen: Option<Listen>,
    /// [default: `api.sock` in the state directory]
    pub socket: Option<PathBuf>,
    /// PEM certificate chain and key for HTTPS on `listen`.
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
}

impl ApiConfig {
    /// Both TLS files, if HTTPS is on.
    pub fn tls(&self) -> Option<(&Path, &Path)> {
        Some((self.tls_cert.as_deref()?, self.tls_key.as_deref()?))
    }
}

/// The node's default limits per owner (Pages storage is `[pages]
/// max_stored_per_owner`). Creating more is refused (409 `limit_reached`);
/// an owner over a lowered limit keeps what it has.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnersConfig {
    /// Most sites per owner [default: unlimited].
    pub max_sites: Option<u64>,
    /// Most tunnels per owner [default: unlimited].
    pub max_tunnels: Option<u64>,
}

/// Where visitors' DNS points to reach the edges: the addresses for A and
/// AAAA records, and a name for CNAMEs. API clients read it from `GET
/// /v1/info`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicConfig {
    /// The edges' IPv4 addresses for visitors (e.g. an anycast address).
    #[serde(default)]
    pub ipv4: Vec<Ipv4Addr>,
    /// The edges' IPv6 addresses for visitors.
    #[serde(default)]
    pub ipv6: Vec<Ipv6Addr>,
    /// A name whose records lead to the edges, e.g. `edge.example.net`; a
    /// site's hostname may be a CNAME to it.
    pub target_zone: Option<String>,
}

impl PublicConfig {
    /// The target zone, lowercase without the trailing dot.
    pub fn target_zone(&self) -> Option<String> {
        self.target_zone.as_deref().map(crate::dns::normalize)
    }

    /// Rules serde cannot express.
    fn check(&self) -> Result<(), String> {
        if let Some(ip) = self
            .ipv4
            .iter()
            .find(|ip| ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast())
        {
            return Err(format!(
                "[public] ipv4: {ip} is not an address visitors can reach"
            ));
        }
        if let Some(ip) = self
            .ipv6
            .iter()
            .find(|ip| ip.is_unspecified() || ip.is_multicast())
        {
            return Err(format!(
                "[public] ipv6: {ip} is not an address visitors can reach"
            ));
        }
        if let Some(zone) = &self.target_zone {
            crate::dns::check_name(zone).map_err(|err| format!("[public] target_zone: {err}"))?;
            if !crate::dns::normalize(zone).contains('.') {
                return Err(format!(
                    "[public] target_zone = \"{zone}\": use a name of your own, e.g. \
                     edge.example.net"
                ));
            }
        }
        Ok(())
    }
}

fn default_tunnel_listen() -> Listen {
    Listen::from("[::]:443".parse::<SocketAddr>().unwrap())
}

fn default_http_listen() -> Listen {
    Listen::from("[::]:80".parse::<SocketAddr>().unwrap())
}

fn default_https_listen() -> Listen {
    Listen::from("[::]:443".parse::<SocketAddr>().unwrap())
}

fn default_response_timeout() -> u64 {
    100
}

fn default_owner_hints() -> bool {
    true
}

fn default_operator() -> String {
    crate::store::DEFAULT_OPERATOR.into()
}

const MAX_OPERATOR_CHARS: usize = 64;

/// `operator`: 1-64 characters, not only spaces, no control characters.
fn check_operator(operator: &str) -> Result<(), String> {
    if operator.trim().is_empty() {
        return Err("operator must not be empty".into());
    }
    if operator.chars().count() > MAX_OPERATOR_CHARS {
        return Err(format!(
            "operator = \"{operator}\": at most {MAX_OPERATOR_CHARS} characters"
        ));
    }
    if operator.chars().any(char::is_control) {
        return Err(format!("operator = {operator:?}: no control characters"));
    }
    Ok(())
}

/// `help_url`: an absolute `http://` or `https://` URL.
fn check_help_url(url: &str) -> Result<(), String> {
    let bad = |why: &str| Err(format!("help_url = {url:?}: {why}"));
    let Ok(uri) = url.parse::<http::Uri>() else {
        return bad("not a URL");
    };
    if !matches!(uri.scheme_str(), Some("http" | "https")) {
        return bad("use an http:// or https:// URL");
    }
    match uri.authority() {
        Some(authority) if !authority.host().is_empty() => Ok(()),
        _ => bad("no host"),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path}: {source}")]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("{path}: {message}")]
    Invalid { path: PathBuf, message: String },
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.into(),
            source,
        })?;
        let config: Self = toml::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.into(),
            source,
        })?;
        config.check().map_err(|message| ConfigError::Invalid {
            path: path.into(),
            message,
        })?;
        Ok(config)
    }

    /// Defaults for everything but the state directory (CLI with
    /// `--state-dir` and no configuration file).
    pub fn for_state_dir(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            pop: "local".into(),
            role: Role::All,
            state_dir: state_dir.into(),
            tunnel_listen: default_tunnel_listen(),
            http_listen: default_http_listen(),
            https_listen: default_https_listen(),
            response_timeout: default_response_timeout(),
            owner_hints: default_owner_hints(),
            operator: default_operator(),
            help_url: None,
            owners: OwnersConfig::default(),
            public: PublicConfig::default(),
            store: StoreConfig::default(),
            api: ApiConfig::default(),
            acme: None,
            sync: None,
            cache: CacheConfig::default(),
            tunnel: TunnelConfig::default(),
            origins: OriginsConfig::default(),
            pages: PagesConfig::default(),
            http3: Http3Config::default(),
            websockets: WebSocketsConfig::default(),
            mesh: None,
            relay: None,
            access: AccessConfig::default(),
        }
    }

    /// The HTTP/3 addresses: `[http3] listen`, else the HTTPS ones.
    pub fn http3_listen(&self) -> &Listen {
        self.http3.listen.as_ref().unwrap_or(&self.https_listen)
    }

    /// The listeners as configured, one line each (`mycel check`).
    pub fn listener_summary(&self) -> Vec<String> {
        if !self.role.runs_edge() {
            return Vec::new();
        }
        let http3 = match self.http3.enabled {
            true => format!("on, UDP {}", self.http3_listen()),
            false => "off".into(),
        };
        vec![
            format!("tunnels: UDP {}", self.tunnel_listen),
            format!("HTTP: TCP {}", self.http_listen),
            format!("HTTPS: TCP {}", self.https_listen),
            format!("HTTP/3: {http3}"),
        ]
    }

    /// With HTTP/3 on: the HTTP/3 and tunnel UDP bindings must not overlap
    /// (see [`addr_overlap`]).
    fn check_udp_ports(&self) -> Result<(), String> {
        if !self.http3.enabled || !self.role.runs_edge() {
            return Ok(());
        }
        let default = match self.http3.listen {
            Some(_) => "",
            None => " ([http3] listen defaults to the https_listen addresses)",
        };
        for &h3 in self.http3_listen().addrs() {
            for &tunnel in self.tunnel_listen.addrs() {
                if addr_overlap(h3, tunnel) {
                    return Err(format!(
                        "[http3] listen {h3} and tunnel_listen {tunnel} share UDP port \
                         {}{default}: give each its own address (tunnels on this edge's unicast \
                         address, HTTP/3 on the visitors' address)",
                        h3.port()
                    ));
                }
            }
        }
        Ok(())
    }

    /// The TCP listeners that run in this role: HTTP and HTTPS on an edge,
    /// the API's TCP addresses wherever `[api] listen` is set.
    fn tcp_listeners(&self) -> Vec<Bind> {
        let mut binds = Vec::new();
        let mut add = |what, listen: &Listen| {
            binds.extend(listen.addrs().iter().map(|&addr| Bind {
                what,
                addr,
                udp: false,
            }));
        };
        if self.role.runs_edge() {
            add("http_listen", &self.http_listen);
            add("https_listen", &self.https_listen);
        }
        if let Some(listen) = &self.api.listen {
            add("[api] listen", listen);
        }
        binds
    }

    /// No two TCP listeners that run may take a port on one address (see
    /// [`addr_overlap`]): `http_listen`, `https_listen` and `[api] listen`.
    /// The tunnel listener is UDP and not part of it.
    fn check_tcp_ports(&self) -> Result<(), String> {
        let binds = self.tcp_listeners();
        for (i, a) in binds.iter().enumerate() {
            for b in &binds[i + 1..] {
                if addr_overlap(a.addr, b.addr) {
                    return Err(format!(
                        "{} {} and {} {} share TCP port {}: give each its own address or port",
                        a.what,
                        a.addr,
                        b.what,
                        b.addr,
                        a.addr.port()
                    ));
                }
            }
        }
        Ok(())
    }

    /// Every address this node binds, for `mycel check`. `tunnels`: the
    /// tunnel listener runs (it needs the CAs and a server certificate,
    /// which are in the state), else `tunnel_listen` is left out.
    pub fn binds(&self, tunnels: bool) -> Vec<Bind> {
        let mut binds = self.tcp_listeners();
        if self.role.runs_edge() {
            let mut udp = |what, listen: &Listen| {
                binds.extend(listen.addrs().iter().map(|&addr| Bind {
                    what,
                    addr,
                    udp: true,
                }));
            };
            if tunnels {
                udp("tunnel_listen", &self.tunnel_listen);
            }
            if self.http3.enabled {
                udp("[http3] listen", self.http3_listen());
            }
        }
        binds
    }

    /// The access rules' country conditions need the GeoIP database: a
    /// warning when it is missing. `with_countries`: whether any site's
    /// rules have a country condition, `None` when `mycel check` cannot
    /// tell (an edge that has not synced yet). Not for a node without an
    /// edge.
    pub fn geoip_warning(&self, with_countries: Option<bool>) -> Option<String> {
        let path = self.access.geoip(&self.state_dir);
        if !self.role.runs_edge() || with_countries == Some(false) || path.exists() {
            return None;
        }
        Some(match with_countries {
            Some(_) => format!(
                "country rules never match without a GeoIP database ({} is missing)",
                path.display()
            ),
            None => format!(
                "no GeoIP database ({} is missing): access rules with countries never match",
                path.display()
            ),
        })
    }

    /// Rules serde cannot express.
    pub fn check(&self) -> Result<(), String> {
        match (self.role, &self.sync) {
            (Role::Edge, None) => {
                return Err("role = \"edge\" needs a [sync] section with the API's URL".into());
            }
            (Role::Edge, Some(sync)) => {
                if !sync.api.starts_with("https://") {
                    return Err(format!(
                        "[sync] api = \"{}\": edges sync over https:// only",
                        sync.api
                    ));
                }
                let local = [
                    (
                        self.acme.is_some(),
                        "[acme] (certificates come from the API node)",
                    ),
                    (self.store.url.is_some(), "[store] (an edge has no store)"),
                    (
                        self.api.listen.is_some(),
                        "[api] listen (an edge has no API)",
                    ),
                ];
                if let Some((_, what)) = local.iter().find(|(set, _)| *set) {
                    return Err(format!("role = \"edge\" does not take {what}"));
                }
            }
            (_, Some(_)) => return Err("[sync] is only for role = \"edge\"".into()),
            (_, None) => {}
        }
        check_operator(&self.operator)?;
        if let Some(url) = &self.help_url {
            check_help_url(url)?;
        }
        self.public.check()?;
        for (key, value) in [
            ("public_endpoint", &self.tunnel.public_endpoint),
            ("advertise", &self.tunnel.advertise),
        ] {
            if let Some(value) = value {
                mycel_tunnel::token::check_endpoint(value)
                    .map_err(|err| format!("[tunnel] {key}: {err}"))?;
            }
        }
        if let Some(mesh) = &self.mesh {
            mesh.check()?;
        }
        if let Some(relay) = &self.relay {
            relay.check()?;
        }
        if self.role == Role::Api && self.tunnel.advertise.is_some() {
            return Err("[tunnel] advertise is for edges; role = \"api\" has none".into());
        }
        let api = &self.api;
        if api.tls_cert.is_some() != api.tls_key.is_some() {
            return Err("[api] needs both tls_cert and tls_key, or neither".into());
        }
        if let Some(acme) = &self.acme {
            let url = acme.directory_url();
            if !url.starts_with("https://") {
                return Err(format!(
                    "[acme] directory = \"{}\": use letsencrypt, letsencrypt-staging or an https:// URL",
                    acme.directory
                ));
            }
            if let Some(dns01) = &acme.dns01 {
                dns01.check()?;
            }
            if acme.zone_certs && acme.dns01.is_none() {
                return Err(
                    "[acme] zone_certs = true needs [acme.dns01]: zone certificates go over DNS-01"
                        .into(),
                );
            }
        }
        if self.pages.keep_versions > crate::store::MAX_KEEP_VERSIONS {
            return Err(format!(
                "[pages] keep_versions = {}: at most {}",
                self.pages.keep_versions,
                crate::store::MAX_KEEP_VERSIONS
            ));
        }
        if self.pages.uncommitted_ttl.0 == 0 {
            return Err("[pages] uncommitted_ttl must be positive".into());
        }
        if self.access.limiter_max_keys == 0 {
            return Err("[access] limiter_max_keys must be positive".into());
        }
        if self.websockets.idle_timeout.0 == 0 {
            return Err("[websockets] idle_timeout must be positive".into());
        }
        if self.websockets.max_per_site == 0 {
            return Err("[websockets] max_per_site must be positive".into());
        }
        self.check_udp_ports()?;
        self.check_tcp_ports()?;
        if let Some(listen) = &api.listen
            && api.tls().is_none()
            && let Some(addr) = listen.addrs().iter().find(|a| !a.ip().is_loopback())
        {
            return Err(format!(
                "[api] listen = \"{addr}\" is not a loopback address: set tls_cert and tls_key, \
                 or listen on 127.0.0.1 / [::1]"
            ));
        }
        Ok(())
    }

    pub fn response_timeout(&self) -> Duration {
        Duration::from_secs(self.response_timeout)
    }

    /// What is allowed but probably not meant; `mycel check` and the edge
    /// at start show each line.
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        let relay_cap = crate::relay::MAX_RELAYED_RESPONSE_TIMEOUT;
        if self.relay.is_some() && self.role.runs_edge() && self.response_timeout() > relay_cap {
            warnings.push(format!(
                "response_timeout = {} s, but a peer edge cuts the response timeout of a relayed \
                 request to {} s: relayed requests time out sooner",
                self.response_timeout,
                relay_cap.as_secs()
            ));
        }
        if self.role == Role::Edge {
            for (set, section) in [
                (self.owners != OwnersConfig::default(), "[owners]"),
                (self.public != PublicConfig::default(), "[public]"),
            ] {
                if set {
                    warnings.push(format!(
                        "{section} is read by the API: role = \"edge\" ignores it (set it on the \
                         API node)"
                    ));
                }
            }
        }
        warnings
    }

    pub fn state(&self) -> State {
        State::new(&self.state_dir)
    }

    pub fn socket_path(&self) -> PathBuf {
        self.api
            .socket
            .clone()
            .unwrap_or_else(|| self.state().socket_path())
    }

    /// The store URL: `MYCEL_STORE_URL`, `[store] url`, or `None` for
    /// SQLite in the state directory.
    pub fn store_url(&self) -> Option<String> {
        std::env::var(STORE_URL_ENV)
            .ok()
            .filter(|url| !url.is_empty())
            .or_else(|| self.store.url.clone())
    }

    /// Opens (and migrates) the store and sets its Pages blobs.
    pub async fn open_store(&self) -> Result<Store, StoreError> {
        let store = match self.store_url() {
            Some(url) => Store::open(&url).await?,
            None => Store::open_sqlite(&self.state_dir.join(SQLITE_FILE)).await?,
        };
        let blobs =
            crate::blobs::Blobs::open(self.pages.dir(&self.state_dir)).map_err(|source| {
                crate::state::StateError::Io {
                    path: self.pages.dir(&self.state_dir),
                    source,
                }
            })?;
        store.set_blobs(blobs);
        Ok(store)
    }
}

/// One address a node binds, named by its setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    /// The setting it comes from (`http_listen`, `[api] listen`, …).
    pub what: &'static str,
    pub addr: SocketAddr,
    /// UDP, else TCP.
    pub udp: bool,
}

impl Bind {
    /// `[::]` or `0.0.0.0`: every address of the host.
    pub fn is_wildcard(&self) -> bool {
        self.addr.ip().is_unspecified()
    }

    /// Tries to bind the address (port 0, so nothing in use gets in the
    /// way) and drops the socket: an address the host does not have is
    /// refused.
    pub fn probe(&self) -> Result<(), String> {
        let any_port = SocketAddr::new(self.addr.ip(), 0);
        let bound = match self.udp {
            true => std::net::UdpSocket::bind(any_port).map(drop),
            false => std::net::TcpListener::bind(any_port).map(drop),
        };
        bound.map_err(|err| match err.kind() {
            std::io::ErrorKind::AddrNotAvailable => format!(
                "{} {}: address {} is not on this host",
                self.what,
                self.addr,
                self.addr.ip()
            ),
            _ => format!("{} {}: cannot bind: {err}", self.what, self.addr),
        })
    }
}

/// Whether two sockets (both TCP or both UDP) on these addresses clash: the
/// same port (not 0) and the same address (IPv4-mapped is IPv4), or `[::]`
/// against anything (dual-stack on Linux), or `0.0.0.0` against IPv4.
fn addr_overlap(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() != b.port() || a.port() == 0 {
        return false;
    }
    let (a, b) = (a.ip().to_canonical(), b.ip().to_canonical());
    let any_v6 = |ip: IpAddr| ip.is_ipv6() && ip.is_unspecified();
    let any_v4 = |ip: IpAddr| ip.is_ipv4() && ip.is_unspecified();
    a == b || any_v6(a) || any_v6(b) || (any_v4(a) && b.is_ipv4()) || (any_v4(b) && a.is_ipv4())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(extra: &str) -> Result<(), String> {
        let config: Config =
            toml::from_str(&format!("pop = \"t\"\nstate_dir = \"/x\"\n{extra}")).unwrap();
        config.check()
    }

    #[test]
    fn api_tls_rules() {
        assert!(parse("").is_ok());
        assert!(parse("[api]\nlisten = \"127.0.0.1:7070\"").is_ok());
        assert!(parse("[api]\nlisten = \"[::1]:7070\"").is_ok());
        assert!(parse("[api]\nlisten = \"0.0.0.0:7070\"").is_err());
        assert!(
            parse("[api]\nlisten = \"0.0.0.0:7070\"\ntls_cert = \"c\"\ntls_key = \"k\"").is_ok()
        );
        assert!(parse("[api]\ntls_cert = \"c\"").is_err());
    }

    #[test]
    fn operator_and_help_url() {
        let config = |extra: &str| -> Result<Config, String> {
            let config: Config =
                toml::from_str(&format!("pop = \"t\"\nstate_dir = \"/x\"\n{extra}"))
                    .map_err(|err| err.to_string())?;
            config.check()?;
            Ok(config)
        };
        let default = config("").unwrap();
        assert_eq!(
            (default.operator.as_str(), default.help_url),
            ("Mycel", None)
        );
        assert_eq!(Config::for_state_dir("/x").operator, "Mycel");
        let set =
            config("operator = \"Example Hosting\"\nhelp_url = \"https://help.example.com/edge\"")
                .unwrap();
        assert_eq!(set.operator, "Example Hosting");
        assert_eq!(
            set.help_url.as_deref(),
            Some("https://help.example.com/edge")
        );
        assert!(config(&format!("operator = \"{}\"", "é".repeat(64))).is_ok());
        assert!(config("help_url = \"http://192.0.2.1:8080/\"").is_ok());
        for bad in [
            "operator = \"\"",
            "operator = \"  \"",
            "operator = \"a\\tb\"",
            "operator = \"a\\nb\"",
            &format!("operator = \"{}\"", "x".repeat(65)),
            "help_url = \"\"",
            "help_url = \"help.example.com\"",
            "help_url = \"/help\"",
            "help_url = \"ftp://help.example.com/\"",
            "help_url = \"mailto:help@example.com\"",
            "help_url = \"https://\"",
        ] {
            assert!(config(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn owners_and_public_sections() {
        let config = |extra: &str| -> Result<Config, String> {
            let config: Config =
                toml::from_str(&format!("pop = \"t\"\nstate_dir = \"/x\"\n{extra}"))
                    .map_err(|err| err.to_string())?;
            config.check()?;
            Ok(config)
        };
        let default = config("").unwrap();
        assert_eq!(default.owners, OwnersConfig::default());
        assert_eq!(default.public, PublicConfig::default());
        assert_eq!(default.public.target_zone(), None);
        let set = config(
            "[owners]\nmax_sites = 10\nmax_tunnels = 0\n[public]\nipv4 = [\"192.0.2.1\"]\nipv6 = \
             [\"2001:db8::1\", \"2001:db8::2\"]\ntarget_zone = \"Edge.Example.NET.\"",
        )
        .unwrap();
        assert_eq!(
            set.owners,
            OwnersConfig {
                max_sites: Some(10),
                max_tunnels: Some(0),
            }
        );
        assert_eq!(set.public.ipv4, [Ipv4Addr::new(192, 0, 2, 1)]);
        assert_eq!(set.public.ipv6.len(), 2);
        assert_eq!(
            set.public.target_zone().as_deref(),
            Some("edge.example.net")
        );
        assert!(set.warnings().is_empty());
        for bad in [
            "[owners]\nmax_sites = -1",
            "[owners]\nmax_zones = 1",
            "[public]\nipv4 = [\"2001:db8::1\"]",
            "[public]\nipv4 = [\"0.0.0.0\"]",
            "[public]\nipv4 = [\"255.255.255.255\"]",
            "[public]\nipv6 = [\"::\"]",
            "[public]\nipv6 = [\"ff02::1\"]",
            "[public]\ntarget_zone = \"net\"",
            "[public]\ntarget_zone = \"bad name.example.net\"",
            "[public]\ntarget_zone = \"\"",
            "[public]\naddress = \"192.0.2.1\"",
        ] {
            assert!(config(bad).is_err(), "{bad}");
        }
        // A remote edge takes the sections but says it ignores them.
        let edge: Config = toml::from_str(
            "pop = \"t\"\nstate_dir = \"/x\"\nrole = \"edge\"\n[sync]\napi = \
             \"https://api.example.net:7443\"\n[owners]\nmax_sites = 1\n[public]\ntarget_zone = \
             \"edge.example.net\"",
        )
        .unwrap();
        assert!(edge.check().is_ok());
        let warnings = edge.warnings();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].starts_with("[owners]") && warnings[1].starts_with("[public]"));
    }

    #[test]
    fn access_section() {
        let parse = |extra: &str| -> Result<Config, String> {
            let config: Config =
                toml::from_str(&format!("pop = \"t\"\nstate_dir = \"/x\"\n{extra}"))
                    .map_err(|err| err.to_string())?;
            config.check()?;
            Ok(config)
        };
        let config = parse("").unwrap();
        assert_eq!(
            config.access.geoip(&config.state_dir),
            Path::new("/x/geoip/country.mmdb")
        );
        assert_eq!(config.access.limiter_max_keys, 100_000);
        let config =
            parse("[access]\ngeoip = \"/srv/dbip.mmdb\"\nlimiter_max_keys = 5000").unwrap();
        assert_eq!(
            config.access.geoip(&config.state_dir),
            Path::new("/srv/dbip.mmdb")
        );
        assert_eq!(config.access.limiter_max_keys, 5000);
        assert!(parse("[access]\nlimiter_max_keys = 0").is_err());
        assert!(parse("[access]\ngeo = \"a\"").is_err());
    }

    #[test]
    fn mesh_section() {
        let config = |extra: &str| -> Config {
            toml::from_str(&format!("pop = \"t\"\nstate_dir = \"/x\"\n{extra}")).unwrap()
        };
        assert!(config("").mesh.is_none());
        let full = config(
            "[mesh]\nendpoint_v6 = \"2001:db8::7\"\nendpoint_v4 = \"192.0.2.7\"\nsocket = \
             \"/run/x/a.sock\"",
        );
        assert!(full.check().is_ok());
        let mesh = full.mesh.unwrap();
        assert_eq!(mesh.endpoint_v6, Some("2001:db8::7".parse().unwrap()));
        assert_eq!(mesh.endpoint_v4, Some("192.0.2.7".parse().unwrap()));
        assert_eq!(mesh.socket, Path::new("/run/x/a.sock"));
        let minimal = config("[mesh]");
        assert!(minimal.check().is_ok());
        let mesh = minimal.mesh.unwrap();
        assert_eq!(mesh.socket, Path::new("/run/anasto/anasto.sock"));
        assert!(mesh.endpoint_v6.is_none() && mesh.endpoint_v4.is_none());
        for bad in [
            "endpoint_v6 = \"::\"",
            "endpoint_v6 = \"fe80::1\"",
            "endpoint_v6 = \"::1\"",
            "endpoint_v4 = \"0.0.0.0\"",
            "endpoint_v4 = \"127.0.0.1\"",
        ] {
            let text = format!("[mesh]\n{bad}");
            assert!(config(&text).check().is_err(), "{bad}");
        }
        // The key, the port and an endpoint with a port are anasto's: refused here.
        for bad in [
            "[mesh]\nendpoint = \"2001:db8::7\"",
            "[mesh]\npublic_key_file = \"k.pub\"",
            "[mesh]\nport = 9535",
            "[mesh]\nendpoint_v6 = \"[2001:db8::7]:9535\"",
        ] {
            assert!(
                toml::from_str::<Config>(&format!("pop = \"t\"\nstate_dir = \"/x\"\n{bad}"))
                    .is_err()
            );
        }
    }

    #[test]
    fn relay_section() {
        let config = |extra: &str| {
            toml::from_str::<Config>(&format!("pop = \"t\"\nstate_dir = \"/x\"\n{extra}"))
        };
        assert!(config("").unwrap().relay.is_none());
        let minimal = config("[relay]").unwrap();
        assert!(minimal.check().is_ok());
        let relay = minimal.relay.unwrap();
        assert_eq!(relay.interface, "mycel-mesh");
        assert_eq!(relay.port, 9536);
        assert!(relay.listen.is_none() && relay.peer_addrs.is_empty());
        let full = config("[relay]\ninterface = \"wg0\"\nport = 9600").unwrap();
        assert!(full.check().is_ok());
        let relay = full.relay.unwrap();
        assert_eq!((relay.interface.as_str(), relay.port), ("wg0", 9600));

        for bad in [
            "port = 0",
            "interface = \"\"",
            "interface = \"../x\"",
            "interface = \"..\"",
        ] {
            let parsed = config(&format!("[relay]\n{bad}")).unwrap();
            assert!(parsed.check().is_err(), "{bad}");
        }
        // Unknown keys and the test-only fields are refused.
        for bad in [
            "[relay]\naddress = \"fe80::1\"",
            "[relay]\nlisten = \"127.0.0.1:9536\"",
            "[relay]\npeer_addrs = { pop-1 = \"127.0.0.1:9536\" }",
            "[relay.peer_addrs]\npop-1 = \"127.0.0.1:9536\"",
        ] {
            assert!(config(bad).is_err(), "{bad}");
        }

        // Relayed requests wait at most 600 s on the holder: a longer
        // response_timeout is allowed, with a warning.
        assert!(config("[relay]").unwrap().warnings().is_empty());
        assert!(
            config("response_timeout = 600\n[relay]")
                .unwrap()
                .warnings()
                .is_empty()
        );
        let long = config("response_timeout = 601\n[relay]").unwrap();
        assert!(long.check().is_ok());
        assert_eq!(long.warnings().len(), 1);
        assert!(long.warnings()[0].contains("600 s"));
        assert!(
            config("response_timeout = 601")
                .unwrap()
                .warnings()
                .is_empty()
        );
    }

    #[test]
    fn cache_section() {
        let config: Config = toml::from_str(
            "pop = \"t\"\nstate_dir = \"/x\"\n[cache]\nmax_disk = \"5G\"\nmax_ram = 1048576",
        )
        .unwrap();
        assert!(config.cache.enabled);
        assert_eq!(config.cache.max_disk, ByteSize(5 << 30));
        assert_eq!(config.cache.max_ram, ByteSize(1 << 20));
        assert_eq!(config.cache.max_object, ByteSize(1 << 30));
        assert_eq!(config.cache.dir(Path::new("/x")), Path::new("/x/cache"));
        assert_eq!("512k".parse::<ByteSize>(), Ok(ByteSize(512 << 10)));
        assert!("ten".parse::<ByteSize>().is_err());
        assert!("99999999999T".parse::<ByteSize>().is_err());
        assert!(
            toml::from_str::<Config>("pop = \"t\"\nstate_dir = \"/x\"\n[cache]\nsize = 1").is_err()
        );
    }

    #[test]
    fn pages_section() {
        let config: Config = toml::from_str("pop = \"t\"\nstate_dir = \"/x\"").unwrap();
        assert_eq!(config.pages.keep_versions, 20);
        assert_eq!(config.pages.uncommitted_ttl, Seconds(86_400));
        assert_eq!(config.pages.max_stored_per_owner, ByteSize(1 << 30));

        let config: Config = toml::from_str(
            "pop = \"t\"\nstate_dir = \"/x\"\n[pages]\nkeep_versions = 5\nuncommitted_ttl = \
             \"30m\"\nmax_stored_per_owner = \"10G\"",
        )
        .unwrap();
        assert_eq!(config.pages.keep_versions, 5);
        assert_eq!(config.pages.uncommitted_ttl, Seconds(1800));
        assert_eq!(config.pages.max_stored_per_owner, ByteSize(10 << 30));
        assert!(parse("[pages]\nkeep_versions = 0").is_ok());
        assert!(parse("[pages]\nkeep_versions = 100").is_ok());
        assert!(parse("[pages]\nkeep_versions = 101").is_err());
        assert!(parse("[pages]\nuncommitted_ttl = 3600").is_ok());
        assert!(parse("[pages]\nuncommitted_ttl = \"0h\"").is_err());

        assert_eq!("90s".parse::<Seconds>(), Ok(Seconds(90)));
        assert_eq!("7d".parse::<Seconds>(), Ok(Seconds(7 * 86_400)));
        assert_eq!("45".parse::<Seconds>(), Ok(Seconds(45)));
        for bad in ["1w", "h", "-1h", "1.5h", "99999999999999999999d"] {
            assert!(bad.parse::<Seconds>().is_err(), "{bad}");
        }
        assert!(
            toml::from_str::<Config>(
                "pop = \"t\"\nstate_dir = \"/x\"\n[pages]\nuncommitted_ttl = \"soon\""
            )
            .is_err()
        );
    }

    #[test]
    fn websockets_section() {
        let config = load("").unwrap();
        assert_eq!(config.websockets.idle_timeout, Seconds(600));
        assert_eq!(config.websockets.max_per_site, 1000);
        let config = load("[websockets]\nidle_timeout = \"2m\"\nmax_per_site = 5").unwrap();
        assert_eq!(config.websockets.idle_timeout, Seconds(120));
        assert_eq!(config.websockets.max_per_site, 5);
        assert!(load("[websockets]\nidle_timeout = 30").is_ok());
        assert!(load("[websockets]\nidle_timeout = \"0s\"").is_err());
        assert!(load("[websockets]\nmax_per_site = 0").is_err());
        assert!(load("[websockets]\nidle = 30").is_err());
    }

    #[test]
    fn roles() {
        let sync = "[sync]\napi = \"https://api.test:7443\"";
        assert!(parse("role = \"api\"").is_ok());
        assert!(parse("role = \"edge\"").is_err());
        assert!(parse(&format!("role = \"edge\"\n{sync}")).is_ok());
        assert!(parse(&format!("role = \"all\"\n{sync}")).is_err());
        assert!(parse("role = \"edge\"\n[sync]\napi = \"http://api.test\"").is_err());
        assert!(parse(&format!("role = \"edge\"\n{sync}\n[acme]")).is_err());
        assert!(
            parse(&format!(
                "role = \"edge\"\n[store]\nurl = \"sqlite:x\"\n{sync}"
            ))
            .is_err()
        );
    }

    #[test]
    fn tunnel_section() {
        assert!(parse("[tunnel]\npublic_endpoint = \"tunnel.example.com:443\"").is_ok());
        assert!(parse("[tunnel]\nadvertise = \"[2001:db8::1]:443\"").is_ok());
        // A name with A and AAAA: agents take the address they can reach.
        assert!(parse("[tunnel]\nadvertise = \"pop-c.tunnel.example.net:443\"").is_ok());
        assert!(parse("[tunnel]\npublic_endpoint = \"tunnel.example.com\"").is_err());
        assert!(parse("[tunnel]\nadvertise = \"192.0.2.1:0\"").is_err());
        assert!(parse("role = \"api\"\n[tunnel]\nadvertise = \"192.0.2.1:443\"").is_err());
        assert!(
            toml::from_str::<Config>(
                "pop = \"t\"\nstate_dir = \"/x\"\n[tunnel]\nendpoint = \"a:1\""
            )
            .is_err()
        );
    }

    fn load(extra: &str) -> Result<Config, String> {
        let config: Config = toml::from_str(&format!("pop = \"t\"\nstate_dir = \"/x\"\n{extra}"))
            .map_err(|err| err.to_string())?;
        config.check()?;
        Ok(config)
    }

    fn addrs(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    #[test]
    fn listeners_take_one_address_or_a_list() {
        let config = load("").unwrap();
        assert_eq!(config.tunnel_listen.addrs(), addrs(&["[::]:443"]));
        assert_eq!(config.http_listen.addrs(), addrs(&["[::]:80"]));
        assert_eq!(config.https_listen.addrs(), addrs(&["[::]:443"]));
        assert!(!config.http3.enabled);
        assert_eq!(config.http3_listen().addrs(), addrs(&["[::]:443"]));
        assert_eq!(config.http3.max_age, Seconds(86_400));

        for key in ["tunnel_listen", "http_listen", "https_listen"] {
            let config = load(&format!("{key} = \"192.0.2.1:8443\"")).unwrap();
            let listen = match key {
                "tunnel_listen" => &config.tunnel_listen,
                "http_listen" => &config.http_listen,
                _ => &config.https_listen,
            };
            assert_eq!(listen.addrs(), addrs(&["192.0.2.1:8443"]), "{key}");

            let config = load(&format!(
                "{key} = [\"192.0.2.1:8443\", \"[2001:db8::1]:8443\"]"
            ))
            .unwrap();
            let listen = match key {
                "tunnel_listen" => &config.tunnel_listen,
                "http_listen" => &config.http_listen,
                _ => &config.https_listen,
            };
            assert_eq!(
                listen.addrs(),
                addrs(&["192.0.2.1:8443", "[2001:db8::1]:8443"]),
                "{key}"
            );
            assert_eq!(listen.first(), "192.0.2.1:8443".parse().unwrap());
            assert_eq!(listen.to_string(), "192.0.2.1:8443, [2001:db8::1]:8443");

            let err = load(&format!("{key} = []")).unwrap_err();
            assert!(err.contains("at least one address"), "{key}: {err}");
            let err = load(&format!("{key} = \"192.0.2.1\"")).unwrap_err();
            assert!(err.contains("bad address"), "{key}: {err}");
            assert!(
                load(&format!("{key} = [\"192.0.2.1:1\", 2]")).is_err(),
                "{key}"
            );
            assert!(load(&format!("{key} = 443")).is_err(), "{key}");
        }

        // [http3]: listen defaults to the HTTPS addresses.
        let config = load(
            "tunnel_listen = \"192.0.2.7:443\"\nhttps_listen = [\"192.0.2.1:443\", \
             \"[2001:db8::1]:443\"]\n[http3]\nenabled = true",
        )
        .unwrap();
        assert!(config.http3.enabled);
        assert_eq!(
            config.http3_listen().addrs(),
            addrs(&["192.0.2.1:443", "[2001:db8::1]:443"])
        );
        let config =
            load("[http3]\nlisten = [\"192.0.2.9:443\", \"[2001:db8::9]:443\"]\nmax_age = \"1h\"")
                .unwrap();
        assert!(!config.http3.enabled);
        assert_eq!(
            config.http3_listen().addrs(),
            addrs(&["192.0.2.9:443", "[2001:db8::9]:443"])
        );
        assert_eq!(config.http3.max_age, Seconds(3600));
        assert!(load("[http3]\nlisten = \"192.0.2.9:443\"\nmax_age = 60").is_ok());
        assert!(load("[http3]\nlisten = []").is_err());
        assert!(load("[http3]\nport = 443").is_err());
        assert!(load("[http3]\nenabled = \"yes\"").is_err());
    }

    #[test]
    fn http3_and_tunnels_need_their_own_udp_ports() {
        let both = |h3: &str, tunnel: &str| {
            load(&format!(
                "tunnel_listen = {tunnel}\n[http3]\nenabled = true\nlisten = {h3}"
            ))
        };
        // The defaults collide: turning HTTP/3 on needs addresses.
        let err = load("[http3]\nenabled = true").unwrap_err();
        assert!(err.contains("[::]:443"), "{err}");
        assert!(err.contains("share UDP port 443"), "{err}");
        assert!(err.contains("defaults to the https_listen"), "{err}");
        assert!(err.contains("its own address"), "{err}");

        for (h3, tunnel) in [
            ("\"192.0.2.1:443\"", "\"192.0.2.1:443\""),
            (
                "\"[2001:db8::1]:443\"",
                "[\"192.0.2.2:443\", \"[2001:db8::1]:443\"]",
            ),
            ("\"[::ffff:192.0.2.1]:443\"", "\"192.0.2.1:443\""),
            ("\"[::]:443\"", "\"192.0.2.1:443\""),
            ("\"192.0.2.1:443\"", "\"[::]:443\""),
            ("\"[2001:db8::1]:443\"", "\"[::]:443\""),
            ("\"0.0.0.0:443\"", "\"192.0.2.1:443\""),
            ("\"[::ffff:192.0.2.1]:443\"", "\"0.0.0.0:443\""),
            ("\"0.0.0.0:443\"", "\"0.0.0.0:443\""),
        ] {
            let err = both(h3, tunnel).unwrap_err();
            assert!(err.contains("share UDP port 443"), "{h3} / {tunnel}: {err}");
            assert!(!err.contains("defaults to"), "{err}");
        }
        for (h3, tunnel, why) in [
            ("\"192.0.2.1:443\"", "\"192.0.2.2:443\"", "other address"),
            (
                "\"0.0.0.0:443\"",
                "\"[2001:db8::1]:443\"",
                "0.0.0.0 is IPv4 only",
            ),
            (
                "\"[2001:db8::1]:443\"",
                "\"0.0.0.0:443\"",
                "0.0.0.0 is IPv4 only",
            ),
            ("\"[::]:443\"", "\"[::]:8443\"", "other port"),
            (
                "\"127.0.0.1:0\"",
                "\"127.0.0.1:0\"",
                "port 0 picks a free one",
            ),
            (
                "[\"[2001:db8:3::1]:443\", \"198.51.100.1:443\"]",
                "[\"[2001:db8::7]:443\", \"192.0.2.7:443\"]",
                "anycast HTTP/3, unicast tunnels",
            ),
        ] {
            assert!(both(h3, tunnel).is_ok(), "{why}");
        }
        // Off, or an API node without edge listeners: nothing to collide. A remote edge has
        // them and is refused.
        assert!(load("[http3]\nenabled = false").is_ok());
        assert!(load("role = \"api\"\n[http3]\nenabled = true").is_ok());
        assert!(
            load(
                "role = \"edge\"\n[sync]\napi = \"https://api.test:7443\"\n[http3]\nenabled = true"
            )
            .is_err()
        );
    }

    #[test]
    fn listener_summary() {
        let config = load(
            "tunnel_listen = [\"192.0.2.7:443\", \"[2001:db8::7]:443\"]\nhttps_listen = \
             \"192.0.2.1:443\"\n[http3]\nenabled = true",
        )
        .unwrap();
        assert_eq!(
            config.listener_summary(),
            [
                "tunnels: UDP 192.0.2.7:443, [2001:db8::7]:443",
                "HTTP: TCP [::]:80",
                "HTTPS: TCP 192.0.2.1:443",
                "HTTP/3: on, UDP 192.0.2.1:443",
            ]
        );
        assert_eq!(load("").unwrap().listener_summary()[3], "HTTP/3: off");
        assert!(
            load("role = \"api\"")
                .unwrap()
                .listener_summary()
                .is_empty()
        );
    }

    #[test]
    fn acme_directory() {
        assert!(parse("[acme]").is_ok());
        assert!(parse("[acme]\ndirectory = \"letsencrypt-staging\"").is_ok());
        assert!(parse("[acme]\ndirectory = \"https://localhost:14000/dir\"").is_ok());
        assert!(parse("[acme]\ndirectory = \"http://insecure/dir\"").is_err());
        let config: Config = toml::from_str("pop = \"t\"\nstate_dir = \"/x\"\n[acme]").unwrap();
        let acme = config.acme.unwrap();
        assert_eq!(
            acme.directory_url(),
            "https://acme-v02.api.letsencrypt.org/directory"
        );
        assert_eq!(acme.renew_before().as_secs(), 30 * 86_400);
        assert!(acme.dns01.is_none());
        assert!(!acme.zone_certs);
    }

    #[test]
    fn acme_zone_certs() {
        let dns01 = "[acme.dns01]\nserver = \"ns1.example.net:53\"\nzone = \
                     \"acme.example.net\"\ntsig_key = \"mycel-acme\"\ntsig_secret_file = \
                     \"/etc/mycel/tsig.key\"";
        let on = format!("[acme]\nzone_certs = true\n{dns01}");
        assert!(parse(&on).is_ok());
        let config: Config =
            toml::from_str(&format!("pop = \"t\"\nstate_dir = \"/x\"\n{on}")).unwrap();
        assert!(config.acme.unwrap().zone_certs);
        assert!(parse(&format!("[acme]\nzone_certs = false\n{dns01}")).is_ok());
        assert!(parse("[acme]\nzone_certs = false").is_ok());
        let err = parse("[acme]\nzone_certs = true").unwrap_err();
        assert!(err.contains("needs [acme.dns01]"), "{err}");
        assert!(
            toml::from_str::<Config>(
                "pop = \"t\"\nstate_dir = \"/x\"\n[acme]\nzone_certs = \"yes\""
            )
            .is_err()
        );
    }

    #[test]
    fn acme_dns01() {
        let base = "[acme.dns01]\nserver = \"ns1.example.net:53\"\nzone = \
                    \"Acme.Example.NET.\"\ntsig_key = \"mycel-acme\"\ntsig_secret_file = \
                    \"/etc/mycel/tsig.key\"";
        assert!(parse(base).is_ok());
        let config: Config =
            toml::from_str(&format!("pop = \"t\"\nstate_dir = \"/x\"\n{base}")).unwrap();
        let dns01 = config.acme.unwrap().dns01.unwrap();
        assert_eq!(dns01.zone(), "acme.example.net");
        assert_eq!(
            dns01.algorithm(),
            Ok(crate::dns::tsig::Algorithm::HmacSha256)
        );
        assert_eq!(dns01.propagation_timeout().as_secs(), 120);
        assert!(dns01.nameservers.is_empty() && dns01.resolver.is_none());

        assert!(parse(&format!("{base}\ntsig_algorithm = \"hmac-sha512\"")).is_ok());
        assert!(parse(&format!("{base}\ntsig_algorithm = \"hmac-md5\"")).is_err());
        assert!(parse(&format!("{base}\nresolver = \"[2001:db8::53]:53\"")).is_ok());
        assert!(parse(&format!("{base}\nresolver = \"192.0.2.53\"")).is_err());
        assert!(parse(&format!("{base}\nnameservers = [\"192.0.2.1:53\", \"x\"]")).is_err());
        assert!(parse(&base.replace("ns1.example.net:53", "ns1.example.net")).is_err());
        assert!(parse(&base.replace("Acme.Example.NET.", "net")).is_err());
        assert!(parse(&base.replace("Acme.Example.NET.", "a b.example")).is_err());
        for broken in [
            base.replace("tsig_key = \"mycel-acme\"\n", ""),
            format!("{base}\ntsig_secret = \"abc\""),
        ] {
            assert!(
                toml::from_str::<Config>(&format!("pop = \"t\"\nstate_dir = \"/x\"\n{broken}"))
                    .is_err(),
                "{broken}"
            );
        }
    }

    #[test]
    fn origins_section() {
        let config: Config = toml::from_str("pop = \"t\"\nstate_dir = \"/x\"").unwrap();
        assert!(config.origins.allow_private);
        assert!(config.origins.deny.is_empty());

        let config: Config = toml::from_str(
            "pop = \"t\"\nstate_dir = \"/x\"\n[origins]\nallow_private = false\ndeny = \
             [\"10.0.0.0/8\", \"2001:db8::/32\", \"192.0.2.7\"]",
        )
        .unwrap();
        assert!(!config.origins.allow_private);
        let deny: Vec<String> = config.origins.deny.iter().map(|c| c.to_string()).collect();
        assert_eq!(deny, ["10.0.0.0/8", "2001:db8::/32", "192.0.2.7/32"]);
        assert!(parse("[origins]\ndeny = []").is_ok());

        for broken in [
            "[origins]\nallow = true",
            "[origins]\ndeny = [\"10.0.0.1/8\"]",
            "[origins]\ndeny = [\"10.0.0.0/33\"]",
            "[origins]\ndeny = [\"10.0.0.0/\"]",
            "[origins]\ndeny = [\"example.com/8\"]",
            "[origins]\ndeny = [\"fc00::/129\"]",
            "[origins]\ndeny = \"10.0.0.0/8\"",
            "[origins]\nallow_private = \"no\"",
        ] {
            assert!(
                toml::from_str::<Config>(&format!("pop = \"t\"\nstate_dir = \"/x\"\n{broken}"))
                    .is_err(),
                "{broken}"
            );
        }
    }

    #[test]
    fn cidr() {
        let net = |s: &str| s.parse::<Cidr>().unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(net("10.0.0.0/8").contains(ip("10.255.0.1")));
        assert!(!net("10.0.0.0/8").contains(ip("11.0.0.1")));
        assert!(net("192.0.2.7").contains(ip("192.0.2.7")));
        assert!(!net("192.0.2.7").contains(ip("192.0.2.8")));
        assert!(net("0.0.0.0/0").contains(ip("8.8.8.8")));
        assert!(!net("0.0.0.0/0").contains(ip("2001:db8::1")));
        assert!(net("::/0").contains(ip("2001:db8::1")));
        assert!(net("fc00::/7").contains(ip("fdff::1")));
        assert!(!net("fc00::/7").contains(ip("fe00::1")));
        // IPv4-mapped IPv6 is the IPv4 address, both ways.
        assert!(net("127.0.0.0/8").contains(ip("::ffff:127.0.0.1")));
        assert!(!net("127.0.0.0/8").contains(ip("::127.0.0.1")));
        assert!(net("::ffff:127.0.0.0/104").contains(ip("127.0.0.1")));
        assert!(!net("::ffff:127.0.0.0/104").contains(ip("128.0.0.1")));
        let err = "10.1.2.3/8".parse::<Cidr>().unwrap_err();
        assert!(err.contains("10.0.0.0/8"), "{err}");
        assert!("10.0.0.0/-1".parse::<Cidr>().is_err());
        assert!("::1/128".parse::<Cidr>().is_ok());
        assert!("::/0".parse::<Cidr>().is_ok());
    }

    #[test]
    fn api_listen_takes_a_list() {
        let config: Config = toml::from_str(
            "pop = \"t\"\nstate_dir = \"/x\"\n[api]\nlisten = [\"127.0.0.1:7070\", \"[::1]:7070\"]",
        )
        .unwrap();
        config.check().unwrap();
        assert_eq!(config.api.listen.unwrap().addrs().len(), 2);
        // A non-loopback one in the list needs TLS.
        assert!(parse("[api]\nlisten = [\"127.0.0.1:7070\", \"0.0.0.0:7070\"]").is_err());
        assert!(
            toml::from_str::<Config>("pop = \"t\"\nstate_dir = \"/x\"\n[api]\nlisten = []")
                .is_err()
        );
    }

    #[test]
    fn tcp_listeners_must_not_overlap() {
        let tls = "tls_cert = \"c\"\ntls_key = \"k\"\n";
        let ok = |extra: &str| {
            parse(extra).unwrap_or_else(|err| panic!("{extra}: {err}"));
        };
        let err = |extra: &str| parse(extra).unwrap_err();
        ok("");
        ok(&format!("[api]\nlisten = \"[::]:7070\"\n{tls}"));
        // The API on a wildcard against the HTTP default.
        let message = err(&format!("[api]\nlisten = \"0.0.0.0:80\"\n{tls}"));
        assert!(message.contains("share TCP port 80"), "{message}");
        assert!(message.contains("http_listen") && message.contains("[api] listen"));
        ok(&format!(
            "http_listen = \"192.0.2.1:80\"\n[api]\nlisten = \"192.0.2.2:80\"\n{tls}"
        ));
        // The same address, once written as IPv4-mapped IPv6.
        err(&format!(
            "http_listen = \"192.0.2.1:8080\"\n[api]\nlisten = \"[::ffff:192.0.2.1]:8080\"\n{tls}"
        ));
        err("http_listen = \"[::]:8080\"\nhttps_listen = \"127.0.0.1:8080\"");
        err("http_listen = [\"127.0.0.1:8080\", \"127.0.0.1:8080\"]");
        ok("http_listen = [\"127.0.0.1:8080\", \"127.0.0.2:8080\"]");
        // The tunnel listener is UDP: the same port as an HTTPS one is fine.
        ok("tunnel_listen = \"[::]:443\"\nhttps_listen = \"[::]:443\"");
    }

    #[test]
    fn tcp_overlap_only_for_listeners_that_run() {
        let load = |extra: &str| -> Config {
            toml::from_str(&format!("pop = \"t\"\nstate_dir = \"/x\"\n{extra}")).unwrap()
        };
        // An API node serves no visitors: its http_listen is not bound.
        let config =
            load("role = \"api\"\nhttp_listen = \"[::]:7070\"\n[api]\nlisten = \"127.0.0.1:7070\"");
        config.check().unwrap();
        assert_eq!(config.binds(true).len(), 1);
        // Without `[api] listen` there is no API TCP listener.
        let config = load("http_listen = \"[::]:7070\"");
        let names: Vec<_> = config.binds(true).iter().map(|b| b.what).collect();
        assert_eq!(names, ["http_listen", "https_listen", "tunnel_listen"]);
    }

    #[test]
    fn binds_follow_tunnels_and_http3() {
        let config: Config = toml::from_str(
            "pop = \"t\"\nstate_dir = \"/x\"\nhttp3.enabled = true\nhttp3.listen = \
             \"192.0.2.1:443\"\ntunnel_listen = \"192.0.2.2:443\"",
        )
        .unwrap();
        config.check().unwrap();
        let udp: Vec<_> = config
            .binds(false)
            .iter()
            .filter(|b| b.udp)
            .map(|b| b.what)
            .collect();
        assert_eq!(udp, ["[http3] listen"]);
        assert_eq!(config.binds(true).iter().filter(|b| b.udp).count(), 2);
    }

    #[test]
    fn bind_probe() {
        let bind = |addr: &str, udp| Bind {
            what: "http_listen",
            addr: addr.parse().unwrap(),
            udp,
        };
        for udp in [false, true] {
            assert!(bind("127.0.0.1:80", udp).probe().is_ok());
            assert!(bind("[::1]:80", udp).probe().is_ok());
            // TEST-NET-1 and the documentation prefix: never a host address.
            let err = bind("192.0.2.1:80", udp).probe().unwrap_err();
            assert!(
                err.contains("address 192.0.2.1 is not on this host"),
                "{err}"
            );
            let err = bind("[2001:db8::1]:80", udp).probe().unwrap_err();
            assert!(
                err.contains("address 2001:db8::1 is not on this host"),
                "{err}"
            );
        }
        assert!(bind("[::]:80", false).is_wildcard());
        assert!(bind("0.0.0.0:80", true).is_wildcard());
        assert!(!bind("127.0.0.1:80", false).is_wildcard());
    }

    #[test]
    fn geoip_warning() {
        let dir = std::env::temp_dir().join(format!("mycel-geoip-warn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = Config::for_state_dir(dir.clone());
        let path = dir.join("geoip/country.mmdb");
        let warning = config.geoip_warning(Some(true)).unwrap();
        assert!(warning.contains("country rules never match without a GeoIP database"));
        assert!(warning.contains(&path.display().to_string()));
        // Sites not known yet: a warning all the same.
        assert!(config.geoip_warning(None).unwrap().contains("never match"));
        assert!(config.geoip_warning(Some(false)).is_none());
        std::fs::create_dir_all(dir.join("geoip")).unwrap();
        std::fs::write(&path, b"x").unwrap();
        assert!(config.geoip_warning(Some(true)).is_none());
        // A configured path wins over the default.
        let mut config = config;
        config.access.geoip = Some(dir.join("other.mmdb"));
        assert!(
            config
                .geoip_warning(Some(true))
                .unwrap()
                .contains("other.mmdb")
        );
        // An API node has no edge.
        config.role = Role::Api;
        assert!(config.geoip_warning(Some(true)).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    const EXAMPLE: &str = include_str!("../../../dist/mycel.toml.example");

    #[test]
    fn example_config_parses() {
        let config: Config = toml::from_str(EXAMPLE).unwrap();
        config.check().unwrap();
    }

    /// Every commented-out setting (`#key = …`, `#[section]`) is a real key.
    #[test]
    fn example_config_keys_are_known() {
        let all: String = EXAMPLE
            .lines()
            .map(|line| match line.strip_prefix('#') {
                Some(rest) if rest.starts_with(|c: char| c.is_ascii_lowercase() || c == '[') => {
                    rest
                }
                _ => line,
            })
            .collect::<Vec<_>>()
            .join("\n");
        toml::from_str::<Config>(&all).unwrap();
    }
}
