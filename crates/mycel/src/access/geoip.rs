//! Client countries from a GeoIP database: DB-IP's IP to Country Lite
//! (`.mmdb`, CC BY 4.0, attribution in the docs), or any MaxMind DB with
//! `country.iso_code`. The file lives in the state directory and is read
//! whole into memory; [`GeoIp::refresh`] reloads it when its modification
//! time or size changes. Without a file no country is known, and rules with
//! countries do not match.

use std::{
    fmt,
    io::ErrorKind,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, PoisonError, RwLock},
    time::SystemTime,
};

use maxminddb::{PathElement, Reader};

/// The database, relative to the state directory. Replace it by writing a
/// file next to it and renaming it over (a half-written file fails to open
/// and the old one stays in use until the next change).
pub(crate) const GEOIP_FILE: &str = "geoip/country.mmdb";

/// An ISO 3166-1 alpha-2 code, uppercase.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct CountryCode([u8; 2]);

impl CountryCode {
    /// Two ASCII letters, any case.
    pub(crate) fn parse(code: &str) -> Option<Self> {
        match code.as_bytes() {
            &[a, b] if a.is_ascii_alphabetic() && b.is_ascii_alphabetic() => {
                Some(Self([a.to_ascii_uppercase(), b.to_ascii_uppercase()]))
            }
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl fmt::Debug for CountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for CountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Modification time and size, to notice a changed file.
type Stamp = (Option<SystemTime>, u64);

/// The edge's GeoIP database, if it has one.
pub(crate) struct GeoIp {
    path: Option<PathBuf>,
    reader: RwLock<Option<Arc<Reader<Vec<u8>>>>>,
    /// Stamp of the file last tried, loaded or not (a broken file is not
    /// read again until it changes).
    stamp: RwLock<Option<Stamp>>,
}

impl GeoIp {
    /// Reads `path` on the first [`GeoIp::refresh`]; `None` = never a
    /// country.
    pub(crate) fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            reader: RwLock::new(None),
            stamp: RwLock::new(None),
        }
    }

    pub(crate) fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub(crate) fn is_loaded(&self) -> bool {
        self.reader
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Loads the file when it changed since the last call, drops the
    /// database when the file is gone. Blocking (reads the whole file, some
    /// MB): call it at start and then every minute or so off the runtime
    /// threads. `Ok(true)` when the database changed; `Err` when the file
    /// cannot be read or parsed (the old database stays).
    pub(crate) fn refresh(&self) -> Result<bool, String> {
        let Some(path) = &self.path else {
            return Ok(false);
        };
        let stamp = match std::fs::metadata(path) {
            Ok(meta) => (meta.modified().ok(), meta.len()),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                *self.stamp.write().unwrap_or_else(PoisonError::into_inner) = None;
                let old = self
                    .reader
                    .write()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                return Ok(old.is_some());
            }
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        if *self.stamp.read().unwrap_or_else(PoisonError::into_inner) == Some(stamp) {
            return Ok(false);
        }
        *self.stamp.write().unwrap_or_else(PoisonError::into_inner) = Some(stamp);
        let reader =
            Reader::open_readfile(path).map_err(|error| format!("{}: {error}", path.display()))?;
        *self.reader.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(reader));
        Ok(true)
    }

    /// The country of `ip`, if the database has one for it.
    pub(crate) fn lookup(&self, ip: IpAddr) -> Option<CountryCode> {
        let reader = self.reader.read().unwrap_or_else(PoisonError::into_inner);
        let found = reader.as_ref()?.lookup(ip.to_canonical()).ok()?;
        let code: &str = found
            .decode_path(&[PathElement::Key("country"), PathElement::Key("iso_code")])
            .ok()??;
        CountryCode::parse(code)
    }
}

/// Writes small MaxMind DB files for tests: an IPv6 tree (IPv4 under
/// `::/96`, as the reader expects), 24-bit records, one
/// `{"country": {"iso_code": ...}}` map per network.
#[cfg(test)]
pub(crate) mod test_db {
    use std::{net::IpAddr, path::PathBuf};

    /// A fresh directory under the system's temporary one, removed on drop.
    pub(crate) struct TempDir(pub(crate) PathBuf);

    impl TempDir {
        pub(crate) fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("mycel-geoip-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Clone, Copy)]
    enum Record {
        Empty,
        Node(usize),
        Data(usize),
    }

    fn control(out: &mut Vec<u8>, kind: u8, size: usize) {
        assert!(size < 29);
        if kind <= 7 {
            out.push(kind << 5 | size as u8);
        } else {
            out.push(size as u8);
            out.push(kind - 7);
        }
    }

    fn string(out: &mut Vec<u8>, s: &str) {
        control(out, 2, s.len());
        out.extend_from_slice(s.as_bytes());
    }

    fn uint(out: &mut Vec<u8>, kind: u8, value: u64) {
        let bytes = value.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        control(out, kind, 8 - skip);
        out.extend_from_slice(&bytes[skip..]);
    }

    /// The database for `networks` (`"192.0.2.0/24"`, `"2001:db8::/32"`)
    /// and their country codes; broader networks first.
    pub(crate) fn build(networks: &[(&str, &str)]) -> Vec<u8> {
        let mut nodes = vec![[Record::Empty; 2]];
        let mut data = Vec::new();
        let mut offsets = std::collections::HashMap::new();
        for &(network, code) in networks {
            let (ip, len) = network.split_once('/').unwrap();
            let len: u32 = len.parse().unwrap();
            let (bits, len) = match ip.parse::<IpAddr>().unwrap() {
                IpAddr::V4(v4) => (u128::from(u32::from(v4)), 96 + len),
                IpAddr::V6(v6) => (u128::from(v6), len),
            };
            let offset = *offsets.entry(code).or_insert_with(|| {
                let at = data.len();
                control(&mut data, 7, 1);
                string(&mut data, "country");
                control(&mut data, 7, 1);
                string(&mut data, "iso_code");
                string(&mut data, code);
                at
            });
            let mut node = 0;
            for i in 0..len {
                let bit = (bits >> (127 - i) & 1) as usize;
                if i == len - 1 {
                    nodes[node][bit] = Record::Data(offset);
                    break;
                }
                node = match nodes[node][bit] {
                    Record::Node(next) => next,
                    // A broader network splits: both halves keep its data.
                    record => {
                        nodes.push([record; 2]);
                        nodes[node][bit] = Record::Node(nodes.len() - 1);
                        nodes.len() - 1
                    }
                };
            }
        }
        let count = nodes.len();
        let mut out = Vec::new();
        for node in &nodes {
            for record in node {
                let value = match *record {
                    Record::Empty => count,
                    Record::Node(next) => next,
                    Record::Data(offset) => count + 16 + offset,
                };
                out.extend_from_slice(&(value as u32).to_be_bytes()[1..]);
            }
        }
        out.extend_from_slice(&[0; 16]);
        out.extend_from_slice(&data);
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        control(&mut out, 7, 9);
        string(&mut out, "binary_format_major_version");
        uint(&mut out, 5, 2);
        string(&mut out, "binary_format_minor_version");
        uint(&mut out, 5, 0);
        string(&mut out, "build_epoch");
        uint(&mut out, 9, 1_764_288_000);
        string(&mut out, "database_type");
        string(&mut out, "DBIP-Country-Lite");
        string(&mut out, "description");
        control(&mut out, 7, 1);
        string(&mut out, "en");
        string(&mut out, "test");
        string(&mut out, "ip_version");
        uint(&mut out, 5, 6);
        string(&mut out, "languages");
        control(&mut out, 11, 1);
        string(&mut out, "en");
        string(&mut out, "node_count");
        uint(&mut out, 6, count as u64);
        string(&mut out, "record_size");
        uint(&mut out, 5, 24);
        out
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{File, FileTimes},
        time::Duration,
    };

    use super::{test_db::TempDir, *};

    /// Writes `bytes` with modification time `at` (seconds after the
    /// epoch), so a rewrite counts as a change on any filesystem.
    fn write(path: &Path, bytes: &[u8], at: u64) {
        std::fs::write(path, bytes).unwrap();
        let time = SystemTime::UNIX_EPOCH + Duration::from_secs(at);
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(FileTimes::new().set_modified(time))
            .unwrap();
    }

    fn country(geoip: &GeoIp, ip: &str) -> Option<String> {
        geoip.lookup(ip.parse().unwrap()).map(|c| c.to_string())
    }

    #[test]
    fn looks_up_v4_and_v6() {
        let dir = TempDir::new();
        let path = dir.0.join("country.mmdb");
        write(
            &path,
            &test_db::build(&[
                ("192.0.2.0/24", "DE"),
                ("198.51.100.128/25", "FR"),
                ("2001:db8::/32", "AT"),
                ("2001:db8:1::/48", "CH"),
            ]),
            1,
        );
        let geoip = GeoIp::new(Some(path.clone()));
        assert_eq!(geoip.path(), Some(path.as_path()));
        assert!(!geoip.is_loaded());
        assert_eq!(geoip.refresh(), Ok(true));
        assert!(geoip.is_loaded());
        assert_eq!(country(&geoip, "192.0.2.77").as_deref(), Some("DE"));
        assert_eq!(country(&geoip, "::ffff:192.0.2.77").as_deref(), Some("DE"));
        assert_eq!(country(&geoip, "198.51.100.200").as_deref(), Some("FR"));
        assert_eq!(country(&geoip, "198.51.100.1"), None);
        assert_eq!(country(&geoip, "203.0.113.1"), None);
        assert_eq!(country(&geoip, "2001:db8:ffff::1").as_deref(), Some("AT"));
        assert_eq!(country(&geoip, "2001:db9::1"), None);
    }

    #[test]
    fn missing_file_and_no_path_know_no_country() {
        let dir = TempDir::new();
        let geoip = GeoIp::new(Some(dir.0.join("country.mmdb")));
        assert_eq!(geoip.refresh(), Ok(false));
        assert_eq!(country(&geoip, "192.0.2.1"), None);
        let none = GeoIp::new(None);
        assert_eq!(none.refresh(), Ok(false));
        assert_eq!(country(&none, "192.0.2.1"), None);
    }

    #[test]
    fn reloads_on_change() {
        let dir = TempDir::new();
        let path = dir.0.join("country.mmdb");
        write(&path, &test_db::build(&[("192.0.2.0/24", "DE")]), 1);
        let geoip = GeoIp::new(Some(path.clone()));
        assert_eq!(geoip.refresh(), Ok(true));
        assert_eq!(geoip.refresh(), Ok(false));
        assert_eq!(country(&geoip, "192.0.2.1").as_deref(), Some("DE"));

        write(&path, &test_db::build(&[("192.0.2.0/24", "FR")]), 2);
        assert_eq!(geoip.refresh(), Ok(true));
        assert_eq!(country(&geoip, "192.0.2.1").as_deref(), Some("FR"));

        // A broken file keeps the database it replaces, and is not read
        // again until it changes.
        write(&path, b"not a database", 3);
        assert!(geoip.refresh().is_err());
        assert_eq!(geoip.refresh(), Ok(false));
        assert_eq!(country(&geoip, "192.0.2.1").as_deref(), Some("FR"));

        std::fs::remove_file(&path).unwrap();
        assert_eq!(geoip.refresh(), Ok(true));
        assert!(!geoip.is_loaded());
        assert_eq!(country(&geoip, "192.0.2.1"), None);

        write(&path, &test_db::build(&[("192.0.2.0/24", "IT")]), 3);
        assert_eq!(geoip.refresh(), Ok(true));
        assert_eq!(country(&geoip, "192.0.2.1").as_deref(), Some("IT"));
    }

    #[test]
    fn country_codes() {
        assert_eq!(CountryCode::parse("de").unwrap().as_str(), "DE");
        assert!(CountryCode::parse("DEU").is_none());
        assert!(CountryCode::parse("D1").is_none());
        assert!(CountryCode::parse("").is_none());
    }
}
