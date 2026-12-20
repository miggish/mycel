//! DNS-01 against an in-test RFC 2136 server: challenge records written and
//! removed with TSIG over UDP and TCP, the server's errors as the operator
//! reads them, the CNAME check, the wait for the nameservers, and the
//! issuer leaving wildcard names out (softly) while their CNAME is missing,
//! and zone certificates waiting for theirs. The whole flow with a CA is in
//! acme_pebble.rs.

mod support;

use std::{path::Path, sync::atomic::Ordering, time::Duration};

use mycel::{
    Config,
    acme::{
        Issuer,
        dns01::{Dns01, label},
    },
    dns::{
        Change, Client,
        tsig::{Algorithm, Key},
    },
    store::{
        DEFAULT_OWNER, Key as SiteKey, SiteSpec, Store, ZoneCertStatus, ZoneCertsSwitch::Local,
        ZoneSpec,
    },
};
use support::dns_server::TestDns;

const ZONE: &str = "acme.example.net";
const KEY_NAME: &str = "mycel-acme";
const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";
/// base64 of SECRET.
const SECRET_B64: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

fn key() -> Key {
    Key::new(KEY_NAME, Algorithm::HmacSha256, SECRET)
}

/// A state directory with the secret file (0600).
fn state_dir() -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("mycel-dns01-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let secret = dir.join("tsig.key");
    std::fs::write(&secret, format!("{SECRET_B64}\n")).unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    dir
}

fn config(
    dir: &Path,
    server: &TestDns,
    nameservers: &[String],
    timeout: u64,
    zone_certs: bool,
) -> Config {
    let nameservers: Vec<String> = nameservers.iter().map(|n| format!("\"{n}\"")).collect();
    toml::from_str(&format!(
        r#"
        pop = "test"
        state_dir = "{dir}"
        [acme]
        directory = "https://127.0.0.1:9/dir"
        zone_certs = {zone_certs}
        [acme.dns01]
        server = "{addr}"
        zone = "{ZONE}"
        tsig_key = "{KEY_NAME}"
        tsig_secret_file = "{dir}/tsig.key"
        resolver = "{addr}"
        nameservers = [{nameservers}]
        propagation_timeout = {timeout}
        "#,
        dir = dir.display(),
        addr = server.addr,
        nameservers = nameservers.join(", "),
    ))
    .unwrap()
}

#[tokio::test]
async fn writes_and_removes_challenge_records() {
    let server = TestDns::start(ZONE, key(), None).await;
    let dir = state_dir();
    let config = config(&dir, &server, &[server.addr.to_string()], 30, false);
    config.check().unwrap();
    let dns01 = Dns01::new(config.acme.as_ref().unwrap().dns01.as_ref().unwrap()).unwrap();

    // The CNAME check: missing, wrong, right.
    let record = format!("{}.{ZONE}", label("example.com"));
    assert_eq!(dns01.record_name("Example.COM"), record);
    let missing = dns01.delegated("example.com").await.unwrap_err();
    assert_eq!(
        missing,
        format!("DNS-01 needs _acme-challenge.example.com CNAME {record} (not there yet)")
    );
    server.set_cname("_acme-challenge.example.com", "other.example.org");
    let wrong = dns01.delegated("example.com").await.unwrap_err();
    assert!(wrong.contains("it points to other.example.org"), "{wrong}");
    server.set_cname("_acme-challenge.example.com", &record);
    dns01.delegated("example.com").await.unwrap();

    // Two values at one name (example.com and *.example.com), in one
    // update; the nameserver has them at once.
    let values = vec![
        (record.clone(), "value-for-apex".to_owned()),
        (record.clone(), "value-for-wildcard".to_owned()),
    ];
    dns01.add(&values).await.unwrap();
    assert_eq!(
        server.txt(&record),
        ["value-for-apex", "value-for-wildcard"]
    );
    let started = std::time::Instant::now();
    dns01.wait_propagated(&values).await;
    assert!(started.elapsed() < Duration::from_secs(2));

    // Removing takes exactly these values; others at the name stay.
    let client = Client::new(&server.addr.to_string(), ZONE, key());
    let other = Change::Add {
        name: record.clone(),
        value: "someone-else".into(),
        ttl: 60,
    };
    client.update(&[other]).await.unwrap();
    dns01.remove(&values).await.unwrap();
    assert_eq!(server.txt(&record), ["someone-else"]);
    assert_eq!(*server.state.updates.lock().unwrap(), ["udp"; 3]);

    // Over TCP.
    let delete = Change::Delete {
        name: record.clone(),
        value: "someone-else".into(),
    };
    client.clone().tcp(true).update(&[delete]).await.unwrap();
    assert!(server.txt(&record).is_empty());
    assert_eq!(server.state.updates.lock().unwrap().last(), Some(&"tcp"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn server_errors_read_clearly() {
    let server = TestDns::start(ZONE, key(), None).await;
    let addr = server.addr.to_string();
    let add = |name: &str| Change::Add {
        name: name.into(),
        value: "v".into(),
        ttl: 60,
    };
    let name = format!("x.{ZONE}");
    let update = |client: Client, name: String| async move {
        client.update(&[add(&name)]).await.unwrap_err().to_string()
    };

    let wrong_secret = Client::new(&addr, ZONE, Key::new(KEY_NAME, Algorithm::HmacSha256, b"x"));
    let err = update(wrong_secret, name.clone()).await;
    assert!(err.contains("check the secret (BADSIG)"), "{err}");

    let unknown = Client::new(
        &addr,
        ZONE,
        Key::new("nokey", Algorithm::HmacSha256, SECRET),
    );
    let err = update(unknown, name.clone()).await;
    assert!(
        err.contains("does not know the TSIG key nokey (hmac-sha256) (BADKEY)"),
        "{err}"
    );
    let algorithm = Client::new(
        &addr,
        ZONE,
        Key::new(KEY_NAME, Algorithm::HmacSha512, SECRET),
    );
    let err = update(algorithm, name.clone()).await;
    assert!(err.contains("(BADKEY)"), "{err}");

    server.state.skew.store(3600, Ordering::Relaxed);
    let err = update(Client::new(&addr, ZONE, key()), name.clone()).await;
    assert!(err.contains("the clocks differ: server "), "{err}");
    assert!(err.contains("(BADTIME): check NTP"), "{err}");
    server.state.skew.store(0, Ordering::Relaxed);

    server.state.refuse.store(true, Ordering::Relaxed);
    let err = update(Client::new(&addr, ZONE, key()), name.clone()).await;
    assert!(
        err.contains(
            "refused it (REFUSED): may key mycel-acme update TXT records in acme.example.net?"
        ),
        "{err}"
    );
    server.state.refuse.store(false, Ordering::Relaxed);

    let err = update(Client::new(&addr, ZONE, key()), "x.example.org".into()).await;
    assert!(
        err.contains("not in zone acme.example.net (NOTZONE)"),
        "{err}"
    );
    let err = update(
        Client::new(&addr, "other.example.net", key()),
        "x.other.example.net".into(),
    )
    .await;
    assert!(
        err.contains("not authoritative for other.example.net"),
        "{err}"
    );

    // Nothing reached the zone, and the secret shows nowhere.
    assert!(server.txt(&name).is_empty());
    assert!(!format!("{:?}", key()).contains("0123456789abcdef"));

    // No server at all: a timeout, not a hang.
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = Client::new(&silent.local_addr().unwrap().to_string(), ZONE, key());
    let started = std::time::Instant::now();
    let err = client.update(&[add(&name)]).await.unwrap_err().to_string();
    assert!(err.contains("no answer"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(15));
}

#[tokio::test]
async fn waits_for_lagging_nameservers_at_most_the_timeout() {
    let primary = TestDns::start(ZONE, key(), None).await;
    let secondary = TestDns::start(ZONE, key(), None).await;
    let dir = state_dir();
    let nameservers = [primary.addr.to_string(), secondary.addr.to_string()];
    let config = config(&dir, &primary, &nameservers, 2, false);
    let dns01 = Dns01::new(config.acme.as_ref().unwrap().dns01.as_ref().unwrap()).unwrap();
    let values = vec![(dns01.record_name("example.com"), "v".to_owned())];
    dns01.add(&values).await.unwrap();

    // The secondary never gets it: the issuer goes on after the timeout.
    let started = std::time::Instant::now();
    dns01.wait_propagated(&values).await;
    let waited = started.elapsed();
    assert!(waited >= Duration::from_secs(2) && waited < Duration::from_secs(6));

    // It catches up within the wait: done once it has it.
    let catch_up = Client::new(&secondary.addr.to_string(), ZONE, key());
    let record = values[0].0.clone();
    let task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let add = Change::Add {
            name: record,
            value: "v".into(),
            ttl: 60,
        };
        catch_up.update(&[add]).await.unwrap();
    });
    let config = self::config(&dir, &primary, &nameservers, 30, false);
    let dns01 = Dns01::new(config.acme.as_ref().unwrap().dns01.as_ref().unwrap()).unwrap();
    let started = std::time::Instant::now();
    dns01.wait_propagated(&values).await;
    assert!(started.elapsed() < Duration::from_secs(10));
    task.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn missing_cname_is_soft() {
    let server = TestDns::start(ZONE, key(), None).await;
    let dir = state_dir();
    let config = config(&dir, &server, &[server.addr.to_string()], 30, false);
    let store = Store::open_sqlite(&dir.join("mycel.db")).await.unwrap();
    store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: "w".into(),
                hostnames: vec!["example.com".into(), "*.example.com".into()],
                origin: Some("http://127.0.0.1:9".parse().unwrap()),
                origin_tls: Default::default(),
                owner_hints: None,
                cache: true,
                cache_rules: Vec::new(),
                https_redirect: false,
                canonical_hostname: None,
                header_rules: Vec::new(),
                fallback_origins: Vec::new(),
                rules: Vec::new(),
                http3: true,
                hsts: None,
                redirects: Vec::new(),
                rewrites: Vec::new(),
            },
        )
        .await
        .unwrap();
    // Nothing answers the HTTP probe either: no order, no CA asked.
    let mut issuer = Issuer::new(store.clone(), config.acme.as_ref().unwrap())
        .unwrap()
        .with_probe_addr("127.0.0.1:9".parse().unwrap());
    issuer.pass().await.unwrap();
    let status = store
        .cert_status(DEFAULT_OWNER, Local(false))
        .await
        .unwrap()
        .remove(0);
    let record = format!("{}.{ZONE}", label("example.com"));
    assert_eq!(
        status.last_error.as_deref(),
        Some(
            format!(
                "not pointing at this edge yet: example.com; DNS-01 needs \
                 _acme-challenge.example.com CNAME {record} (not there yet)"
            )
            .as_str()
        )
    );
    assert_eq!(status.failures, 0, "waiting for DNS is not a failure");
    assert!(status.next_attempt_at.is_some());
    assert!(status.covered.is_empty());
    assert!(server.state.updates.lock().unwrap().is_empty());

    // A secret file others can read stops the start.
    use std::os::unix::fs::PermissionsExt;
    let secret = dir.join("tsig.key");
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o640)).unwrap();
    let err = Issuer::new(store.clone(), config.acme.as_ref().unwrap())
        .err()
        .unwrap();
    assert!(err.contains("chmod 600"), "{err}");
    assert!(mycel::acme::check_files(config.acme.as_ref().unwrap()).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn zone_waits_for_its_cname() {
    let server = TestDns::start(ZONE, key(), None).await;
    let dir = state_dir();
    let store = Store::open_sqlite(&dir.join("mycel.db")).await.unwrap();
    let owner = |enabled| ZoneSpec {
        owner: DEFAULT_OWNER.into(),
        enabled,
    };
    store.put_zone("zone.example", &owner(None)).await.unwrap();
    store
        .put_zone("off.example", &owner(Some(false)))
        .await
        .unwrap();
    // No site in it.
    store
        .put_zone("lonely.example", &owner(None))
        .await
        .unwrap();
    store
        .create_site(
            DEFAULT_OWNER,
            SiteSpec {
                name: "app".into(),
                hostnames: vec!["app.zone.example".into(), "app.off.example".into()],
                origin: Some("http://127.0.0.1:9".parse().unwrap()),
                origin_tls: Default::default(),
                owner_hints: None,
                cache: true,
                cache_rules: Vec::new(),
                https_redirect: false,
                canonical_hostname: None,
                header_rules: Vec::new(),
                fallback_origins: Vec::new(),
                rules: Vec::new(),
                http3: true,
                hsts: None,
                redirects: Vec::new(),
                rewrites: Vec::new(),
            },
        )
        .await
        .unwrap();
    let zone_certs = |store: Store| async move {
        let zones = store.list_zones().await.unwrap();
        let names: Vec<&str> = zones.iter().map(|z| z.name.as_str()).collect();
        assert_eq!(names, ["lonely.example", "off.example", "zone.example"]);
        zones.into_iter().map(|z| z.cert).collect::<Vec<_>>()
    };
    let issuer = |zone_certs| {
        let config = config(&dir, &server, &[server.addr.to_string()], 30, zone_certs);
        config.check().unwrap();
        Issuer::new(store.clone(), config.acme.as_ref().unwrap())
            .unwrap()
            .with_probe_addr("127.0.0.1:9".parse().unwrap())
    };

    // Switched off: no zone looked at. Each pass notes the switch, for
    // the certificate status on API nodes without the issuer.
    assert_eq!(store.issuer_zone_certs().await.unwrap(), None);
    issuer(false).pass().await.unwrap();
    assert!(!store.issuer_zone_certs().await.unwrap().unwrap().on);
    assert!(
        zone_certs(store.clone())
            .await
            .iter()
            .all(|c| *c == ZoneCertStatus::default())
    );

    // On, without the CNAME: the zone with a site waits (no failure, no
    // CA asked) and its status names the CNAME to create; the switched-off
    // zone and the zone without sites are left alone.
    let mut issuer = issuer(true);
    store
        .renew_cert_now(DEFAULT_OWNER, &SiteKey::Name("app".into()))
        .await
        .unwrap();
    issuer.pass().await.unwrap();
    assert!(store.issuer_zone_certs().await.unwrap().unwrap().on);
    let [lonely, off, zone] =
        <[ZoneCertStatus; 3]>::try_from(zone_certs(store.clone()).await).unwrap();
    let record = format!("{}.{ZONE}", label("zone.example"));
    assert_eq!(
        zone.last_error,
        Some(format!(
            "DNS-01 needs _acme-challenge.zone.example CNAME {record} (not there yet)"
        ))
    );
    assert_eq!(zone.failures, 0, "waiting for DNS is not a failure");
    assert!(zone.next_attempt_at.is_some());
    assert!(zone.covered.is_empty() && !zone.live);
    assert_eq!(lonely, ZoneCertStatus::default());
    assert_eq!(off, ZoneCertStatus::default());
    assert!(server.state.updates.lock().unwrap().is_empty());
    // The site's names: still its own to order (no live zone certificate).
    let status = store
        .cert_status(DEFAULT_OWNER, Local(true))
        .await
        .unwrap()
        .remove(0);
    assert_eq!(
        status.last_error.as_deref(),
        Some("not pointing at this edge yet: app.zone.example, app.off.example")
    );
    assert!(status.zone_served.is_empty(), "{status:?}");

    // The CNAME is there: an order, which fails here (no CA): a failure
    // with backoff for the zone, and the site is still checked in the same
    // pass.
    server.set_cname("_acme-challenge.zone.example", &record);
    store
        .renew_zone_cert(DEFAULT_OWNER, "zone.example")
        .await
        .unwrap();
    store
        .renew_cert_now(DEFAULT_OWNER, &SiteKey::Name("app".into()))
        .await
        .unwrap();
    let before = mycel::store::now();
    issuer.pass().await.unwrap();
    let zone = store
        .get_owner_zone(DEFAULT_OWNER, "zone.example")
        .await
        .unwrap()
        .cert;
    assert_eq!(zone.failures, 1, "{zone:?}");
    assert!(zone.last_error.unwrap().contains("ACME"));
    assert!(zone.next_attempt_at.unwrap() >= before + 5 * 60);
    assert!(server.state.updates.lock().unwrap().is_empty());
    let status = store
        .cert_status(DEFAULT_OWNER, Local(true))
        .await
        .unwrap()
        .remove(0);
    assert!(status.next_attempt_at.unwrap() >= before);
    let _ = std::fs::remove_dir_all(&dir);
}
