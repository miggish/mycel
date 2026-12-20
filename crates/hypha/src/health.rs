//! Health checks of the local services (`health` on ingress rules). The
//! results go to every edge
//! ([`Frame::Health`](mycel_tunnel::frame::Frame::Health)), which then
//! prefer other agents of the tunnel for the failing rules.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderValue, Request, Uri, header};
use mycel_tunnel::{
    body::full_body,
    frame::{HealthReport, RuleHealth},
};
use tokio::{sync::watch, task::JoinSet};
use tracing::{info, warn};

use crate::{
    config::RuleConfig,
    ingress::{Ingress, Service},
    proxy::OriginClient,
    tls::HttpsClient,
};

/// The latest report; `None` until the first results, and always `None`
/// when no rule gets checked (the sender is dropped then).
pub(crate) type Reports = watch::Receiver<Option<Arc<HealthReport>>>;

/// Longest wait for one check's answer.
const MAX_CHECK_TIMEOUT: Duration = Duration::from_secs(5);
/// Failed checks in a row that take a service down (once it was up).
const FAILURES_DOWN: u32 = 2;

/// Starts a check task per rule with `health` on `tasks`. `ingress` is
/// made from `rules`.
pub(crate) fn start(
    rules: &[RuleConfig],
    ingress: &Ingress,
    client: &OriginClient,
    tasks: &mut JoinSet<()>,
) -> Reports {
    let state: Vec<RuleHealth> = rules
        .iter()
        .map(|rule| RuleHealth {
            hostname: rule.hostname.clone(),
            path: rule.path.clone(),
            healthy: true,
        })
        .collect();
    let state = Arc::new(Mutex::new(state));
    let (sender, reports) = watch::channel(None);
    let sender = Arc::new(sender);
    for (index, rule) in rules.iter().enumerate() {
        let Some(health) = &rule.health else { continue };
        // `Config::check` refuses anything else.
        let Ok(interval) = health.interval() else {
            continue;
        };
        let (scheme, authority, prober) = match ingress.service(index) {
            Some(Service::Http(authority)) => ("http", authority, Prober::Http(client.clone())),
            Some(Service::Https { authority, tls }) => match ingress.https_client(tls) {
                Some(client) => ("https", authority, Prober::Https(client.clone())),
                None => continue,
            },
            _ => continue,
        };
        let Ok(uri) = format!("{scheme}://{authority}{}", health.path).parse::<Uri>() else {
            continue;
        };
        // An exact hostname as the service would see it from visitors.
        let host = rule
            .hostname
            .as_deref()
            .filter(|name| !name.starts_with('*'))
            .and_then(|name| HeaderValue::from_str(name).ok());
        let check = Check {
            index,
            uri,
            host,
            interval,
            prober,
            state: state.clone(),
            sender: sender.clone(),
        };
        tasks.spawn(check.run());
    }
    reports
}

/// The client a check uses: the same one as its service.
enum Prober {
    Http(OriginClient),
    Https(HttpsClient),
}

struct Check {
    index: usize,
    uri: Uri,
    host: Option<HeaderValue>,
    interval: Duration,
    prober: Prober,
    state: Arc<Mutex<Vec<RuleHealth>>>,
    sender: Arc<watch::Sender<Option<Arc<HealthReport>>>>,
}

impl Check {
    async fn run(self) {
        let mut tick = tokio::time::interval(self.interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut failures = 0;
        let mut first = true;
        loop {
            tick.tick().await;
            let result = self.once().await;
            let healthy = match &result {
                Ok(()) => {
                    failures = 0;
                    true
                }
                Err(_) => {
                    failures += 1;
                    !first && failures < FAILURES_DOWN && self.healthy()
                }
            };
            if healthy != self.healthy() || first {
                match &result {
                    Ok(()) => info!(service = %self.uri, "health check passes"),
                    Err(err) => warn!(service = %self.uri, "health check fails: {err}"),
                }
                self.publish(healthy);
            }
            first = false;
        }
    }

    /// The rule's state as published.
    fn healthy(&self) -> bool {
        self.state.lock().unwrap()[self.index].healthy
    }

    fn publish(&self, healthy: bool) {
        let mut state = self.state.lock().unwrap();
        state[self.index].healthy = healthy;
        let report = HealthReport {
            rules: state.clone(),
        };
        drop(state);
        self.sender.send_replace(Some(Arc::new(report)));
    }

    /// One check: a 2xx or 3xx answer in time.
    async fn once(&self) -> Result<(), String> {
        let mut request = Request::new(full_body(Bytes::new()));
        *request.uri_mut() = self.uri.clone();
        if let Some(host) = &self.host {
            request.headers_mut().insert(header::HOST, host.clone());
        }
        let wait = self.interval.min(MAX_CHECK_TIMEOUT);
        let answer = async {
            match &self.prober {
                Prober::Http(client) => client.request(request).await,
                Prober::Https(client) => client.request(request).await,
            }
        };
        match tokio::time::timeout(wait, answer).await {
            Err(_) => Err(format!("no answer in {wait:?}")),
            Ok(Err(err)) => Err(mycel_tunnel::error_chain(&err)),
            Ok(Ok(response)) => {
                let status = response.status();
                if status.is_success() || status.is_redirection() {
                    Ok(())
                } else {
                    Err(format!("status {status}"))
                }
            }
        }
    }
}
