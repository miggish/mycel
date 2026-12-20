//! `mycel site`, `mycel cert` and `mycel cache`.

use http::Method;
use mycel::{
    client::{Client, ClientError},
    sites::Origin,
    store::{CertStatus, Purge, PurgeSpec, Site, SitePatch, SiteSpec},
};
use mycel_api::types::{
    AccessAction, AccessRule, Dns01Delegation, HeaderRule, Hsts, OriginTls, OriginVerify, Rate,
    Redirect, Rewrite, Route, Routes, sites::any_https,
};

use super::{
    args::{
        AccessRuleCommand, Args, CacheCommand, CacheRuleCommand, CertCommand, HeaderRuleCommand,
        Hints, HstsArgs, RouteCommand, SiteCommand, Switch,
    },
    output::{NONE, format_time, output, owner_path, print_json, site_path},
};

pub(crate) async fn cert_command(
    args: &Args,
    client: &Client,
    command: &CertCommand,
) -> Result<(), ClientError> {
    let certs: Vec<CertStatus> = match command {
        CertCommand::List => {
            client
                .call(Method::GET, &owner_path(args, "certs"), NONE)
                .await?
        }
        CertCommand::Renew { site } => {
            let path = site_path(args, site, "/cert/renew");
            vec![client.call(Method::POST, &path, NONE).await?]
        }
    };
    if args.json {
        print_json(&certs);
        return Ok(());
    }
    if certs.is_empty() {
        println!("no sites");
    }
    let now = mycel::store::now();
    for cert in certs {
        let state = match cert.not_after {
            Some(t) if !cert.covered.is_empty() => {
                format!(
                    "valid until {} ({} d)",
                    date(t),
                    (t - now).div_euclid(86_400)
                )
            }
            _ => "no certificate".into(),
        };
        println!("{}  {}  {state}", cert.site, cert.covered.join(","));
        for served in &cert.zone_served {
            let (what, note) = match (served.fallback, served.retired) {
                (false, _) => ("zone certificate", "the site needs none of its own"),
                (true, false) => ("zone certificate", "for now, until the site has its own"),
                (true, true) => (
                    "certificate of deleted zone",
                    "for now, until the site has its own",
                ),
            };
            println!(
                "    {}: {what} of {}, valid until {} ({note})",
                served.hostname,
                served.zone,
                date(served.not_after)
            );
        }
        if let Some(error) = &cert.last_error {
            println!("    last problem: {error}");
        }
        if let Some(at) = cert.next_attempt_at.filter(|at| *at > now) {
            println!("    next try in {} min", (at - now).div_euclid(60) + 1);
        }
        print_dns01("    DNS-01 needs: ", &cert.dns01);
    }
    Ok(())
}

/// A site's origin as the CLI prints it; none = Pages only.
fn origin_label(origin: Option<&Origin>) -> String {
    origin.map_or_else(|| "none (Pages only)".into(), Origin::to_string)
}

/// `YYYY-MM-DD` (UTC) for Unix seconds.
fn date(unix: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(unix)
        .map(|t| t.date().to_string())
        .unwrap_or_else(|_| unix.to_string())
}

pub(crate) async fn site_command(
    args: &Args,
    client: &Client,
    command: &SiteCommand,
) -> Result<(), ClientError> {
    match command {
        SiteCommand::Create {
            name,
            hostnames,
            origin,
            fallback_origins,
            origin_verify,
            origin_server_name,
            owner_hints,
            cache,
            https_redirect,
            canonical_hostname,
            http3,
            hsts,
        } => {
            let hsts = hsts_setting(hsts)?.flatten();
            let mut origin_tls = OriginTls::default();
            if origin_verify.is_some() || origin_server_name.is_some() {
                if !any_https(origin.as_ref(), fallback_origins) {
                    return Err(ClientError::Usage(
                        "--origin-verify and --origin-server-name need an https:// origin".into(),
                    ));
                }
                origin_tls =
                    merged_origin_tls(origin_tls, *origin_verify, origin_server_name.as_deref());
            }
            let spec = SiteSpec {
                name: name.clone(),
                hostnames: hostnames.clone(),
                origin: origin.clone(),
                origin_tls,
                owner_hints: owner_hints.value(),
                cache: cache.on(),
                cache_rules: Vec::new(),
                https_redirect: https_redirect.on(),
                canonical_hostname: canonical_hostname.clone(),
                header_rules: Vec::new(),
                fallback_origins: fallback_origins.clone(),
                rules: Vec::new(),
                http3: http3.on(),
                hsts,
                redirects: Vec::new(),
                rewrites: Vec::new(),
            };
            let site: Site = client
                .call(Method::POST, &owner_path(args, "sites"), Some(&spec))
                .await?;
            warn_unverified(&site);
            output(args, &site, || {
                println!(
                    "Site {} ({}) for {} -> {}",
                    site.name,
                    site.id,
                    site.hostnames.join(", "),
                    origin_label(site.origin.as_ref())
                );
            });
        }
        SiteCommand::List => {
            let sites: Vec<Site> = client
                .call(Method::GET, &owner_path(args, "sites"), NONE)
                .await?;
            if args.json {
                print_json(&sites);
            } else if sites.is_empty() {
                println!("no sites");
            }
            if !args.json {
                for site in sites {
                    println!(
                        "{}  {}  {}  -> {}{}",
                        site.id,
                        site.name,
                        site.hostnames.join(","),
                        origin_label(site.origin.as_ref()),
                        hints_label(site.owner_hints)
                    );
                }
            }
        }
        SiteCommand::Show { site } => {
            let site: Site = client
                .call(Method::GET, &site_path(args, site, ""), NONE)
                .await?;
            output(args, &site, || print_site(&site));
        }
        SiteCommand::Update {
            site,
            name,
            hostnames,
            origin,
            no_origin,
            fallback_origins,
            no_fallback_origins,
            origin_verify,
            origin_server_name,
            owner_hints,
            cache,
            https_redirect,
            canonical_hostname,
            http3,
            hsts,
        } => {
            let hsts = hsts_setting(hsts)?;
            // `Some(None)` removes the origin.
            let origin = if *no_origin {
                Some(None)
            } else {
                origin.clone().map(Some)
            };
            // `Some([])` removes them.
            let fallback_origins = if *no_fallback_origins {
                Some(Vec::new())
            } else {
                (!fallback_origins.is_empty()).then(|| fallback_origins.clone())
            };
            let path = site_path(args, site, "");
            // Both flags edit the site's current settings, the patch
            // replaces the whole object.
            let origin_tls = if origin_verify.is_some() || origin_server_name.is_some() {
                let current: Site = client.call(Method::GET, &path, NONE).await?;
                let after = origin.as_ref().unwrap_or(&current.origin);
                let fallbacks = fallback_origins
                    .as_ref()
                    .unwrap_or(&current.fallback_origins);
                if !any_https(after.as_ref(), fallbacks) {
                    return Err(ClientError::Usage(
                        "--origin-verify and --origin-server-name need an https:// origin".into(),
                    ));
                }
                Some(merged_origin_tls(
                    current.origin_tls,
                    *origin_verify,
                    origin_server_name.as_deref(),
                ))
            } else {
                None
            };
            let patch = SitePatch {
                name: name.clone(),
                hostnames: (!hostnames.is_empty()).then(|| hostnames.clone()),
                origin,
                origin_tls,
                owner_hints: owner_hints.map(Hints::value),
                cache: cache.map(Switch::on),
                cache_rules: None,
                https_redirect: https_redirect.map(Switch::on),
                // `""` removes it.
                canonical_hostname: canonical_hostname
                    .as_ref()
                    .map(|name| (!name.is_empty()).then(|| name.clone())),
                header_rules: None,
                fallback_origins,
                rules: None,
                http3: http3.map(Switch::on),
                hsts,
                redirects: None,
                rewrites: None,
            };
            let site: Site = client.call(Method::PATCH, &path, Some(&patch)).await?;
            warn_unverified(&site);
            output(args, &site, || print_site(&site));
        }
        SiteCommand::Delete { site } => {
            client
                .call_empty(Method::DELETE, &site_path(args, site, ""), NONE)
                .await?;
            if !args.json {
                println!("Site {site} deleted");
            }
        }
        SiteCommand::Unlink { site } => {
            let path = site_path(args, site, "/managed");
            let s: Site = client.call(Method::DELETE, &path, NONE).await?;
            output(args, &s, || {
                println!("Site {site} is no longer managed by its project file");
            });
        }
        SiteCommand::CacheRule(command) => cache_rule_command(args, client, command).await?,
        SiteCommand::HeaderRule(command) => header_rule_command(args, client, command).await?,
        SiteCommand::Rule(command) => access_rule_command(args, client, command).await?,
        SiteCommand::Route(command) => route_command(args, client, command).await?,
    }
    Ok(())
}

async fn cache_rule_command(
    args: &Args,
    client: &Client,
    command: &CacheRuleCommand,
) -> Result<(), ClientError> {
    let (CacheRuleCommand::Add { site, .. }
    | CacheRuleCommand::Remove { site, .. }
    | CacheRuleCommand::List { site }) = command;
    let path = site_path(args, site, "");
    let current: Site = client.call(Method::GET, &path, NONE).await?;
    let mut rules = current.cache_rules.clone();
    match command {
        CacheRuleCommand::List { .. } => {
            output(args, &rules, || print_rules(&rules));
            return Ok(());
        }
        CacheRuleCommand::Add {
            path: pattern,
            action,
            position,
            ..
        } => {
            let action: mycel_cache::Action = action
                .parse()
                .map_err(|err: String| ClientError::Usage(err))?;
            let rule = mycel_cache::Rule {
                path: pattern.clone(),
                action,
            };
            insert_at(&mut rules, *position, rule);
        }
        CacheRuleCommand::Remove { position, .. } => {
            remove_at(&mut rules, *position, "rule")?;
        }
    }
    let patch = SitePatch {
        cache_rules: Some(rules),
        ..SitePatch::default()
    };
    let site: Site = client.call(Method::PATCH, &path, Some(&patch)).await?;
    output(args, &site.cache_rules, || print_rules(&site.cache_rules));
    Ok(())
}

fn print_rules(rules: &[mycel_cache::Rule]) {
    print_numbered(
        rules,
        "no cache rules (only the origin's headers count)",
        "TTL",
        |rule| &rule.path,
        |rule| rule.action.to_string(),
    );
}

/// Puts `item` at the 1-based `position` (at most one past the end), or
/// at the end.
fn insert_at<T>(items: &mut Vec<T>, position: Option<usize>, item: T) {
    let at = position.map_or(items.len(), |p| p.saturating_sub(1).min(items.len()));
    items.insert(at, item);
}

/// Removes the item at the 1-based `position`; `noun` names one in the
/// error.
fn remove_at<T>(items: &mut Vec<T>, position: usize, noun: &str) -> Result<(), ClientError> {
    if position == 0 || position > items.len() {
        return Err(ClientError::Usage(format!(
            "no {noun} {position} ({} {noun}s)",
            items.len()
        )));
    }
    items.remove(position - 1);
    Ok(())
}

/// A table of `items`, numbered from 1: their path and `column`; `empty`
/// without any.
fn print_numbered<T>(
    items: &[T],
    empty: &str,
    column: &str,
    path: impl Fn(&T) -> &str,
    value: impl Fn(&T) -> String,
) {
    if items.is_empty() {
        println!("{empty}");
        return;
    }
    let width = items
        .iter()
        .map(|i| path(i).len())
        .max()
        .unwrap_or(4)
        .max(4);
    println!("#  {:width$}  {column}", "PATH");
    for (i, item) in items.iter().enumerate() {
        println!("{:<2} {:width$}  {}", i + 1, path(item), value(item));
    }
}

async fn header_rule_command(
    args: &Args,
    client: &Client,
    command: &HeaderRuleCommand,
) -> Result<(), ClientError> {
    let (HeaderRuleCommand::Add { site, .. }
    | HeaderRuleCommand::Remove { site, .. }
    | HeaderRuleCommand::List { site }) = command;
    let path = site_path(args, site, "");
    let current: Site = client.call(Method::GET, &path, NONE).await?;
    let mut rules = current.header_rules.clone();
    match command {
        HeaderRuleCommand::List { .. } => {
            output(args, &rules, || print_header_rules(&rules));
            return Ok(());
        }
        HeaderRuleCommand::Add {
            path: pattern,
            set,
            remove,
            position,
            ..
        } => {
            let mut rule = HeaderRule {
                path: pattern.clone(),
                set: Default::default(),
                remove: remove.clone(),
            };
            for entry in set {
                let (name, value) = entry.split_once(':').ok_or_else(|| {
                    ClientError::Usage(format!("--set {entry:?}: expected `Name: value`"))
                })?;
                rule.set
                    .insert(name.trim().to_owned(), value.trim().to_owned());
            }
            let rule = rule.normalize();
            rule.check().map_err(ClientError::Usage)?;
            insert_at(&mut rules, *position, rule);
        }
        HeaderRuleCommand::Remove { position, .. } => {
            remove_at(&mut rules, *position, "rule")?;
        }
    }
    let patch = SitePatch {
        header_rules: Some(rules),
        ..SitePatch::default()
    };
    let site: Site = client.call(Method::PATCH, &path, Some(&patch)).await?;
    output(args, &site.header_rules, || {
        print_header_rules(&site.header_rules)
    });
    Ok(())
}

fn print_header_rules(rules: &[HeaderRule]) {
    print_numbered(
        rules,
        "no header rules (responses keep the origin's headers)",
        "HEADERS",
        |rule| &rule.path,
        header_actions,
    );
}

/// `set x-robots-tag: noindex; remove server`.
fn header_actions(rule: &HeaderRule) -> String {
    rule.set
        .iter()
        .map(|(name, value)| format!("set {name}: {value}"))
        .chain(rule.remove.iter().map(|name| format!("remove {name}")))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The conditions and the action of `mycel site rule add`.
struct AccessRuleArgs<'a> {
    path: &'a str,
    methods: &'a [String],
    ips: &'a [String],
    countries: &'a [String],
    user_agent: Option<&'a str>,
    block: bool,
    allow: bool,
    rate: Option<&'a Rate>,
}

/// The rule `mycel site rule add` describes, normalized and checked.
fn access_rule(args: AccessRuleArgs<'_>) -> Result<AccessRule, ClientError> {
    let action = match (args.block, args.allow, args.rate) {
        (true, false, None) => AccessAction::Block,
        (false, true, None) => AccessAction::Allow,
        (false, false, Some(_)) => AccessAction::RateLimit,
        _ => {
            return Err(ClientError::Usage(
                "one of --block, --allow or --rate".into(),
            ));
        }
    };
    let rule = AccessRule {
        methods: args.methods.to_vec(),
        ips: args.ips.to_vec(),
        countries: args.countries.to_vec(),
        user_agent: args.user_agent.map(str::to_owned),
        rate: args.rate.cloned(),
        ..AccessRule::new(args.path, action)
    }
    .normalize();
    rule.check().map_err(ClientError::Usage)?;
    Ok(rule)
}

async fn access_rule_command(
    args: &Args,
    client: &Client,
    command: &AccessRuleCommand,
) -> Result<(), ClientError> {
    let (AccessRuleCommand::Add { site, .. }
    | AccessRuleCommand::Remove { site, .. }
    | AccessRuleCommand::List { site }) = command;
    let path = site_path(args, site, "");
    let current: Site = client.call(Method::GET, &path, NONE).await?;
    let mut rules = current.rules.clone();
    match command {
        AccessRuleCommand::List { .. } => {
            output(args, &rules, || print_access_rules(&rules));
            return Ok(());
        }
        AccessRuleCommand::Add {
            path: pattern,
            methods,
            ips,
            countries,
            user_agent,
            block,
            allow,
            rate,
            position,
            ..
        } => {
            let rule = access_rule(AccessRuleArgs {
                path: pattern,
                methods,
                ips,
                countries,
                user_agent: user_agent.as_deref(),
                block: *block,
                allow: *allow,
                rate: rate.as_ref(),
            })?;
            insert_at(&mut rules, *position, rule);
        }
        AccessRuleCommand::Remove { position, .. } => {
            remove_at(&mut rules, *position, "rule")?;
        }
    }
    let patch = SitePatch {
        rules: Some(rules),
        ..SitePatch::default()
    };
    let site: Site = client.call(Method::PATCH, &path, Some(&patch)).await?;
    output(args, &site.rules, || print_access_rules(&site.rules));
    Ok(())
}

fn print_access_rules(rules: &[AccessRule]) {
    print_numbered(
        rules,
        "no access rules (every request goes through)",
        "RULE",
        |rule| &rule.path,
        access_summary,
    );
}

/// `rate 10/min  POST  ip 203.0.113.0/24  country DE,FR  agent "curl"`.
fn access_summary(rule: &AccessRule) -> String {
    let mut parts = vec![match (rule.action, &rule.rate) {
        (AccessAction::Block, _) => "block".to_owned(),
        (AccessAction::Allow, _) => "allow".to_owned(),
        (AccessAction::RateLimit, Some(rate)) => format!("rate {rate}"),
        (AccessAction::RateLimit, None) => "rate ?".to_owned(),
        (AccessAction::Unknown, _) => "unknown action".to_owned(),
    }];
    if !rule.methods.is_empty() {
        parts.push(rule.methods.join(","));
    }
    if !rule.ips.is_empty() {
        parts.push(format!("ip {}", rule.ips.join(",")));
    }
    if !rule.countries.is_empty() {
        parts.push(format!("country {}", rule.countries.join(",")));
    }
    if let Some(agent) = &rule.user_agent {
        parts.push(format!("agent {agent:?}"));
    }
    if let Some(unknown) = rule.unknown() {
        parts.push(format!("(newer: {unknown})"));
    }
    parts.join("  ")
}

async fn route_command(
    args: &Args,
    client: &Client,
    command: &RouteCommand,
) -> Result<(), ClientError> {
    let (RouteCommand::Add { site, .. }
    | RouteCommand::Remove { site, .. }
    | RouteCommand::List { site }) = command;
    let path = site_path(args, site, "/routes");
    let Routes { mut routes } = client.call(Method::GET, &path, NONE).await?;
    match command {
        RouteCommand::List { .. } => {
            output(args, &routes, || print_routes(&routes));
            return Ok(());
        }
        RouteCommand::Add {
            path: pattern,
            target,
            position,
            ..
        } => {
            let route = Route {
                path: pattern.clone(),
                target: *target,
            };
            route.check().map_err(ClientError::Usage)?;
            insert_at(&mut routes, *position, route);
        }
        RouteCommand::Remove { position, .. } => {
            remove_at(&mut routes, *position, "route")?;
        }
    }
    let stored: Routes = client
        .call(Method::PUT, &path, Some(&Routes { routes }))
        .await?;
    output(args, &stored.routes, || print_routes(&stored.routes));
    Ok(())
}

fn print_routes(routes: &[Route]) {
    print_numbered(
        routes,
        "no routes (the Pages version serves the site if it has one, else the origin)",
        "TARGET",
        |route| &route.path,
        |route| route.target.to_string(),
    );
}

pub(crate) async fn cache_command(
    args: &Args,
    client: &Client,
    command: &CacheCommand,
) -> Result<(), ClientError> {
    let CacheCommand::Purge {
        site,
        url,
        prefix,
        tag,
    } = command;
    let spec = PurgeSpec {
        url: url.clone(),
        prefix: prefix.clone(),
        tag: tag.clone(),
    };
    let path = site_path(args, site, "/purge");
    let purge: Purge = client.call(Method::POST, &path, Some(&spec)).await?;
    output(args, &purge, || {
        let what = match (url, prefix, tag) {
            (Some(url), _, _) => url.clone(),
            (_, Some(prefix), _) => format!("{prefix}*"),
            (_, _, Some(tag)) => format!("tag {tag}"),
            _ => "everything".into(),
        };
        println!(
            "Purge of {what} on site {site} recorded (version {}); edges apply it with their next \
             update",
            purge.version
        );
    });
    Ok(())
}

fn hints_label(hints: Option<bool>) -> &'static str {
    match hints {
        None => "",
        Some(true) => "  [owner hints on]",
        Some(false) => "  [owner hints off]",
    }
}

fn print_site(site: &Site) {
    println!("{} ({})", site.name, site.id);
    println!("  owner:     {}", site.owner);
    println!("  hostnames: {}", site.hostnames.join(", "));
    println!("  origin:    {}", origin_label(site.origin.as_ref()));
    for (i, fallback) in site.fallback_origins.iter().enumerate() {
        println!("    fallback {}. {fallback}", i + 1);
    }
    if !site.origin_tls.is_default() {
        let name = site
            .origin_tls
            .server_name
            .as_ref()
            .map_or(String::new(), |name| format!(", server name {name}"));
        println!("  tls:       verify {}{name}", site.origin_tls.verify);
    }
    println!(
        "  hints:     {}",
        match site.owner_hints {
            None => "edge default",
            Some(true) => "on",
            Some(false) => "off",
        }
    );
    println!("  cache:     {}", if site.cache { "on" } else { "off" });
    for (i, rule) in site.cache_rules.iter().enumerate() {
        println!("    {}. {}  {}", i + 1, rule.path, rule.action);
    }
    println!(
        "  https:     {}",
        if site.https_redirect {
            "HTTP redirected"
        } else {
            "HTTP served"
        }
    );
    if let Some(canonical) = &site.canonical_hostname {
        println!("  canonical: {canonical} (the other names redirect there)");
    }
    println!("  http3:     {}", if site.http3 { "on" } else { "off" });
    match &site.hsts {
        None => println!("  hsts:      off"),
        Some(hsts) => println!("  hsts:      {}", hsts.header_value()),
    }
    if !site.header_rules.is_empty() {
        println!("  headers:");
        for (i, rule) in site.header_rules.iter().enumerate() {
            println!("    {}. {}  {}", i + 1, rule.path, header_actions(rule));
        }
    }
    if !site.rules.is_empty() {
        println!("  access:");
        for (i, rule) in site.rules.iter().enumerate() {
            println!("    {}. {}  {}", i + 1, rule.path, access_summary(rule));
        }
    }
    if !site.routes.is_empty() {
        println!("  routes:");
        for (i, route) in site.routes.iter().enumerate() {
            println!("    {}. {}  {}", i + 1, route.path, route.target);
        }
    }
    for line in rule_lines(&site.redirects, &site.rewrites) {
        println!("{line}");
    }
    if let Some(managed) = &site.managed {
        println!(
            "  managed:   by its project file (last deploy {} by {}; `mycel site unlink` for \
             plain changes)",
            format_time(managed.at),
            managed.by
        );
    }
    println!("  updated:   {}", format_time(site.updated_at));
    print_dns01("  dns-01:    ", &site.dns01);
}

/// The `site show` lines of a site's redirects and rewrites, one per rule
/// (none without rules).
fn rule_lines(redirects: &[Redirect], rewrites: &[Rewrite]) -> Vec<String> {
    let redirects = redirects.iter().map(|redirect| {
        format!(
            "  redirect:  {} -> {} ({})",
            redirect.source,
            redirect.destination,
            redirect.status_code()
        )
    });
    let rewrites = rewrites
        .iter()
        .map(|rewrite| format!("  rewrite:   {} -> {}", rewrite.source, rewrite.destination));
    redirects.chain(rewrites).collect()
}

/// The HSTS setting the options ask for: `None` = not mentioned, `Some(None)`
/// = off, `Some(Some(_))` = on with these settings (what is not given takes
/// its default).
fn hsts_setting(args: &HstsArgs) -> Result<Option<Option<Hsts>>, ClientError> {
    let details = args.hsts_max_age.is_some() || args.hsts_include_subdomains || args.hsts_preload;
    match args.hsts {
        Some(Switch::Off) if details => Err(ClientError::Usage(
            "--hsts off conflicts with the other --hsts-* options".into(),
        )),
        Some(Switch::Off) => Ok(Some(None)),
        Some(Switch::On) | None if details => Ok(Some(Some(Hsts {
            max_age: args.hsts_max_age.unwrap_or(Hsts::default().max_age),
            include_subdomains: args.hsts_include_subdomains,
            preload: args.hsts_preload,
        }))),
        Some(Switch::On) => Ok(Some(Some(Hsts::default()))),
        None => Ok(None),
    }
}

/// `current` with the flags applied (`""` clears the server name).
fn merged_origin_tls(
    current: OriginTls,
    verify: Option<OriginVerify>,
    server_name: Option<&str>,
) -> OriginTls {
    OriginTls {
        verify: verify.unwrap_or(current.verify),
        server_name: match server_name {
            Some("") => None,
            Some(name) => Some(name.to_owned()),
            None => current.server_name,
        },
    }
}

/// A site that accepts any certificate of its origin says so on stderr.
fn warn_unverified(site: &Site) {
    if any_https(site.origin.as_ref(), &site.fallback_origins)
        && site.origin_tls.verify == OriginVerify::None
    {
        eprintln!(
            "mycel: warning: origin certificate not checked: anyone on the path can read and \
             change the traffic"
        );
    }
}

/// The CNAMEs wildcard names need, as a DNS admin would write them: the
/// first after `label`, the others aligned below.
fn print_dns01(label: &str, delegations: &[Dns01Delegation]) {
    for (i, d) in delegations.iter().enumerate() {
        let lead = if i == 0 {
            label.to_owned()
        } else {
            " ".repeat(label.len())
        };
        println!("{lead}{}. CNAME {}.", d.name, d.target);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(hsts: Option<Switch>, max_age: Option<u32>, sub: bool, preload: bool) -> HstsArgs {
        HstsArgs {
            hsts,
            hsts_max_age: max_age,
            hsts_include_subdomains: sub,
            hsts_preload: preload,
        }
    }

    #[test]
    fn rule_lines_show_status_and_target() {
        let redirect = |source: &str, permanent, status| Redirect {
            source: source.into(),
            destination: "/new/:splat".into(),
            permanent,
            status,
        };
        let redirects = [
            redirect("/old/*", true, None),
            redirect("/tmp/*", false, None),
            redirect("/moved/*", true, Some(302)),
        ];
        let rewrites = [Rewrite {
            source: "/app/*".into(),
            destination: "/index.html".into(),
        }];
        assert_eq!(
            rule_lines(&redirects, &rewrites),
            [
                "  redirect:  /old/* -> /new/:splat (308)",
                "  redirect:  /tmp/* -> /new/:splat (307)",
                "  redirect:  /moved/* -> /new/:splat (302)",
                "  rewrite:   /app/* -> /index.html",
            ]
        );
        assert!(rule_lines(&[], &[]).is_empty());
    }

    fn site_command(argv: &[&str]) -> Result<SiteCommand, String> {
        use clap::Parser;

        let argv = ["mycel", "site"].iter().chain(argv);
        match Args::try_parse_from(argv)
            .map_err(|err| err.to_string())?
            .command
        {
            Some(super::super::args::Command::Site(command)) => Ok(command),
            _ => unreachable!("a site command"),
        }
    }

    fn rule_add(argv: &[&str]) -> Result<AccessRule, String> {
        let argv: Vec<&str> = ["rule", "add"].iter().chain(argv).copied().collect();
        let SiteCommand::Rule(AccessRuleCommand::Add {
            path,
            methods,
            ips,
            countries,
            user_agent,
            block,
            allow,
            rate,
            ..
        }) = site_command(&argv)?
        else {
            panic!("not a rule add");
        };
        access_rule(AccessRuleArgs {
            path: &path,
            methods: &methods,
            ips: &ips,
            countries: &countries,
            user_agent: user_agent.as_deref(),
            block,
            allow,
            rate: rate.as_ref(),
        })
        .map_err(|err| err.to_string())
    }

    #[test]
    fn rule_add_parses() {
        let rule = rule_add(&["web", "/login", "--rate", "10/min", "--method", "post"]).unwrap();
        assert_eq!(rule.path, "/login");
        assert_eq!(rule.action, AccessAction::RateLimit);
        let rate = rule.rate.as_ref().unwrap();
        assert_eq!((rate.to_string(), rate.period), ("10/min".into(), 60));
        assert_eq!(rule.methods, ["POST"]);
        let rule = rule_add(&["web", "--rate", "20/30s"]).unwrap();
        assert_eq!(
            (rule.path.as_str(), rule.rate.as_ref().unwrap().period),
            ("*", 30)
        );

        let rule = rule_add(&["web", "--country", "xx", "--block"]).unwrap();
        assert_eq!(rule.path, "*");
        assert_eq!(rule.countries, ["XX"]);
        assert_eq!(rule.action, AccessAction::Block);
        let rule = rule_add(&[
            "web",
            "/admin/*",
            "--ip",
            "203.0.113.9/24",
            "--user-agent",
            "curl",
            "--allow",
        ])
        .unwrap();
        assert_eq!(rule.ips, ["203.0.113.0/24"]);
        assert_eq!(rule.user_agent.as_deref(), Some("curl"));
        assert_eq!(
            access_summary(&rule),
            r#"allow  ip 203.0.113.0/24  agent "curl""#
        );

        // Exactly one action; rates and addresses are checked.
        for bad in [
            &["web", "/x"][..],
            &["web", "--block", "--allow"],
            &["web", "--block", "--rate", "1/s"],
            &["web", "--rate", "ten/min"],
            &["web", "--rate", "0/min"],
            &["web", "--ip", "300.1.1.1", "--block"],
            &["web", "--country", "DEU", "--block"],
        ] {
            assert!(rule_add(bad).is_err(), "{bad:?}");
        }
        assert!(matches!(
            site_command(&["rule", "rm", "web", "2"]).unwrap(),
            SiteCommand::Rule(AccessRuleCommand::Remove { position: 2, .. })
        ));
    }

    #[test]
    fn fallback_origin_flags() {
        let SiteCommand::Create {
            fallback_origins, ..
        } = site_command(&[
            "create",
            "web",
            "--hostname",
            "a.example",
            "--origin",
            "tunnel:main",
            "--fallback-origin",
            "https://b.example",
            "--fallback-origin",
            "tunnel:spare",
        ])
        .unwrap()
        else {
            panic!("not a site create");
        };
        assert_eq!(
            fallback_origins
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["https://b.example", "tunnel:spare"]
        );
        let SiteCommand::Update {
            no_fallback_origins,
            fallback_origins,
            ..
        } = site_command(&["update", "web", "--no-fallback-origins"]).unwrap()
        else {
            panic!("not a site update");
        };
        assert!(no_fallback_origins && fallback_origins.is_empty());
        assert!(
            site_command(&[
                "update",
                "web",
                "--fallback-origin",
                "http://c.example",
                "--no-fallback-origins",
            ])
            .is_err()
        );
        assert!(site_command(&["update", "web", "--fallback-origin", "c"]).is_err());
    }

    #[test]
    fn hsts_options_make_one_setting() {
        let none = hsts_setting(&args(None, None, false, false)).unwrap();
        assert_eq!(none, None, "not mentioned: stays");
        let off = hsts_setting(&args(Some(Switch::Off), None, false, false)).unwrap();
        assert_eq!(off, Some(None));
        let on = hsts_setting(&args(Some(Switch::On), None, false, false)).unwrap();
        assert_eq!(on, Some(Some(Hsts::default())));
        let implied = hsts_setting(&args(None, Some(60), true, false)).unwrap();
        assert_eq!(
            implied,
            Some(Some(Hsts {
                max_age: 60,
                include_subdomains: true,
                preload: false,
            }))
        );
        let preload = hsts_setting(&args(Some(Switch::On), None, false, true)).unwrap();
        assert_eq!(
            preload,
            Some(Some(Hsts {
                preload: true,
                ..Hsts::default()
            }))
        );
        assert!(hsts_setting(&args(Some(Switch::Off), Some(1), false, false)).is_err());
        assert!(hsts_setting(&args(Some(Switch::Off), None, true, false)).is_err());
    }
}
