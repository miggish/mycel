//! `mycel owner`.

use http::{Method, StatusCode};
use mycel::client::{Client, ClientError};
use mycel_api::types::{
    EffectiveLimits, Me, Owner, OwnerLimitsView, OwnerState, OwnerStateKind, OwnerStateSpec,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};

use super::{
    args::{Args, Limit, OwnerCommand, OwnerStateArg},
    output::{NONE, format_time, output, seg},
};

pub(crate) async fn owner_command(
    args: &Args,
    client: &Client,
    command: &OwnerCommand,
) -> Result<(), ClientError> {
    match command {
        OwnerCommand::Show { name } => {
            let path = format!("/v1/owners/{}", seg(name));
            let owner: Owner = call(client, Need::Read(name), Method::GET, &path, NONE).await?;
            output(args, &owner, || {
                print_state(&owner.state);
                print_limits(&owner.limits);
            });
        }
        OwnerCommand::List { state } => {
            let path = match state {
                None => "/v1/owner-states".to_owned(),
                Some(OwnerStateArg::Active) => {
                    return Err(ClientError::Usage(
                        "active owners are not listed: use `--state frozen` or `--state paused`"
                            .into(),
                    ));
                }
                Some(state) => format!("/v1/owner-states?state={}", kind(*state)),
            };
            let owners: Vec<OwnerState> =
                call(client, Need::AnyOwner("list"), Method::GET, &path, NONE).await?;
            output(args, &owners, || {
                if owners.is_empty() {
                    println!("no frozen or paused owners");
                }
                for owner in &owners {
                    println!("{}", state_line(owner));
                }
            });
        }
        OwnerCommand::State {
            name,
            state: None,
            reason: _,
        } => {
            let path = format!("/v1/owners/{}", seg(name));
            let owner: Owner = call(client, Need::Read(name), Method::GET, &path, NONE).await?;
            output(args, &owner.state, || print_state(&owner.state));
        }
        OwnerCommand::State {
            name,
            state: Some(state),
            reason,
        } => {
            let spec = OwnerStateSpec {
                state: kind(*state),
                reason: reason.clone(),
            };
            let path = format!("/v1/owners/{}/state", seg(name));
            let set: OwnerState = call(
                client,
                Need::AnyOwner("state"),
                Method::PUT,
                &path,
                Some(&spec),
            )
            .await?;
            output(args, &set, || print_state(&set));
        }
        OwnerCommand::Limits {
            name,
            max_sites,
            max_tunnels,
            pages_storage,
            reset,
        } => {
            let path = format!("/v1/owners/{}/limits", seg(name));
            let setting =
                *reset || max_sites.is_some() || max_tunnels.is_some() || pages_storage.is_some();
            if !setting {
                let view: OwnerLimitsView =
                    call(client, Need::Read(name), Method::GET, &path, NONE).await?;
                output(args, &view, || print_limits(&view));
                return Ok(());
            }
            let need = Need::AnyOwner("limits");
            let limits = if *reset {
                Value::Object(Map::new())
            } else {
                let current: Value = call(client, need, Method::GET, &path, NONE).await?;
                let overrides = match current.get("overrides") {
                    Some(Value::Object(map)) => map.clone(),
                    _ => Map::new(),
                };
                merge_limits(overrides, *max_sites, *max_tunnels, *pages_storage)
            };
            let view: OwnerLimitsView =
                call(client, need, Method::PUT, &path, Some(&limits)).await?;
            output(args, &view, || print_limits(&view));
        }
    }
    Ok(())
}

fn kind(state: OwnerStateArg) -> OwnerStateKind {
    match state {
        OwnerStateArg::Active => OwnerStateKind::Active,
        OwnerStateArg::Frozen => OwnerStateKind::Frozen,
        OwnerStateArg::Paused => OwnerStateKind::Paused,
    }
}

/// `acme: frozen since 2026-11-16 14:03 UTC (reason: abuse report)`.
fn state_line(state: &OwnerState) -> String {
    let mut line = format!("{}: {}", state.owner, state.state);
    if let Some(since) = state.since {
        line.push_str(&format!(" since {}", format_time(since)));
    }
    if let Some(reason) = &state.reason {
        line.push_str(&format!(" (reason: {reason})"));
    }
    line
}

fn print_state(state: &OwnerState) {
    println!("{}", state_line(state));
}

fn print_limits(view: &OwnerLimitsView) {
    let EffectiveLimits {
        pages_storage,
        max_sites,
        max_tunnels,
    } = view.effective;
    let own = &view.overrides;
    let count = |limit: Option<u64>| limit.map_or("unlimited".to_owned(), |n| n.to_string());
    let source = |own: Option<u64>| if own.is_some() { "own" } else { "default" };
    println!("Limits of {} (used of effective):", view.owner);
    println!(
        "  sites          {} of {} ({})",
        view.used.sites,
        count(max_sites),
        source(own.max_sites)
    );
    println!(
        "  tunnels        {} of {} ({})",
        view.used.tunnels,
        count(max_tunnels),
        source(own.max_tunnels)
    );
    println!(
        "  pages storage  {} of {} ({})",
        bytes_binary(view.used.pages_stored),
        bytes_binary(pages_storage),
        source(own.pages_storage)
    );
}

/// `overrides` (as the API sent them) with the given options applied;
/// every other key, also one this CLI does not know, stays as it is.
fn merge_limits(
    mut overrides: Map<String, Value>,
    max_sites: Option<Limit>,
    max_tunnels: Option<Limit>,
    pages_storage: Option<Limit>,
) -> Value {
    for (key, new) in [
        ("max_sites", max_sites),
        ("max_tunnels", max_tunnels),
        ("pages_storage", pages_storage),
    ] {
        match new {
            None => {}
            Some(Limit::Default) => {
                overrides.insert(key.into(), Value::Null);
            }
            Some(Limit::Set(n)) => {
                overrides.insert(key.into(), n.into());
            }
        }
    }
    Value::Object(overrides)
}

/// `1.5 GiB`: bytes in binary units, as sizes are written in the
/// configuration and on the command line.
fn bytes_binary(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    match unit {
        0 => format!("{bytes} B"),
        _ => format!("{value:.1} {}", UNITS[unit]),
    }
}

/// What a call needs of the token, to explain a 403.
#[derive(Clone, Copy)]
enum Need<'a> {
    /// A token for any owner (or the socket): setting, listing.
    AnyOwner(&'a str),
    /// A token that may read this owner.
    Read(&'a str),
}

/// Calls the API; a 403 for an owner-bound token becomes an explanation.
async fn call<T: DeserializeOwned>(
    client: &Client,
    need: Need<'_>,
    method: Method,
    path: &str,
    body: Option<&impl Serialize>,
) -> Result<T, ClientError> {
    match client.call(method, path, body).await {
        Err(err) if is_forbidden(&err) => {
            let me: Result<Me, _> = client.call(Method::GET, "/v1/me", NONE).await;
            match me.ok().and_then(|me| forbidden_message(need, &me)) {
                Some(message) => Err(ClientError::Usage(message)),
                None => Err(err),
            }
        }
        other => other,
    }
}

fn is_forbidden(err: &ClientError) -> bool {
    matches!(err, ClientError::Api { status, code, .. }
        if *status == StatusCode::FORBIDDEN && code == "forbidden")
}

/// Why a token bound to an owner was refused; `None` for other tokens,
/// whose refusal (a missing scope) the API's own message explains.
fn forbidden_message(need: Need<'_>, me: &Me) -> Option<String> {
    let bound = me.token.as_ref()?.owner.as_deref()?;
    match need {
        Need::AnyOwner(command) => Some(format!(
            "`mycel owner {command}` needs a token for any owner (or run it on the API node \
             without --api); this token is bound to owner {bound}. Create one there with `mycel \
             token create <name> --scope sites:write --any-owner`."
        )),
        Need::Read(owner) if owner != bound => Some(format!(
            "this token can only read owner {bound}, not {owner}; reading another owner needs a \
             token for any owner (or run it on the API node without --api)."
        )),
        Need::Read(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use mycel_api::types::Scope;

    use super::*;

    fn overrides(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn merge_replaces_only_the_given_limits() {
        let current = overrides(serde_json::json!({
            "pages_storage": 10, "max_sites": 2, "max_tunnels": null, "max_zones": 4
        }));
        let merged = merge_limits(
            current.clone(),
            Some(Limit::Set(5)),
            Some(Limit::Set(7)),
            Some(Limit::Default),
        );
        // A key this CLI does not know goes back as it came.
        assert_eq!(
            merged,
            serde_json::json!({
                "pages_storage": null, "max_sites": 5, "max_tunnels": 7, "max_zones": 4
            })
        );
        assert_eq!(
            merge_limits(current.clone(), None, None, None),
            Value::Object(current.clone())
        );
        assert_eq!(
            merge_limits(current, Some(Limit::Default), None, None)["max_sites"],
            Value::Null
        );
    }

    #[test]
    fn binary_sizes() {
        assert_eq!(bytes_binary(512), "512 B");
        assert_eq!(bytes_binary(1 << 30), "1.0 GiB");
        assert_eq!(bytes_binary(512 << 20), "512.0 MiB");
    }

    fn me(owner: Option<&str>) -> Me {
        Me {
            kind: "token".into(),
            token: Some(mycel::store::ApiToken {
                id: "t".into(),
                name: "t".into(),
                owner: owner.map(str::to_owned),
                scopes: vec![Scope::SitesRead],
                created_by: "test".into(),
                created_at: 0,
                expires_at: None,
                last_used_at: None,
                revoked_at: None,
            }),
        }
    }

    #[test]
    fn forbidden_explained_for_owner_bound_tokens() {
        let message = forbidden_message(Need::AnyOwner("state"), &me(Some("acme"))).unwrap();
        assert!(message.contains("`mycel owner state` needs a token for any owner"));
        assert!(message.contains("bound to owner acme"));
        assert!(message.contains("--any-owner"));

        let message = forbidden_message(Need::Read("other"), &me(Some("acme"))).unwrap();
        assert!(message.contains("can only read owner acme, not other"));

        // The owner's own data: the refusal is about something else.
        assert_eq!(
            forbidden_message(Need::Read("acme"), &me(Some("acme"))),
            None
        );
        // Any-owner tokens and the socket: the original error stands.
        assert_eq!(forbidden_message(Need::AnyOwner("state"), &me(None)), None);
        let local = Me {
            kind: "local".into(),
            token: None,
        };
        assert_eq!(forbidden_message(Need::AnyOwner("state"), &local), None);
    }

    #[test]
    fn only_forbidden_is_explained() {
        let api = |status, code: &str| ClientError::Api {
            status,
            code: code.into(),
            message: "m".into(),
        };
        assert!(is_forbidden(&api(StatusCode::FORBIDDEN, "forbidden")));
        assert!(!is_forbidden(&api(
            StatusCode::UNAUTHORIZED,
            "unauthorized"
        )));
        assert!(!is_forbidden(&api(StatusCode::CONFLICT, "forbidden_x")));
        assert!(!is_forbidden(&ClientError::Usage("x".into())));
    }
}
