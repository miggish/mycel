//! `mycel token`.

use http::Method;
use mycel::{
    api::{CreatedToken, TokenRequest},
    client::{Client, ClientError},
    store::ApiToken,
};

use super::{
    args::{Args, TokenCommand},
    output::{NONE, format_time, output, owner_path, print_json, seg},
};

pub(crate) async fn token_command(
    args: &Args,
    client: &Client,
    command: &TokenCommand,
) -> Result<(), ClientError> {
    match command {
        TokenCommand::Create {
            name,
            scopes,
            any_owner,
            expires_in,
        } => {
            let request = TokenRequest {
                name: name.clone(),
                scopes: scopes.clone(),
                owner: None,
                expires_at: None,
                expires_in: *expires_in,
            };
            let path = if *any_owner {
                "/v1/tokens".to_owned()
            } else {
                owner_path(args, "tokens")
            };
            let created: CreatedToken = client.call(Method::POST, &path, Some(&request)).await?;
            if args.json {
                print_json(&created);
                return Ok(());
            }
            println!(
                "Token {} ({}) for {}: {}",
                created.token.name,
                created.token.id,
                created
                    .token
                    .owner
                    .as_deref()
                    .map_or("any owner".to_owned(), |o| format!("owner {o}")),
                scopes_label(&created.token)
            );
            if let Some(at) = created.token.expires_at {
                println!("Expires {}", format_time(at));
            }
            println!();
            println!("Shown only now; keep it secret:");
            println!("  {}", created.secret);
        }
        TokenCommand::List { all_owners } => {
            let path = if *all_owners {
                "/v1/tokens".to_owned()
            } else {
                owner_path(args, "tokens")
            };
            let tokens: Vec<ApiToken> = client.call(Method::GET, &path, NONE).await?;
            if args.json {
                print_json(&tokens);
                return Ok(());
            }
            if tokens.is_empty() {
                println!("no tokens");
            }
            for token in tokens {
                let status = if let Some(at) = token.revoked_at {
                    format!("revoked {}", format_time(at))
                } else if token.expires_at.is_some_and(|at| at <= mycel::store::now()) {
                    "expired".to_owned()
                } else {
                    token.last_used_at.map_or("never used".to_owned(), |at| {
                        format!("used {}", format_time(at))
                    })
                };
                println!(
                    "{}  {}  {}  {}  [{status}]",
                    token.id,
                    token.name,
                    token.owner.as_deref().unwrap_or("any owner"),
                    scopes_label(&token),
                );
            }
        }
        TokenCommand::Revoke { id, all_owners } => {
            let path = if *all_owners {
                format!("/v1/tokens/{}", seg(id))
            } else {
                owner_path(args, &format!("tokens/{}", seg(id)))
            };
            let token: ApiToken = client.call(Method::DELETE, &path, NONE).await?;
            output(args, &token, || {
                println!("Token {} ({}) revoked", token.name, token.id)
            });
        }
    }
    Ok(())
}

fn scopes_label(token: &ApiToken) -> String {
    token
        .scopes
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

/// `90d`, `12h`, `30m`, `45s` or plain seconds.
pub(crate) fn parse_duration(text: &str) -> Result<i64, String> {
    let (number, unit) = match text.char_indices().last() {
        Some((i, c)) if c.is_ascii_alphabetic() => (&text[..i], c),
        _ => (text, 's'),
    };
    let factor = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        _ => return Err(format!("unknown unit in {text:?}: use s, m, h or d")),
    };
    let number: i64 = number
        .parse()
        .map_err(|_| format!("bad duration {text:?}"))?;
    if number <= 0 {
        return Err("a duration must be positive".into());
    }
    number
        .checked_mul(factor)
        .ok_or_else(|| format!("duration {text:?} is too long"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90d"), Ok(90 * 86_400));
        assert_eq!(parse_duration("12h"), Ok(12 * 3600));
        assert_eq!(parse_duration("30"), Ok(30));
        assert!(parse_duration("0").is_err());
        assert!(parse_duration("1w").is_err());
        assert!(parse_duration("h").is_err());
    }
}
