//! `GET /v1/info`: what this Mycel is and runs.

use axum::{Json, extract::State};
use mycel_api::types::{API_VERSION, Info, InfoAcme, info::features};

use super::{Api, ApiResult};

/// The server's version, features, operator, and where visitors' DNS
/// points.
pub(super) async fn info(State(api): State<Api>) -> ApiResult<Json<Info>> {
    Ok(Json(Info {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        api_version: API_VERSION,
        features: [
            features::ZONES,
            features::OWNER_STATE,
            features::OWNER_LIMITS,
            features::EVENTS,
            features::BRANDING,
            features::PAGES,
            features::TUNNELS,
        ]
        .map(str::to_owned)
        .to_vec(),
        operator: api.branding.operator.clone(),
        help_url: api.branding.help_url.clone(),
        edges: api.public.clone(),
        acme: InfoAcme {
            challenge_zone: api.dns01_zone.clone(),
        },
    }))
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::*;
    use crate::{
        api::Caller,
        store::{Branding, NewToken, Scope, testing},
    };

    async fn get(api: &Api, token: Option<&str>) -> (StatusCode, Value) {
        let mut request = Request::builder().uri("/v1/info");
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let mut request = request.body(Body::empty()).unwrap();
        request.extensions_mut().insert(Caller::Remote(
            "127.0.0.1:1".parse().expect("a socket address"),
        ));
        let response = api.clone().router().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn token(api: &Api) -> String {
        api.store
            .create_token(NewToken {
                name: "test".into(),
                owner: None,
                scopes: vec![Scope::SitesRead],
                expires_at: None,
                created_by: "local".into(),
            })
            .await
            .unwrap()
            .1
    }

    #[tokio::test]
    async fn info_describes_this_server() {
        let test = testing::sqlite().await;
        let api = Api::new(test.store.clone())
            .with_branding(Branding {
                operator: "Example CDN".into(),
                help_url: Some("https://help.example.com".into()),
            })
            .with_public(mycel_api::types::InfoEdges {
                ipv4: vec!["192.0.2.1".parse().unwrap()],
                ipv6: vec!["2001:db8::1".parse().unwrap()],
                target_zone: Some("edge.example.net".into()),
            })
            .with_dns01_zone(Some("acme.example.net".into()));
        let token = token(&api).await;

        let (status, _) = get(&api, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, body) = get(&api, Some(&token)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(body["api_version"], API_VERSION);
        assert_eq!(body["operator"], "Example CDN");
        assert_eq!(body["help_url"], "https://help.example.com");
        assert_eq!(
            body["edges"],
            json!({
                "ipv4": ["192.0.2.1"],
                "ipv6": ["2001:db8::1"],
                "target_zone": "edge.example.net"
            })
        );
        assert_eq!(body["acme"], json!({"challenge_zone": "acme.example.net"}));
        let info: Info = serde_json::from_value(body).unwrap();
        for feature in [
            features::ZONES,
            features::OWNER_STATE,
            features::OWNER_LIMITS,
            features::EVENTS,
            features::BRANDING,
            features::PAGES,
            features::TUNNELS,
        ] {
            assert!(info.has(feature), "{feature}");
        }
    }

    /// Without configuration: the default operator, no help link, no
    /// addresses, no challenge zone.
    #[tokio::test]
    async fn info_of_a_default_server() {
        let test = testing::sqlite().await;
        let api = Api::new(test.store.clone());
        let token = token(&api).await;
        let (status, body) = get(&api, Some(&token)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["operator"], "Mycel");
        assert!(body.get("help_url").is_none());
        assert_eq!(body["edges"], json!({"ipv4": [], "ipv6": []}));
        assert_eq!(body["acme"], json!({}));
    }
}
