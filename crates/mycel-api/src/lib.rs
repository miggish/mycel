//! The Mycel API (v1, JSON) for Rust: the request and response [`types`]
//! the server itself uses, and with the `client` feature a typed async
//! [`Client`].
//!
//! ```no_run
//! # #[cfg(feature = "client")]
//! # async fn example() -> Result<(), mycel_api::Error> {
//! use mycel_api::{Client, types::SiteSpec};
//!
//! let client = Client::builder("https://mycel.example.net")
//!     .token("mycel_…")
//!     .build()?;
//! let site = client
//!     .create_site(
//!         "acme",
//!         &SiteSpec {
//!             name: "web".into(),
//!             hostnames: vec!["web.example.com".into()],
//!             origin: Some("tunnel:app".parse().expect("a valid origin")),
//!             origin_tls: Default::default(),
//!             owner_hints: None,
//!             cache: true,
//!             cache_rules: Vec::new(),
//!             https_redirect: false,
//!             canonical_hostname: None,
//!             header_rules: Vec::new(),
//!             fallback_origins: Vec::new(),
//!             rules: Vec::new(),
//!             http3: true,
//!             hsts: None,
//!             redirects: Vec::new(),
//!             rewrites: Vec::new(),
//!         },
//!     )
//!     .await?;
//! println!("{} serves {:?}", site.name, site.hostnames);
//! # Ok(())
//! # }
//! ```

pub mod types;

pub mod redirects;

pub mod negotiate;

pub mod resolve;

#[cfg(feature = "client")]
mod client;

#[cfg(feature = "client")]
pub use client::{Client, ClientBuilder, Error, UploadBody};

#[cfg(feature = "deploy")]
pub mod deploy;

#[cfg(feature = "preview")]
pub mod preview;
