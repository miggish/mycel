//! `mycel deploy`: the shared deploy code of `mycel-api` over the CLI's own
//! client (a remote API, the local socket or the store in-process).

use bytes::Bytes;
use http::Method;
pub use mycel_api::deploy::{
    Assets, DeployError, Deployed, LocalFile, Project, collect_files, list_files, load_project,
    output_dir,
};
use mycel_api::{
    deploy::PagesBackend,
    types::{PagesCommit, PagesMissing, PagesVersion},
};
use serde::Serialize;

use crate::client::{Client, ClientError};

/// The Pages routes of one site through the CLI's client.
struct Backend<'a> {
    client: &'a Client,
    /// `/v1/owners/{owner}/sites/{site}/pages`.
    base: &'a str,
}

impl PagesBackend for Backend<'_> {
    type Error = ClientError;

    async fn missing(&self, hashes: &[String]) -> Result<Vec<String>, ClientError> {
        /// Serializes as [`mycel_api::types::PagesMissingRequest`], without
        /// copying the hashes.
        #[derive(Serialize)]
        struct Body<'a> {
            hashes: &'a [String],
        }
        let request = Body { hashes };
        let missing: PagesMissing = self
            .client
            .call(
                Method::POST,
                &format!("{}/missing", self.base),
                Some(&request),
            )
            .await?;
        Ok(missing.missing)
    }

    async fn put_blob(&self, hash: &str, data: Bytes) -> Result<(), ClientError> {
        self.client
            .send_bytes(
                Method::PUT,
                &format!("{}/blobs/{hash}", self.base),
                Some(("application/octet-stream", data)),
            )
            .await
            .map(drop)
    }

    async fn commit(&self, commit: PagesCommit) -> Result<PagesVersion, ClientError> {
        self.client
            .call(
                Method::POST,
                &format!("{}/versions", self.base),
                Some(&commit),
            )
            .await
    }
}

/// Uploads what the API lacks, then commits and activates the version.
/// `base` is `/v1/owners/{owner}/sites/{site}/pages`.
pub async fn deploy(
    client: &Client,
    base: &str,
    files: &[LocalFile],
    assets: &Assets,
) -> Result<Deployed, DeployError<ClientError>> {
    mycel_api::deploy::deploy(&Backend { client, base }, files, assets).await
}
