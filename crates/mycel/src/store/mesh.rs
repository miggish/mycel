//! The WireGuard mesh between the edges ([`crate::mesh`]): per node its
//! link-local address (handed out by the store, or set by an admin), its
//! public key and its endpoints (reported by the node). Keyed like the
//! listeners: a remote edge's ID, or [`super::local_listener_key`] for the
//! edge in an API node's process (which has no row in `edges`). Edges get
//! it with the edge list ([`crate::sync::SyncEdge::mesh`]), so every change
//! records a listener change.

use std::{collections::HashMap, net::Ipv6Addr};

use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QuerySelect, Set,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Key, Store, StoreError,
    edges::require,
    entity::{edge, edge_listener, edge_mesh},
    kind,
    listeners::LOCAL,
    now,
};
use crate::{
    mesh::{next_free, parse_address},
    sync::MeshReport,
};

/// A node's place in the WireGuard mesh, as the admin API shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshNode {
    /// The remote edge's name, or `local:<pop>` for the edge in an API
    /// node's process.
    pub node: String,
    /// The remote edge's ID; `None` for `local:<pop>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_id: Option<Uuid>,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_v6: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_v4: Option<String>,
    pub updated_at: i64,
}

impl MeshNode {
    fn new(row: edge_mesh::Model, node: String, edge_id: Option<Uuid>) -> Self {
        Self {
            node,
            edge_id,
            address: row.address,
            public_key: row.public_key,
            endpoint_v6: row.endpoint_v6,
            endpoint_v4: row.endpoint_v4,
            updated_at: row.updated_at,
        }
    }
}

impl Store {
    /// Every node in the mesh, by name. A row whose remote edge is gone
    /// shows its key as the name and no edge ID.
    pub async fn mesh_nodes(&self) -> Result<Vec<MeshNode>, StoreError> {
        let names: HashMap<Uuid, String> = edge::Entity::find()
            .all(self.db())
            .await?
            .into_iter()
            .map(|edge| (edge.id, edge.name))
            .collect();
        let mut nodes: Vec<MeshNode> = edge_mesh::Entity::find()
            .all(self.db())
            .await?
            .into_iter()
            .map(|row| {
                let edge = Uuid::parse_str(&row.key)
                    .ok()
                    .and_then(|id| Some((id, names.get(&id)?.clone())));
                match edge {
                    Some((id, name)) => MeshNode::new(row, name, Some(id)),
                    None => {
                        let node = row.key.clone();
                        MeshNode::new(row, node, None)
                    }
                }
            })
            .collect();
        nodes.sort_by(|a, b| a.node.cmp(&b.node));
        Ok(nodes)
    }

    /// Sets the mesh address of `node` (an edge's name or ID, or
    /// `local:<pop>`). `Invalid` = not in fe80::/64, `NotFound` = no such
    /// edge, `Conflict` = another node has it.
    pub async fn set_mesh_address(
        &self,
        node: &str,
        address: &str,
    ) -> Result<MeshNode, StoreError> {
        let address = parse_address(address)
            .map_err(StoreError::Invalid)?
            .to_string();
        let mut write = self.begin_write().await?;
        let (key, name, edge_id) = match node.strip_prefix(LOCAL) {
            Some(pop) if !pop.is_empty() => (node.to_owned(), node.to_owned(), None),
            _ => {
                let edge = require(&*write, &Key::parse(node)).await?;
                (edge.id.to_string(), edge.name, Some(edge.id))
            }
        };
        check_address_free(&*write, &address, Some(&key)).await?;
        let row = match edge_mesh::Entity::find_by_id(key.clone())
            .one(&*write)
            .await?
        {
            Some(row) if row.address == address => row,
            Some(row) => {
                let mut active: edge_mesh::ActiveModel = row.into();
                active.address = Set(address);
                active.updated_at = Set(now());
                let row = active.update(&*write).await?;
                write
                    .record("", kind::LISTENER, Uuid::nil(), "update")
                    .await?;
                row
            }
            None => {
                let row = insert(&*write, &key, address).await?;
                write
                    .record("", kind::LISTENER, Uuid::nil(), "update")
                    .await?;
                row
            }
        };
        write.commit().await?;
        Ok(MeshNode::new(row, name, edge_id))
    }

    /// Stores the report of node `key` (a remote edge's ID, or
    /// [`super::local_listener_key`]); whether anything changed. A node
    /// without an address gets the first free one. `Invalid` = a bad key or
    /// endpoint, `NotFound` = no remote edge `key` (deleted meanwhile),
    /// `Conflict` = another node has that public key (unless both are
    /// local and the other has no listener: the API node's edge renamed,
    /// its row moves to `key`).
    pub async fn report_mesh(&self, key: &str, report: &MeshReport) -> Result<bool, StoreError> {
        let report = report.checked().map_err(StoreError::Invalid)?;
        // Edges report every half minute: no write lock when nothing moved.
        let stored = edge_mesh::Entity::find_by_id(key.to_owned())
            .one(self.db())
            .await?;
        if stored.is_some_and(|row| reported(&row, &report)) {
            return Ok(false);
        }
        let mut write = self.begin_write().await?;
        let current = edge_mesh::Entity::find_by_id(key.to_owned())
            .one(&*write)
            .await?;
        if current.as_ref().is_some_and(|row| reported(row, &report)) {
            return Ok(false);
        }
        // The remote edge may have been deleted meanwhile: check that it still exists, as nothing
        // would remove a row for a deleted edge.
        if !key.starts_with(LOCAL) {
            let id =
                Uuid::parse_str(key).map_err(|_| StoreError::NotFound(format!("no edge {key}")))?;
            require(&*write, &Key::Id(id)).await?;
        }
        let holder = edge_mesh::Entity::find()
            .filter(edge_mesh::Column::PublicKey.eq(report.public_key.as_str()))
            .filter(edge_mesh::Column::Key.ne(key))
            .one(&*write)
            .await?;
        let mut moved_address = None;
        if let Some(holder) = holder {
            // The edge in an API node's process under a new PoP: its old
            // key has no listener any more (the new one replaced it). One
            // that still has one is another API node with the same key.
            let renamed = key.starts_with(LOCAL)
                && holder.key.starts_with(LOCAL)
                && edge_listener::Entity::find_by_id(holder.key.clone())
                    .one(&*write)
                    .await?
                    .is_none();
            if !renamed {
                let name = node_name(&*write, &holder.key).await?;
                return Err(StoreError::Conflict(format!(
                    "node {name} has this mesh public key"
                )));
            }
            // Its row moves (deleted first: the public key and address are unique).
            edge_mesh::Entity::delete_by_id(holder.key)
                .exec(&*write)
                .await?;
            moved_address = Some(holder.address);
        }
        match current {
            Some(row) => {
                let mut active: edge_mesh::ActiveModel = row.into();
                active.public_key = Set(Some(report.public_key));
                active.endpoint_v6 = Set(report.endpoint_v6);
                active.endpoint_v4 = Set(report.endpoint_v4);
                active.updated_at = Set(now());
                active.update(&*write).await?;
            }
            None => {
                let address = match moved_address {
                    Some(address) => address,
                    None => next_free(used_addresses(&*write).await?).to_string(),
                };
                edge_mesh::ActiveModel {
                    key: Set(key.to_owned()),
                    address: Set(address),
                    public_key: Set(Some(report.public_key)),
                    endpoint_v6: Set(report.endpoint_v6),
                    endpoint_v4: Set(report.endpoint_v4),
                    updated_at: Set(now()),
                }
                .insert(&*write)
                .await?;
            }
        }
        write
            .record("", kind::LISTENER, Uuid::nil(), "update")
            .await?;
        write.commit().await?;
        Ok(true)
    }
}

/// Whether `row` already has what `report` (checked) says.
fn reported(row: &edge_mesh::Model, report: &MeshReport) -> bool {
    row.public_key.as_deref() == Some(report.public_key.as_str())
        && row.endpoint_v6 == report.endpoint_v6
        && row.endpoint_v4 == report.endpoint_v4
}

/// A new row for `key` at `address`, nothing reported yet.
async fn insert(
    db: &impl ConnectionTrait,
    key: &str,
    address: String,
) -> Result<edge_mesh::Model, StoreError> {
    Ok(edge_mesh::ActiveModel {
        key: Set(key.to_owned()),
        address: Set(address),
        public_key: Set(None),
        endpoint_v6: Set(None),
        endpoint_v4: Set(None),
        updated_at: Set(now()),
    }
    .insert(db)
    .await?)
}

/// Gives the new remote edge `key` its mesh address: `address` (canonical)
/// or the first free one. Call under the write lock.
pub(super) async fn add_node(
    db: &impl ConnectionTrait,
    key: &str,
    address: Option<String>,
) -> Result<edge_mesh::Model, StoreError> {
    let address = match address {
        Some(address) => {
            check_address_free(db, &address, None).await?;
            address
        }
        None => next_free(used_addresses(db).await?).to_string(),
    };
    insert(db, key, address).await
}

/// Moves the mesh row of `from` to `to` (a local edge's PoP renamed); drops
/// it when `to` has one already. Call under the write lock.
pub(super) async fn move_row(
    db: &impl ConnectionTrait,
    from: &str,
    to: &str,
) -> Result<(), StoreError> {
    let Some(row) = edge_mesh::Entity::find_by_id(from.to_owned())
        .one(db)
        .await?
    else {
        return Ok(());
    };
    // Deleted first: the address and public key are unique.
    edge_mesh::Entity::delete_by_id(from.to_owned())
        .exec(db)
        .await?;
    if edge_mesh::Entity::find_by_id(to.to_owned())
        .one(db)
        .await?
        .is_none()
    {
        edge_mesh::ActiveModel {
            key: Set(to.to_owned()),
            updated_at: Set(now()),
            ..row.into()
        }
        .insert(db)
        .await?;
    }
    Ok(())
}

/// `Conflict` (naming the holder) when a node other than `key` has
/// `address`.
async fn check_address_free(
    db: &impl ConnectionTrait,
    address: &str,
    key: Option<&str>,
) -> Result<(), StoreError> {
    let mut query = edge_mesh::Entity::find().filter(edge_mesh::Column::Address.eq(address));
    if let Some(key) = key {
        query = query.filter(edge_mesh::Column::Key.ne(key));
    }
    match query.one(db).await? {
        Some(holder) => {
            let name = node_name(db, &holder.key).await?;
            Err(StoreError::Conflict(format!(
                "node {name} has mesh address {address}"
            )))
        }
        None => Ok(()),
    }
}

/// The mesh addresses in use.
async fn used_addresses(db: &impl ConnectionTrait) -> Result<Vec<Ipv6Addr>, StoreError> {
    Ok(edge_mesh::Entity::find()
        .select_only()
        .column(edge_mesh::Column::Address)
        .into_tuple::<String>()
        .all(db)
        .await?
        .iter()
        .filter_map(|address| parse_address(address).ok())
        .collect())
}

/// How the admin API names node `key`: the remote edge's name, else the
/// key itself.
async fn node_name(db: &impl ConnectionTrait, key: &str) -> Result<String, StoreError> {
    let Ok(id) = Uuid::parse_str(key) else {
        return Ok(key.to_owned());
    };
    Ok(edge::Entity::find_by_id(id)
        .one(db)
        .await?
        .map_or_else(|| key.to_owned(), |edge| edge.name))
}

#[cfg(test)]
mod tests {
    use base64::{Engine, engine::general_purpose::STANDARD};

    use super::*;
    use crate::{
        store::{local_listener_key, testing},
        sync::{SyncEdge, SyncMesh},
    };

    /// Public key `n` (32 times byte `n`).
    fn public_key(n: u8) -> String {
        STANDARD.encode([n; 32])
    }

    fn report(n: u8, endpoint_v6: Option<&str>, endpoint_v4: Option<&str>) -> MeshReport {
        MeshReport {
            public_key: public_key(n),
            endpoint_v6: endpoint_v6.map(Into::into),
            endpoint_v4: endpoint_v4.map(Into::into),
        }
    }

    fn listener(pop: &str, address: &str) -> SyncEdge {
        SyncEdge {
            pop: pop.into(),
            address: address.into(),
            server_name: format!("{pop}.edge.test"),
            mesh: None,
        }
    }

    async fn node(store: &Store, node: &str) -> Option<MeshNode> {
        store
            .mesh_nodes()
            .await
            .unwrap()
            .into_iter()
            .find(|n| n.node == node)
    }

    #[tokio::test]
    async fn new_edges_get_addresses() {
        for test in testing::all().await {
            let store = &test.store;
            let (a, _) = store.create_edge("pop-a").await.unwrap();
            let mesh = a.mesh.unwrap();
            assert_eq!(mesh.address, "fe80::1");
            assert_eq!(
                (mesh.public_key, mesh.endpoint_v6, mesh.endpoint_v4),
                (None, None, None)
            );
            let (b, _) = store.create_edge("pop-b").await.unwrap();
            assert_eq!(b.mesh.unwrap().address, "fe80::2");
            let (x, _) = store
                .create_edge_with_mesh("x", Some("fe80::1:1"))
                .await
                .unwrap();
            assert_eq!(x.mesh.as_ref().unwrap().address, "fe80::1:1");
            assert_eq!(
                store.get_edge(&Key::Name("x".into())).await.unwrap().mesh,
                x.mesh
            );

            for taken in ["fe80::1:1", "fe80:0::1:0001", "FE80::1"] {
                assert!(
                    matches!(
                        store.create_edge_with_mesh("y", Some(taken)).await,
                        Err(StoreError::Conflict(_))
                    ),
                    "{taken}"
                );
            }
            match store.create_edge_with_mesh("y", Some("fe80::1")).await {
                Err(StoreError::Conflict(message)) => {
                    assert!(message.contains("pop-a"), "{message}")
                }
                other => panic!("{other:?}"),
            }
            for bad in ["2001:db8::1", "fe80::", "junk"] {
                assert!(
                    matches!(
                        store.create_edge_with_mesh("y", Some(bad)).await,
                        Err(StoreError::Invalid(_))
                    ),
                    "{bad}"
                );
            }
            assert!(matches!(
                store.get_edge(&Key::Name("y".into())).await,
                Err(StoreError::NotFound(_))
            ));
            assert_eq!(store.list_edges().await.unwrap().len(), 3);

            let nodes = store.mesh_nodes().await.unwrap();
            let names: Vec<&str> = nodes.iter().map(|n| n.node.as_str()).collect();
            assert_eq!(names, ["pop-a", "pop-b", "x"]);
            assert_eq!(nodes[0].edge_id, Some(a.id));

            // Deleting an edge frees its address, the other edges learn it.
            let version = store.version().await.unwrap();
            store.delete_edge(&Key::Id(a.id)).await.unwrap();
            assert!(store.version().await.unwrap() > version);
            assert!(node(store, "pop-a").await.is_none());
            let (c, _) = store.create_edge("pop-c").await.unwrap();
            assert_eq!(c.mesh.unwrap().address, "fe80::1");
        }
    }

    #[tokio::test]
    async fn admins_set_addresses() {
        for test in testing::all().await {
            let store = &test.store;
            let id = store.store_id().to_owned();
            let (a, _) = store.create_edge("pop-a").await.unwrap();
            store
                .set_edge_listener(&a.id.to_string(), Some(&listener("pop-a", "192.0.2.1:443")))
                .await
                .unwrap();

            let version = store.version().await.unwrap();
            let set = store.set_mesh_address("pop-a", "FE80::1:1").await.unwrap();
            assert_eq!(
                (set.node.as_str(), set.edge_id, set.address.as_str()),
                ("pop-a", Some(a.id), "fe80::1:1")
            );
            let delta = store.sync_since(Some(&id), version).await.unwrap().unwrap();
            let edges = delta.edges.unwrap();
            assert_eq!(edges[0].mesh.as_ref().unwrap().address, "fe80::1:1");

            let set = store
                .set_mesh_address(&a.id.to_string(), "fe80::1:2")
                .await
                .unwrap();
            assert_eq!(set.address, "fe80::1:2");
            // The same again: no new version.
            let version = store.version().await.unwrap();
            store.set_mesh_address("pop-a", "fe80::1:2").await.unwrap();
            assert_eq!(store.version().await.unwrap(), version);

            // The edge in an API node's process gets its row here.
            let local = store
                .set_mesh_address("local:pop-f", "fe80::2:1")
                .await
                .unwrap();
            assert_eq!(
                (local.node.as_str(), local.edge_id, local.public_key),
                ("local:pop-f", None, None)
            );
            assert!(store.version().await.unwrap() > version);

            match store.set_mesh_address("pop-a", "fe80::2:1").await {
                Err(StoreError::Conflict(message)) => {
                    assert!(message.contains("local:pop-f"), "{message}")
                }
                other => panic!("{other:?}"),
            }
            match store.set_mesh_address("local:pop-g", "fe80::1:2").await {
                Err(StoreError::Conflict(message)) => {
                    assert!(message.contains("pop-a"), "{message}")
                }
                other => panic!("{other:?}"),
            }
            assert!(matches!(
                store.set_mesh_address("pop-a", "2001:db8::1").await,
                Err(StoreError::Invalid(_))
            ));
            for unknown in ["nope", "local:", &uuid::Uuid::new_v4().to_string()] {
                assert!(
                    matches!(
                        store.set_mesh_address(unknown, "fe80::77").await,
                        Err(StoreError::NotFound(_))
                    ),
                    "{unknown}"
                );
            }

            let nodes = store.mesh_nodes().await.unwrap();
            let names: Vec<&str> = nodes.iter().map(|n| n.node.as_str()).collect();
            assert_eq!(names, ["local:pop-f", "pop-a"]);
        }
    }

    #[tokio::test]
    async fn nodes_report() {
        for test in testing::all().await {
            let store = &test.store;
            let id = store.store_id().to_owned();
            let (a, _) = store.create_edge("pop-a").await.unwrap();
            let remote = a.id.to_string();
            let local = local_listener_key("pop-f");
            store
                .set_edge_listener(&local, Some(&listener("pop-f", "192.0.2.10:443")))
                .await
                .unwrap();

            // No row yet (e.g. the API node's own edge): the first free address.
            let version = store.version().await.unwrap();
            let first = report(1, Some("[2001:DB8::7]:9535"), Some("192.0.2.10:9535"));
            assert!(store.report_mesh(&local, &first).await.unwrap());
            let mesh = SyncMesh {
                address: "fe80::2".into(),
                public_key: Some(public_key(1)),
                endpoint_v6: Some("[2001:db8::7]:9535".into()),
                endpoint_v4: Some("192.0.2.10:9535".into()),
            };
            let delta = store.sync_since(Some(&id), version).await.unwrap().unwrap();
            assert_eq!(
                delta.edges,
                Some(vec![SyncEdge {
                    mesh: Some(mesh.clone()),
                    ..listener("pop-f", "192.0.2.10:443")
                }])
            );

            // The same again: no change, no new version.
            let version = store.version().await.unwrap();
            assert!(!store.report_mesh(&local, &first).await.unwrap());
            assert_eq!(store.version().await.unwrap(), version);

            // A new key replaces the old one; endpoints left out go.
            let second = report(2, Some("[2001:db8::7]:9535"), None);
            assert!(store.report_mesh(&local, &second).await.unwrap());
            let delta = store.sync_since(Some(&id), version).await.unwrap().unwrap();
            let edges = delta.edges.unwrap();
            assert_eq!(
                edges[0].mesh,
                Some(SyncMesh {
                    public_key: Some(public_key(2)),
                    endpoint_v4: None,
                    ..mesh.clone()
                })
            );

            // Bad reports.
            let version = store.version().await.unwrap();
            for bad in [
                MeshReport {
                    public_key: "junk".into(),
                    endpoint_v6: None,
                    endpoint_v4: None,
                },
                report(3, Some("[fe80::1]:9535"), None),
                report(3, None, Some("[2001:db8::7]:9535")),
            ] {
                assert!(
                    matches!(
                        store.report_mesh(&local, &bad).await,
                        Err(StoreError::Invalid(_))
                    ),
                    "{bad:?}"
                );
            }
            // Another node's key.
            match store.report_mesh(&remote, &second).await {
                Err(StoreError::Conflict(message)) => {
                    assert!(message.contains("local:pop-f"), "{message}")
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(store.version().await.unwrap(), version);

            assert!(
                store
                    .report_mesh(&remote, &report(4, None, None))
                    .await
                    .unwrap()
            );
            match store.report_mesh(&local, &report(4, None, None)).await {
                Err(StoreError::Conflict(message)) => {
                    assert!(message.contains("pop-a"), "{message}")
                }
                other => panic!("{other:?}"),
            }
            let a_node = node(store, "pop-a").await.unwrap();
            assert_eq!(
                (a_node.address.as_str(), a_node.public_key),
                ("fe80::1", Some(public_key(4)))
            );

            // Listener and mesh row: in the list; a listener without one: no mesh.
            let remote_listener = listener("pop-a", "192.0.2.1:443");
            store
                .set_edge_listener(&remote, Some(&remote_listener))
                .await
                .unwrap();
            store
                .set_edge_listener("gone-edge", Some(&listener("pop-x", "192.0.2.9:443")))
                .await
                .unwrap();
            let by_key: HashMap<String, SyncEdge> = store
                .edge_listeners_by_key()
                .await
                .unwrap()
                .into_iter()
                .collect();
            assert_eq!(
                by_key[&remote].mesh.as_ref().unwrap().public_key,
                Some(public_key(4))
            );
            assert_eq!(by_key[&local].mesh.as_ref().unwrap().address, "fe80::2");
            assert_eq!(by_key["gone-edge"].mesh, None);
            assert_eq!(store.edge_listeners().await.unwrap().len(), 3);

            // The API node's edge under a new PoP: its listener comes first
            // and takes the row along, the report then changes nothing.
            let renamed = local_listener_key("pop-g");
            store
                .set_edge_listener(&renamed, Some(&listener("pop-g", "192.0.2.10:443")))
                .await
                .unwrap();
            assert!(node(store, &local).await.is_none());
            assert!(!store.report_mesh(&renamed, &second).await.unwrap());
            let moved = node(store, &renamed).await.unwrap();
            assert_eq!(
                (moved.address.as_str(), moved.public_key),
                ("fe80::2", Some(public_key(2)))
            );

            // Two API nodes with one key (a copied key file): both keep
            // their listeners, so no row moves.
            let other = local_listener_key("pop-h");
            store
                .set_edge_listener(&other, Some(&listener("pop-h", "192.0.2.11:443")))
                .await
                .unwrap();
            store.set_mesh_address(&other, "fe80::1:9").await.unwrap();
            let before = store.mesh_nodes().await.unwrap();
            let version = store.version().await.unwrap();
            match store.report_mesh(&other, &second).await {
                Err(StoreError::Conflict(message)) => {
                    assert!(message.contains("local:pop-g"), "{message}")
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(store.mesh_nodes().await.unwrap(), before);
            assert_eq!(store.version().await.unwrap(), version);

            // A local row without a listener moves on a report: onto a
            // row an admin made first (its address stays) …
            store.set_edge_listener(&renamed, None).await.unwrap();
            assert!(store.report_mesh(&other, &second).await.unwrap());
            assert!(node(store, &renamed).await.is_none());
            let moved = node(store, &other).await.unwrap();
            assert_eq!(
                (moved.address.as_str(), moved.public_key),
                ("fe80::1:9", Some(public_key(2)))
            );
            // … or to a new key, with its address.
            store.set_edge_listener(&other, None).await.unwrap();
            let again = local_listener_key("pop-i");
            assert!(store.report_mesh(&again, &second).await.unwrap());
            assert!(node(store, &other).await.is_none());
            assert_eq!(node(store, &again).await.unwrap().address, "fe80::1:9");
            let names: Vec<String> = store
                .mesh_nodes()
                .await
                .unwrap()
                .into_iter()
                .map(|n| n.node)
                .collect();
            assert_eq!(names, ["local:pop-i", "pop-a"]);

            // A deleted edge's late report writes nothing.
            store.delete_edge(&Key::Id(a.id)).await.unwrap();
            let version = store.version().await.unwrap();
            for key in [remote.as_str(), "not-a-uuid"] {
                assert!(
                    matches!(
                        store.report_mesh(key, &report(5, None, None)).await,
                        Err(StoreError::NotFound(_))
                    ),
                    "{key}"
                );
                assert!(node(store, key).await.is_none());
            }
            assert_eq!(store.version().await.unwrap(), version);
        }
    }
}
