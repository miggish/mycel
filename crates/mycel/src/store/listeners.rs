//! The edges' tunnel listeners: every edge tells the store where agents
//! reach it, agents learn the list through the edges (edge discovery).
//! An edge in an API node's process writes its own row; remote edges report
//! theirs through the API. Each entry carries the edge's place in the
//! WireGuard mesh (`edge_mesh`, same key) for the other edges.

use std::collections::HashMap;

use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set,
};

use super::{
    Store, StoreError,
    entity::{edge_listener, edge_mesh},
    kind, mesh, now,
};
use crate::sync::{SyncEdge, SyncMesh};

/// Key prefix of edges in an API node's process.
pub(super) const LOCAL: &str = "local:";

/// The key of the edge in this process with PoP `pop`.
pub fn local_listener_key(pop: &str) -> String {
    format!("{LOCAL}{pop}")
}

impl Store {
    /// Every edge's tunnel listener.
    pub async fn edge_listeners(&self) -> Result<Vec<SyncEdge>, StoreError> {
        load_listeners(self.db()).await
    }

    /// Every edge's tunnel listener with its key: a remote edge's ID, or
    /// [`local_listener_key`].
    pub async fn edge_listeners_by_key(&self) -> Result<Vec<(String, SyncEdge)>, StoreError> {
        load_listeners_by_key(self.db()).await
    }

    /// Sets the listener of the edge `key` (a remote edge's ID, or
    /// [`local_listener_key`]); `None` removes it. An edge in an API node's
    /// process replaces local rows with its address (its PoP was renamed)
    /// and takes over their mesh row, if it has none.
    /// Returns whether anything changed.
    pub async fn set_edge_listener(
        &self,
        key: &str,
        listener: Option<&SyncEdge>,
    ) -> Result<bool, StoreError> {
        // Edges report every half minute: no write lock when nothing moved.
        let stored = edge_listener::Entity::find_by_id(key.to_owned())
            .one(self.db())
            .await?;
        if !key.starts_with(LOCAL) && same(stored.as_ref(), listener) {
            return Ok(false);
        }
        let mut write = self.begin_write().await?;
        let current = edge_listener::Entity::find_by_id(key.to_owned())
            .one(&*write)
            .await?;
        let mut changed = false;
        if let Some(listener) = listener
            && key.starts_with(LOCAL)
        {
            let renamed = edge_listener::Entity::find()
                .filter(edge_listener::Column::Key.starts_with(LOCAL))
                .filter(edge_listener::Column::Key.ne(key))
                .filter(edge_listener::Column::Address.eq(listener.address.as_str()))
                .all(&*write)
                .await?;
            for old in renamed {
                edge_listener::Entity::delete_by_id(old.key.clone())
                    .exec(&*write)
                    .await?;
                // Its place in the mesh moves along.
                mesh::move_row(&*write, &old.key, key).await?;
                changed = true;
            }
        }
        match (current, listener) {
            (current, Some(_)) if same(current.as_ref(), listener) => {}
            (current, Some(new)) => {
                let model = edge_listener::ActiveModel {
                    key: Set(key.to_owned()),
                    pop: Set(new.pop.clone()),
                    address: Set(new.address.clone()),
                    server_name: Set(new.server_name.clone()),
                    updated_at: Set(now()),
                };
                match current {
                    Some(_) => model.update(&*write).await.map(drop)?,
                    None => model.insert(&*write).await.map(drop)?,
                }
                changed = true;
            }
            (Some(_), None) => {
                edge_listener::Entity::delete_by_id(key.to_owned())
                    .exec(&*write)
                    .await?;
                changed = true;
            }
            (None, None) => {}
        }
        if changed {
            write
                .record("", kind::LISTENER, uuid::Uuid::nil(), "update")
                .await?;
        }
        write.commit().await?;
        Ok(changed)
    }
}

fn same(row: Option<&edge_listener::Model>, listener: Option<&SyncEdge>) -> bool {
    match (row, listener) {
        (Some(row), Some(new)) => {
            row.pop == new.pop && row.address == new.address && row.server_name == new.server_name
        }
        (None, None) => true,
        _ => false,
    }
}

/// The listeners, by key.
pub(super) async fn load_listeners(db: &impl ConnectionTrait) -> Result<Vec<SyncEdge>, StoreError> {
    Ok(load_listeners_by_key(db)
        .await?
        .into_iter()
        .map(|(_, edge)| edge)
        .collect())
}

/// The listeners with their keys, by key, each with its mesh row (if any).
/// Mesh rows without a listener are left out: agents get this list too
/// ([`SyncEdge::to_info`]), an entry needs an address for them.
async fn load_listeners_by_key(
    db: &impl ConnectionTrait,
) -> Result<Vec<(String, SyncEdge)>, StoreError> {
    let rows = edge_listener::Entity::find()
        .order_by_asc(edge_listener::Column::Key)
        .all(db)
        .await?;
    let mut mesh: HashMap<String, edge_mesh::Model> = edge_mesh::Entity::find()
        .all(db)
        .await?
        .into_iter()
        .map(|row| (row.key.clone(), row))
        .collect();
    Ok(rows
        .into_iter()
        .map(|row| {
            let mesh = mesh.remove(&row.key).map(to_sync_mesh);
            (row.key.clone(), to_sync_edge(row, mesh))
        })
        .collect())
}

fn to_sync_edge(row: edge_listener::Model, mesh: Option<SyncMesh>) -> SyncEdge {
    SyncEdge {
        pop: row.pop,
        address: row.address,
        server_name: row.server_name,
        mesh,
    }
}

/// A mesh row as edges get it.
pub(super) fn to_sync_mesh(row: edge_mesh::Model) -> SyncMesh {
    SyncMesh {
        address: row.address,
        public_key: row.public_key,
        endpoint_v6: row.endpoint_v6,
        endpoint_v4: row.endpoint_v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::testing;

    fn edge(pop: &str, address: &str, name: &str) -> SyncEdge {
        SyncEdge {
            pop: pop.into(),
            address: address.into(),
            server_name: name.into(),
            mesh: None,
        }
    }

    #[tokio::test]
    async fn listeners_and_their_changes() {
        for test in testing::all().await {
            let store = &test.store;
            let id = store.store_id().to_owned();
            let base = store.sync_full().await.unwrap();
            assert_eq!(base.edges, Some(Vec::new()));

            let pop_c = edge("pop-c", "192.0.2.10:443", "pop-c.edge.test");
            assert!(
                store
                    .set_edge_listener(&local_listener_key("pop-c"), Some(&pop_c))
                    .await
                    .unwrap()
            );
            let pop_b = edge("pop-b", "[2001:db8::7]:443", "pop-b.edge.test");
            assert!(
                store
                    .set_edge_listener("remote-id", Some(&pop_b))
                    .await
                    .unwrap()
            );
            // The same again: no change, no new version.
            let version = store.version().await.unwrap();
            assert!(
                !store
                    .set_edge_listener("remote-id", Some(&pop_b))
                    .await
                    .unwrap()
            );
            assert_eq!(store.version().await.unwrap(), version);

            let delta = store
                .sync_since(Some(&id), base.version)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(delta.edges, Some(vec![pop_c.clone(), pop_b.clone()]));

            // A local edge renamed: its old row goes.
            let renamed = edge("pop-d", "192.0.2.10:443", "pop-c.edge.test");
            store
                .set_edge_listener(&local_listener_key("pop-d"), Some(&renamed))
                .await
                .unwrap();
            assert_eq!(
                store.edge_listeners().await.unwrap(),
                vec![renamed.clone(), pop_b.clone()]
            );

            // Other changes leave the list out of deltas.
            let version = store.version().await.unwrap();
            store
                .create_tunnel(crate::store::DEFAULT_OWNER, "t")
                .await
                .unwrap();
            let delta = store.sync_since(Some(&id), version).await.unwrap().unwrap();
            assert_eq!(delta.edges, None);

            assert!(store.set_edge_listener("remote-id", None).await.unwrap());
            assert!(!store.set_edge_listener("remote-id", None).await.unwrap());
            assert_eq!(store.edge_listeners().await.unwrap(), vec![renamed]);
        }
    }

    /// A local edge renamed takes its mesh row along, unless the new key
    /// has one already (then the old one goes).
    #[tokio::test]
    async fn renamed_local_edges_keep_their_mesh_row() {
        for test in testing::all().await {
            let store = &test.store;
            let address = "192.0.2.10:443";
            let (c, d, e) = (
                local_listener_key("pop-c"),
                local_listener_key("pop-d"),
                local_listener_key("pop-e"),
            );
            store
                .set_edge_listener(&c, Some(&edge("pop-c", address, "c.edge.test")))
                .await
                .unwrap();
            store.set_mesh_address(&c, "fe80::5").await.unwrap();

            let version = store.version().await.unwrap();
            assert!(
                store
                    .set_edge_listener(&d, Some(&edge("pop-d", address, "c.edge.test")))
                    .await
                    .unwrap()
            );
            assert!(store.version().await.unwrap() > version);
            let nodes = store.mesh_nodes().await.unwrap();
            assert_eq!(nodes.len(), 1);
            assert_eq!(
                (nodes[0].node.as_str(), nodes[0].address.as_str()),
                (d.as_str(), "fe80::5")
            );
            let listeners = store.edge_listeners_by_key().await.unwrap();
            assert_eq!(listeners.len(), 1);
            assert_eq!(listeners[0].0, d);
            assert_eq!(listeners[0].1.mesh.as_ref().unwrap().address, "fe80::5");

            // The new key has a row: the old one goes, no orphan stays.
            store.set_mesh_address(&e, "fe80::6").await.unwrap();
            store
                .set_edge_listener(&e, Some(&edge("pop-e", address, "c.edge.test")))
                .await
                .unwrap();
            let nodes = store.mesh_nodes().await.unwrap();
            assert_eq!(nodes.len(), 1);
            assert_eq!(
                (nodes[0].node.as_str(), nodes[0].address.as_str()),
                (e.as_str(), "fe80::6")
            );
        }
    }
}
