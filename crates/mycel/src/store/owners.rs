//! Owner states: an active owner has no row; a frozen one keeps its sites
//! serving but gets nothing new (sites, tunnels, Pages uploads and commits,
//! moves to it); a paused one is refused the same and its sites serve the
//! "paused" page. Pausing and unpausing records a change for each of the
//! owner's sites, so edges get it with the next sync (within seconds).
//!
//! The pause calls ([`Store::set_owner_paused`], [`Store::paused_owners`])
//! see and change only the paused state: lifting a pause keeps a frozen
//! owner frozen.

pub use mycel_api::types::OwnerPause;
use mycel_api::types::{
    OwnerState, OwnerStateChanged, OwnerStateKind, events::kinds::OWNER_STATE_CHANGED,
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set,
};

use super::{
    Store, StoreError, Write, check_owner,
    entity::{owner_state, site},
    kind, now,
};

impl Store {
    /// Makes `owner` active, frozen or paused, with `reason` (dropped for
    /// active). `since` stays when only the reason changes. Its sites are
    /// recorded as changed when it becomes paused or stops being paused;
    /// `owner.state_changed` is emitted when the state or the reason
    /// changes. Returns the owner's state after the call.
    pub async fn set_owner_state(
        &self,
        owner: &str,
        state: OwnerStateKind,
        reason: Option<&str>,
    ) -> Result<OwnerState, StoreError> {
        check_owner(owner)?;
        let mut write = self.begin_write().await?;
        let after = apply_state(&mut write, owner, state, reason).await?;
        write.commit().await?;
        Ok(after)
    }

    /// Pauses `owner` (`paused`, also a frozen one) or makes a paused owner
    /// active again (a frozen one stays frozen), with `reason`. As
    /// [`Store::set_owner_state`] otherwise. Returns the owner's pause
    /// state after the call.
    pub async fn set_owner_paused(
        &self,
        owner: &str,
        paused: bool,
        reason: Option<&str>,
    ) -> Result<OwnerPause, StoreError> {
        check_owner(owner)?;
        let mut write = self.begin_write().await?;
        let current = state_of(&*write, owner).await?;
        let after = match (paused, current.state) {
            (true, _) => apply_state(&mut write, owner, OwnerStateKind::Paused, reason).await?,
            (false, OwnerStateKind::Paused) => {
                apply_state(&mut write, owner, OwnerStateKind::Active, None).await?
            }
            (false, _) => current,
        };
        write.commit().await?;
        let paused = after.state == OwnerStateKind::Paused;
        Ok(OwnerPause {
            owner: owner.to_owned(),
            paused,
            reason: after.reason.filter(|_| paused),
            since: after.since.filter(|_| paused),
        })
    }

    /// `owner`'s state; active when it has none.
    pub async fn owner_state(&self, owner: &str) -> Result<OwnerState, StoreError> {
        state_of(self.db(), owner).await
    }

    /// Every frozen and paused owner, or only those in `state`, by name.
    /// None for `active` (active owners have no row).
    pub async fn owner_states(
        &self,
        state: Option<OwnerStateKind>,
    ) -> Result<Vec<OwnerState>, StoreError> {
        let mut find = owner_state::Entity::find();
        if let Some(state) = state {
            find = find.filter(owner_state::Column::State.eq(state.as_str()));
        }
        Ok(find
            .order_by_asc(owner_state::Column::Owner)
            .all(self.db())
            .await?
            .into_iter()
            .map(from_row)
            .collect())
    }

    /// Every paused owner, by name.
    pub async fn paused_owners(&self) -> Result<Vec<OwnerPause>, StoreError> {
        Ok(self
            .owner_states(Some(OwnerStateKind::Paused))
            .await?
            .into_iter()
            .map(|row| OwnerPause {
                owner: row.owner,
                paused: true,
                reason: row.reason,
                since: row.since,
            })
            .collect())
    }
}

/// `OwnerFrozen` or `OwnerPaused` unless `owner` is active; `refused` says
/// what is refused, e.g. "no new sites". The message leaves out the
/// state's reason: the reason is for callers acting for any owner, and the
/// message also reaches the owner's own callers. Call it in the write's
/// transaction, so a state set concurrently counts.
pub(super) async fn check_active(
    db: &impl ConnectionTrait,
    owner: &str,
    refused: &str,
) -> Result<(), StoreError> {
    let state = state_of(db, owner).await?;
    let message = format!("owner {owner} is {}: {refused}", state.state);
    match state.state {
        OwnerStateKind::Active => Ok(()),
        OwnerStateKind::Frozen => Err(StoreError::OwnerFrozen(message)),
        OwnerStateKind::Paused => Err(StoreError::OwnerPaused(message)),
    }
}

/// `owner`'s state as stored; active without a row.
async fn state_of(db: &impl ConnectionTrait, owner: &str) -> Result<OwnerState, StoreError> {
    Ok(owner_state::Entity::find_by_id(owner.to_owned())
        .one(db)
        .await?
        .map_or_else(
            || OwnerState {
                owner: owner.to_owned(),
                state: OwnerStateKind::Active,
                reason: None,
                since: None,
            },
            from_row,
        ))
}

fn from_row(row: owner_state::Model) -> OwnerState {
    OwnerState {
        // Only frozen and paused are written; an unknown value counts as
        // frozen: its sites serve, nothing new is accepted.
        state: row.state.parse().unwrap_or(OwnerStateKind::Frozen),
        owner: row.owner,
        reason: row.reason,
        since: Some(row.since),
    }
}

/// Sets `owner`'s state in `write` (see [`Store::set_owner_state`]).
async fn apply_state(
    write: &mut Write<'_>,
    owner: &str,
    state: OwnerStateKind,
    reason: Option<&str>,
) -> Result<OwnerState, StoreError> {
    let before = state_of(&**write, owner).await?;
    let reason = reason
        .filter(|_| state != OwnerStateKind::Active)
        .map(str::to_owned);
    let since = match state {
        OwnerStateKind::Active => None,
        _ if before.state == state => before.since,
        _ => Some(now()),
    };
    let after = OwnerState {
        owner: owner.to_owned(),
        state,
        reason,
        since,
    };
    if after == before {
        return Ok(after);
    }
    owner_state::Entity::delete_by_id(owner.to_owned())
        .exec(&**write)
        .await?;
    if let Some(since) = after.since {
        owner_state::ActiveModel {
            owner: Set(owner.to_owned()),
            reason: Set(after.reason.clone()),
            since: Set(since),
            state: Set(state.as_str().to_owned()),
        }
        .insert(&**write)
        .await?;
    }
    // The edges serve the paused page from the site's `paused` flag: a
    // change for them, no `site.updated` (the sites as the API shows them
    // stay the same; `owner.state_changed` says it).
    let paused = |s: OwnerStateKind| s == OwnerStateKind::Paused;
    if paused(before.state) != paused(state) {
        let sites = site::Entity::find()
            .filter(site::Column::Owner.eq(owner))
            .order_by_asc(site::Column::Id)
            .all(&**write)
            .await?;
        for site in sites {
            write.change(owner, kind::SITE, site.id, "update").await?;
        }
    }
    let data = OwnerStateChanged {
        state,
        reason: after.reason.clone(),
        previous: before.state,
    };
    write
        .event(
            Some(owner),
            OWNER_STATE_CHANGED,
            None,
            serde_json::to_value(data).expect("plain data"),
        )
        .await?;
    Ok(after)
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use mycel_api::types::{
        OwnerStateChanged, OwnerStateKind, PagesCommit, PagesFile, events::kinds,
    };
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};

    use crate::{
        blobs::hash_hex,
        config::OwnersConfig,
        store::{
            DEFAULT_OWNER, Key, PagesLimits, SiteChange, SitePatch, SiteProject, Store, StoreError,
            TunnelPatch,
            entity::{event, owner_state},
            testing::{self, site_spec},
        },
    };

    /// The `owner.state_changed` events of `owner`, oldest first.
    async fn state_events(store: &Store, owner: &str) -> Vec<OwnerStateChanged> {
        event::Entity::find()
            .filter(event::Column::Owner.eq(owner))
            .filter(event::Column::Kind.eq(kinds::OWNER_STATE_CHANGED))
            .order_by_asc(event::Column::Id)
            .all(store.db())
            .await
            .unwrap()
            .into_iter()
            .map(|e| {
                assert_eq!(e.subject, None);
                serde_json::from_str(&e.data).unwrap()
            })
            .collect()
    }

    fn changed(
        state: OwnerStateKind,
        reason: Option<&str>,
        previous: OwnerStateKind,
    ) -> OwnerStateChanged {
        OwnerStateChanged {
            state,
            reason: reason.map(Into::into),
            previous,
        }
    }

    /// Each transition: the row, `since`, the sites' changes (only when
    /// pausing or unpausing) and one event per change.
    #[tokio::test]
    async fn state_transitions() {
        use OwnerStateKind::{Active, Frozen, Paused};
        for test in testing::all().await {
            let store = &test.store;
            let owner = "acme";
            let web = site_spec("web", &["web.example.com"], "http://10.0.0.1:80");
            store.create_site(owner, web).await.unwrap();

            let state = store.owner_state(owner).await.unwrap();
            assert_eq!((state.state, state.since), (Active, None));
            // Already active: nothing happens.
            let version = store.version().await.unwrap();
            let state = store
                .set_owner_state(owner, Active, Some("x"))
                .await
                .unwrap();
            assert_eq!((state.state, state.reason), (Active, None));
            assert!(state_events(store, owner).await.is_empty());

            // Frozen: the edges have nothing to learn.
            let frozen = store
                .set_owner_state(owner, Frozen, Some("review"))
                .await
                .unwrap();
            assert_eq!(frozen.state, Frozen);
            assert_eq!(frozen.reason.as_deref(), Some("review"));
            assert!(frozen.since.is_some());
            assert_eq!(store.version().await.unwrap(), version);
            assert_eq!(store.owner_state(owner).await.unwrap(), frozen);
            assert!(!store.sync_full().await.unwrap().sites[0].paused);

            // The same again: no event; a new reason keeps `since`.
            store
                .set_owner_state(owner, Frozen, Some("review"))
                .await
                .unwrap();
            assert_eq!(state_events(store, owner).await.len(), 1);
            owner_state::Entity::update_many()
                .col_expr(owner_state::Column::Since, 5.into())
                .exec(store.db())
                .await
                .unwrap();
            let state = store
                .set_owner_state(owner, Frozen, Some("over quota"))
                .await
                .unwrap();
            assert_eq!(state.since, Some(5));

            // Paused: a new `since`, the sites change.
            let paused = store.set_owner_state(owner, Paused, None).await.unwrap();
            assert!(paused.since > Some(5));
            assert_eq!(paused.reason, None);
            assert!(store.version().await.unwrap() > version);
            assert!(store.sync_full().await.unwrap().sites[0].paused);
            assert_eq!(store.paused_owners().await.unwrap().len(), 1);

            // Back to frozen: the sites change again.
            let version = store.version().await.unwrap();
            store.set_owner_state(owner, Frozen, None).await.unwrap();
            assert!(store.version().await.unwrap() > version);
            assert!(!store.sync_full().await.unwrap().sites[0].paused);

            let version = store.version().await.unwrap();
            let active = store.set_owner_state(owner, Active, None).await.unwrap();
            assert_eq!((active.state, active.since), (Active, None));
            assert_eq!(store.version().await.unwrap(), version);
            assert!(
                owner_state::Entity::find_by_id(owner.to_owned())
                    .one(store.db())
                    .await
                    .unwrap()
                    .is_none()
            );

            assert_eq!(
                state_events(store, owner).await,
                [
                    changed(Frozen, Some("review"), Active),
                    changed(Frozen, Some("over quota"), Frozen),
                    changed(Paused, None, Frozen),
                    changed(Frozen, None, Paused),
                    changed(Active, None, Frozen),
                ]
            );
            // The edges got changes for the pause; the feed has no
            // `site.updated` for it, only the state's events.
            let site_updates = event::Entity::find()
                .filter(event::Column::Owner.eq(owner))
                .filter(event::Column::Kind.eq(kinds::SITE_UPDATED))
                .all(store.db())
                .await
                .unwrap();
            assert!(site_updates.is_empty(), "{site_updates:?}");
            assert!(store.set_owner_state("a b", Frozen, None).await.is_err());
        }
    }

    /// A frozen or paused owner gets no new site, tunnel, Pages upload or
    /// version; its sites stay served and changeable, the versions it has
    /// switch, deletes work. Active again, it gets new things again.
    #[tokio::test]
    async fn frozen_and_paused_owners_get_nothing_new() {
        use OwnerStateKind::{Active, Frozen, Paused};
        for test in testing::all().await {
            let store = &test.store;
            let owner = "acme";
            let limits = PagesLimits::default();
            let none = OwnersConfig::default();
            let project = |host: &str| -> SiteProject {
                serde_json::from_value(serde_json::json!({
                    "hostnames": [host], "origin": "http://10.0.0.1:80"
                }))
                .unwrap()
            };
            store.create_tunnel(owner, "app").await.unwrap();
            let web = Key::parse("web");
            store
                .create_site(owner, site_spec("web", &["web.example.com"], "tunnel:app"))
                .await
                .unwrap();
            store
                .create_site(
                    owner,
                    site_spec("old", &["old.example.com"], "http://10.0.0.1:80"),
                )
                .await
                .unwrap();
            let docs = project("docs.example.com");
            store
                .put_project(owner, &Key::parse("docs"), docs.clone(), "local", &none)
                .await
                .unwrap();
            let body = b"<h1>hi</h1>";
            let hash = hash_hex(body);
            let size = store
                .blobs()
                .unwrap()
                .put_bytes(&hash, Bytes::from_static(body))
                .await
                .unwrap();
            store
                .pages_blob_uploaded(owner, &hash, size, &limits)
                .await
                .unwrap();
            let commit = PagesCommit {
                files: vec![PagesFile {
                    path: "/index.html".into(),
                    hash: hash.clone(),
                    content_type: None,
                }],
                not_found_handling: Default::default(),
                html_handling: Default::default(),
                markdown_negotiation: false,
                activate: true,
            };
            let first = store
                .pages_commit(owner, &web, commit.clone(), "local", &limits)
                .await
                .unwrap();

            for state in [Frozen, Paused] {
                store
                    .set_owner_state(owner, state, Some("review"))
                    .await
                    .unwrap();
                let refused = |err: StoreError, what: &str| {
                    let expected = format!("owner acme is {state}: {what}");
                    match (state, &err) {
                        (Frozen, StoreError::OwnerFrozen(m))
                        | (Paused, StoreError::OwnerPaused(m))
                            if *m == expected => {}
                        _ => panic!("{state}: {err:?}"),
                    }
                };
                let new = site_spec("new", &["new.example.com"], "http://10.0.0.1:80");
                refused(
                    store.create_site(owner, new).await.unwrap_err(),
                    "no new sites",
                );
                let new = project("new.example.com");
                let err = store
                    .put_project(owner, &Key::parse("new"), new, "local", &none)
                    .await
                    .unwrap_err();
                refused(err, "no new sites");
                let err = store.create_tunnel(owner, "new").await.unwrap_err();
                refused(err, "no new tunnels");
                let hashes = std::slice::from_ref(&hash);
                let err = store
                    .pages_missing(owner, hashes, &limits)
                    .await
                    .unwrap_err();
                refused(err, "no Pages uploads");
                let err = store
                    .pages_upload_room(owner, &hash, 1, &limits)
                    .await
                    .unwrap_err();
                refused(err, "no Pages uploads");
                let err = store
                    .pages_blob_uploaded(owner, &hash, size, &limits)
                    .await
                    .unwrap_err();
                refused(err, "no Pages uploads");
                let err = store
                    .pages_commit(owner, &web, commit.clone(), "local", &limits)
                    .await
                    .unwrap_err();
                refused(err, "no new Pages versions");

                // What it has stays served (paused: the paused page) and
                // changeable.
                let sync = store.sync_full().await.unwrap();
                assert_eq!(sync.sites.len(), 3);
                assert!(sync.sites.iter().all(|s| s.paused == (state == Paused)));
                let patch = SitePatch {
                    cache: Some(state == Frozen),
                    ..Default::default()
                };
                store
                    .update_site(owner, &Key::parse("old"), SiteChange::Patch(patch))
                    .await
                    .unwrap();
                let (_, created) = store
                    .put_project(owner, &Key::parse("docs"), docs.clone(), "ci", &none)
                    .await
                    .unwrap();
                assert!(!created);
                let patch = TunnelPatch {
                    enabled: Some(true),
                    ..Default::default()
                };
                store
                    .update_tunnel(owner, &Key::parse("app"), patch)
                    .await
                    .unwrap();
                store.pages_deactivate(owner, &web).await.unwrap();
                store.pages_activate(owner, &web, first.id).await.unwrap();
            }
            store.delete_site(owner, &Key::parse("old")).await.unwrap();

            store.set_owner_state(owner, Active, None).await.unwrap();
            let new = site_spec("new", &["new.example.com"], "http://10.0.0.1:80");
            store.create_site(owner, new).await.unwrap();
            store.create_tunnel(owner, "new").await.unwrap();
            let version = store
                .pages_commit(owner, &web, commit, "local", &limits)
                .await
                .unwrap();
            assert!(version.unchanged);
        }
    }

    #[tokio::test]
    async fn owner_states_list_and_filter() {
        use OwnerStateKind::{Active, Frozen, Paused};
        for test in testing::all().await {
            let store = &test.store;
            store.set_owner_state("b", Paused, Some("x")).await.unwrap();
            store.set_owner_state("a", Frozen, None).await.unwrap();
            store.set_owner_state("c", Active, None).await.unwrap();
            let names = |states: Vec<mycel_api::types::OwnerState>| {
                states.into_iter().map(|s| s.owner).collect::<Vec<_>>()
            };
            assert_eq!(names(store.owner_states(None).await.unwrap()), ["a", "b"]);
            assert_eq!(
                names(store.owner_states(Some(Frozen)).await.unwrap()),
                ["a"]
            );
            assert_eq!(
                names(store.owner_states(Some(Paused)).await.unwrap()),
                ["b"]
            );
            assert!(store.owner_states(Some(Active)).await.unwrap().is_empty());
            let paused = store.paused_owners().await.unwrap();
            assert_eq!(paused.len(), 1);
            assert_eq!(paused[0].owner, "b");
            assert_eq!(paused[0].reason.as_deref(), Some("x"));
        }
    }

    /// A frozen owner is not paused: its sites serve, it is not listed, and
    /// lifting a pause keeps it frozen. Pausing it works as for an active owner.
    #[tokio::test]
    async fn frozen_owners_are_not_paused() {
        for test in testing::all().await {
            let store = &test.store;
            let web = site_spec("web", &["web.example.com"], "http://10.0.0.1:80");
            store.create_site(DEFAULT_OWNER, web).await.unwrap();
            store
                .set_owner_state(DEFAULT_OWNER, OwnerStateKind::Frozen, Some("review"))
                .await
                .unwrap();
            assert!(!store.sync_full().await.unwrap().sites[0].paused);
            assert!(store.paused_owners().await.unwrap().is_empty());

            let version = store.version().await.unwrap();
            let events = state_events(store, DEFAULT_OWNER).await.len();
            let pause = store
                .set_owner_paused(DEFAULT_OWNER, false, None)
                .await
                .unwrap();
            assert!(!pause.paused);
            assert_eq!((pause.reason, pause.since), (None, None));
            assert_eq!(store.version().await.unwrap(), version);
            assert_eq!(state_events(store, DEFAULT_OWNER).await.len(), events);
            let state = store.owner_state(DEFAULT_OWNER).await.unwrap();
            assert_eq!(state.state, OwnerStateKind::Frozen);
            assert_eq!(state.reason.as_deref(), Some("review"));

            let pause = store
                .set_owner_paused(DEFAULT_OWNER, true, Some("hold"))
                .await
                .unwrap();
            assert!(pause.paused && pause.since.is_some());
            assert!(store.version().await.unwrap() > version);
            assert!(store.sync_full().await.unwrap().sites[0].paused);
            let paused = store.paused_owners().await.unwrap();
            assert_eq!(paused, [pause]);
            assert_eq!(
                state_events(store, DEFAULT_OWNER).await.last(),
                Some(&changed(
                    OwnerStateKind::Paused,
                    Some("hold"),
                    OwnerStateKind::Frozen
                ))
            );

            store
                .set_owner_paused(DEFAULT_OWNER, false, None)
                .await
                .unwrap();
            assert!(store.paused_owners().await.unwrap().is_empty());
            assert!(
                owner_state::Entity::find_by_id(DEFAULT_OWNER.to_owned())
                    .one(store.db())
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                state_events(store, DEFAULT_OWNER).await.last(),
                Some(&changed(
                    OwnerStateKind::Active,
                    None,
                    OwnerStateKind::Paused
                ))
            );
        }
    }
}
