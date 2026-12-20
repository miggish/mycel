//! Pages in the store: which bodies each owner uploaded, committed versions
//! (path -> hash) and the version each site serves. The bodies themselves
//! are in [`Blobs`](crate::blobs::Blobs) (see [`Store::blobs`]).
//!
//! Blob rows are per owner: an owner can neither learn whether another one
//! has a body (`missing` answers for its own uploads only) nor put another
//! one's body into a version. The bytes are stored once all the same. A
//! site moved to another owner takes its versions along, and that owner
//! gets blob rows for their bodies ([`move_site_versions`]).
//!
//! Limits ([`PagesLimits`]): a site keeps its active version and the
//! `keep_versions` newest others (a commit and [`Store::pages_gc`] drop the
//! rest); an owner's blob row goes once no version of that owner uses it and
//! it was last uploaded or confirmed by `missing` more than
//! `uncommitted_ttl` ago; the sizes of an owner's blob rows count against
//! `max_stored_per_owner`, or the owner's own Pages storage limit where it
//! has one. A frozen or paused owner uploads and commits nothing; it may
//! still switch between the versions it has. A body on disk goes (in
//! [`Store::pages_gc`]) once no blob row of any owner and no version file
//! uses it.

use std::{
    collections::{HashMap, HashSet},
    sync::atomic::Ordering,
};

use mycel_api::types::{
    HtmlHandling, NotFoundHandling, PagesCommit, PagesManifest, PagesManifestFile, PagesVersion,
    pages::{check_hash, check_path, content_type_for},
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect, Set,
    sea_query::{Alias, Expr, ExprTrait, Func, OnConflict, Query},
};
use uuid::Uuid;

use super::{
    CHUNK, IN_CHUNK, Key, Store, StoreError,
    entity::{pages_blob, pages_file, pages_version, site},
    kind,
    limits::owner_pages,
    now,
    owners::check_active,
};

/// The refusal a frozen or paused owner gets for Pages uploads.
const UPLOADS_REFUSED: &str = "no Pages uploads";
/// Versions listed at most (plus the active one, if older).
const MAX_LISTED: u64 = 100;
/// Most inactive versions a site may keep ([`PagesLimits::keep_versions`]).
pub const MAX_KEEP_VERSIONS: usize = 100;
/// A body on disk younger than this stays whatever uses it: an upload puts
/// the file in place before it records its row.
const BODY_GRACE: i64 = 3600;
/// Default of [`PagesLimits::uncommitted_ttl`]: a day.
pub(super) const DEFAULT_UNCOMMITTED_TTL: i64 = 86_400;

/// Pages limits (`[pages]` in mycel.toml).
#[derive(Debug, Clone, Copy)]
pub struct PagesLimits {
    /// Bytes per file.
    pub max_file_size: u64,
    /// Files per version.
    pub max_files: usize,
    /// Inactive versions a site keeps besides the active one (at most
    /// [`MAX_KEEP_VERSIONS`]).
    pub keep_versions: usize,
    /// Seconds an uploaded body that no version uses is kept after its last
    /// upload or `missing` confirmation.
    pub uncommitted_ttl: i64,
    /// Bytes of bodies an owner may keep (the sizes of its blob rows).
    pub max_stored_per_owner: u64,
}

impl Default for PagesLimits {
    fn default() -> Self {
        Self {
            max_file_size: 25 << 20,
            max_files: 20_000,
            keep_versions: 20,
            uncommitted_ttl: DEFAULT_UNCOMMITTED_TTL,
            max_stored_per_owner: 1 << 30,
        }
    }
}

/// What a [`Store::pages_gc`] removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PagesGc {
    /// Versions beyond `keep_versions`.
    pub versions: u64,
    /// Blob rows no version used, past the TTL.
    pub blobs: u64,
    /// Body files on disk nothing uses any more.
    pub bodies: u64,
}

impl Store {
    /// Sets the TTL a site delete applies to its owner's unused bodies (see
    /// [`PagesLimits::uncommitted_ttl`]; a day until set).
    pub fn set_pages_uncommitted_ttl(&self, seconds: i64) {
        self.inner.pages_ttl.store(seconds, Ordering::Relaxed);
    }

    /// The TTL for a site delete (see [`Store::set_pages_uncommitted_ttl`]).
    pub(super) fn pages_uncommitted_ttl(&self) -> i64 {
        self.inner.pages_ttl.load(Ordering::Relaxed)
    }

    /// The hashes of `hashes` that `owner` has not uploaded (or whose bytes
    /// are gone from disk), in the order given, without duplicates. The
    /// ones it has count as confirmed: they get a full TTL again for the
    /// commit. When something is missing and the owner is at its quota,
    /// older versions make room first (see [`relieve`]); refused (too
    /// large, nothing changed) when that is not enough. Refused while the
    /// owner is frozen or paused: it starts a deploy.
    pub async fn pages_missing(
        &self,
        owner: &str,
        hashes: &[String],
        limits: &PagesLimits,
    ) -> Result<Vec<String>, StoreError> {
        for hash in hashes {
            check_hash(hash).map_err(StoreError::Invalid)?;
        }
        let blobs = self.blobs()?;
        let at = now();
        let write = self.begin_write().await?;
        check_active(&*write, owner, UPLOADS_REFUSED).await?;
        let limits = &owner_pages(&*write, owner, limits).await?;
        let mut have = HashSet::new();
        for chunk in hashes.chunks(CHUNK) {
            // Confirmed first, so the relief below keeps them.
            pages_blob::Entity::update_many()
                .col_expr(pages_blob::Column::CreatedAt, Expr::value(at))
                .filter(pages_blob::Column::Owner.eq(owner))
                .filter(pages_blob::Column::Hash.is_in(chunk.iter().cloned()))
                .exec(&*write)
                .await?;
            for row in pages_blob::Entity::find()
                .filter(pages_blob::Column::Owner.eq(owner))
                .filter(pages_blob::Column::Hash.is_in(chunk.iter().cloned()))
                .all(&*write)
                .await?
            {
                have.insert(row.hash);
            }
        }
        let mut seen = HashSet::new();
        let missing: Vec<String> = hashes
            .iter()
            .filter(|h| seen.insert(h.as_str()))
            .filter(|h| !have.contains(*h) || !blobs.has(h))
            .cloned()
            .collect();
        if !missing.is_empty() {
            let used = relieve(&*write, owner, 1, limits).await?;
            if used >= limits.max_stored_per_owner {
                // Dropping the transaction undoes the confirmation too.
                return Err(quota_full(used, limits));
            }
        }
        write.commit().await?;
        Ok(missing)
    }

    /// How many bytes `owner` may still upload for `hash`, and `limits`
    /// with the owner's own Pages storage (for the message when the body
    /// does not fit): `None` for the room when it has that body already (a
    /// re-upload counts nothing). Older versions make room for `want` bytes
    /// first (see [`relieve`]); refused (too large, nothing changed) when
    /// the owner is at its quota all the same, and while it is frozen or
    /// paused.
    pub async fn pages_upload_room(
        &self,
        owner: &str,
        hash: &str,
        want: u64,
        limits: &PagesLimits,
    ) -> Result<(Option<u64>, PagesLimits), StoreError> {
        let write = self.begin_write().await?;
        check_active(&*write, owner, UPLOADS_REFUSED).await?;
        let limits = owner_pages(&*write, owner, limits).await?;
        if pages_blob::Entity::find_by_id((owner.to_owned(), hash.to_owned()))
            .one(&*write)
            .await?
            .is_some()
        {
            return Ok((None, limits));
        }
        let used = relieve(&*write, owner, Ord::max(want, 1), &limits).await?;
        let limit = limits.max_stored_per_owner;
        if used >= limit {
            return Err(quota_full(used, &limits));
        }
        write.commit().await?;
        Ok((Some(limit - used), limits))
    }

    /// Notes that `owner` uploaded the body of `hash` (`size` bytes); the
    /// bytes are on disk already. A repeat upload of a body it has renews
    /// its TTL. A new body must fit the owner's quota (checked here again,
    /// for uploads side by side; older versions make room first, see
    /// [`relieve`]); when it does not, the file stays on disk for the GC, as it
    /// does while the owner is frozen or paused.
    pub async fn pages_blob_uploaded(
        &self,
        owner: &str,
        hash: &str,
        size: u64,
        limits: &PagesLimits,
    ) -> Result<(), StoreError> {
        let size = i64::try_from(size).unwrap_or(i64::MAX);
        let write = self.begin_write().await?;
        check_active(&*write, owner, UPLOADS_REFUSED).await?;
        let limits = &owner_pages(&*write, owner, limits).await?;
        let known = pages_blob::Entity::find_by_id((owner.to_owned(), hash.to_owned()))
            .one(&*write)
            .await?
            .is_some();
        if !known {
            let used = relieve(&*write, owner, size as u64, limits).await?;
            if used.saturating_add(size as u64) > limits.max_stored_per_owner {
                return Err(quota_exceeded(used, limits));
            }
        }
        pages_blob::Entity::insert(pages_blob::ActiveModel {
            owner: Set(owner.to_owned()),
            hash: Set(hash.to_owned()),
            size: Set(size),
            created_at: Set(now()),
        })
        .on_conflict(
            OnConflict::columns([pages_blob::Column::Owner, pages_blob::Column::Hash])
                .update_column(pages_blob::Column::CreatedAt)
                .to_owned(),
        )
        .exec_without_returning(&*write)
        .await?;
        write.commit().await
    }

    /// Bytes of Pages bodies `owner` keeps (what its quota counts).
    #[cfg(test)]
    pub async fn pages_stored(&self, owner: &str) -> Result<u64, StoreError> {
        stored(self.db(), owner).await
    }

    /// Commits a version of `key`'s files; activates it when asked.
    /// `limits.max_files` bounds the version. A commit to activate what the
    /// site already serves (same files, content types and handling) makes
    /// no version: it returns the active one with `unchanged`. Drops the
    /// site's versions beyond `limits.keep_versions` and the owner's unused
    /// blob rows past the TTL. Refused while the owner is frozen or paused
    /// (activating and deactivating versions it has are not).
    pub async fn pages_commit(
        &self,
        owner: &str,
        key: &Key,
        commit: PagesCommit,
        created_by: &str,
        limits: &PagesLimits,
    ) -> Result<PagesVersion, StoreError> {
        let max_files = limits.max_files;
        if commit.files.is_empty() {
            return Err(StoreError::Invalid(
                "a version needs at least one file".into(),
            ));
        }
        if commit.files.len() > max_files {
            return Err(StoreError::Invalid(format!(
                "{} files: at most {max_files} per version",
                commit.files.len()
            )));
        }
        let mut paths = HashSet::new();
        for file in &commit.files {
            check_path(&file.path).map_err(StoreError::Invalid)?;
            check_hash(&file.hash).map_err(StoreError::Invalid)?;
            if !paths.insert(file.path.as_str()) {
                return Err(StoreError::Invalid(format!("path {} twice", file.path)));
            }
            if let Some(content_type) = &file.content_type
                && (content_type.is_empty()
                    || content_type.len() > 255
                    || http::HeaderValue::from_str(content_type).is_err())
            {
                return Err(StoreError::Invalid(format!(
                    "{}: bad content type {content_type:?}",
                    file.path
                )));
            }
        }
        let blobs = self.blobs()?;
        let mut write = self.begin_write().await?;
        let site = super::sites::require(&*write, owner, key).await?;
        check_active(&*write, owner, "no new Pages versions").await?;

        let hashes: Vec<String> = commit
            .files
            .iter()
            .map(|f| f.hash.clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let mut sizes: HashMap<String, i64> = HashMap::new();
        for chunk in hashes.chunks(CHUNK) {
            for row in pages_blob::Entity::find()
                .filter(pages_blob::Column::Owner.eq(owner))
                .filter(pages_blob::Column::Hash.is_in(chunk.iter().cloned()))
                .all(&*write)
                .await?
            {
                sizes.insert(row.hash, row.size);
            }
        }
        if let Some(missing) = hashes
            .iter()
            .find(|h| !sizes.contains_key(*h) || !blobs.has(h))
        {
            let path = commit
                .files
                .iter()
                .find(|f| &f.hash == missing)
                .map_or("", |f| f.path.as_str());
            return Err(StoreError::Invalid(format!(
                "{path}: body {missing} not uploaded (ask pages/missing, upload, commit again)"
            )));
        }

        if commit.activate
            && let Some(active) = site.pages_version
            && let Some(row) = same_as(&*write, active, &commit).await?
        {
            write.commit().await?;
            let mut version = version_of(row, Some(active));
            version.unchanged = true;
            return Ok(version);
        }

        let id = Uuid::new_v4();
        let created_at = now();
        let seq = last_seq(&*write, site.id).await? + 1;
        let bytes: i64 = commit.files.iter().map(|f| sizes[&f.hash]).sum();
        let version = pages_version::ActiveModel {
            id: Set(id),
            site_id: Set(site.id),
            owner: Set(owner.to_owned()),
            created_at: Set(created_at),
            seq: Set(seq),
            created_by: Set(created_by.to_owned()),
            files: Set(commit.files.len() as i64),
            bytes: Set(bytes),
            not_found: Set(commit.not_found_handling.as_str().to_owned()),
            html_handling: Set(commit.html_handling.as_str().to_owned()),
            markdown_negotiation: Set(commit.markdown_negotiation),
        };
        version.insert(&*write).await?;
        let rows: Vec<pages_file::ActiveModel> = commit
            .files
            .iter()
            .map(|f| pages_file::ActiveModel {
                version_id: Set(id),
                path: Set(f.path.clone()),
                hash: Set(f.hash.clone()),
                size: Set(sizes[&f.hash]),
                content_type: Set(f
                    .content_type
                    .clone()
                    .unwrap_or_else(|| content_type_for(&f.path).to_owned())),
            })
            .collect();
        for chunk in rows.chunks(CHUNK) {
            pages_file::Entity::insert_many(chunk.to_vec())
                .exec_without_returning(&*write)
                .await?;
        }
        let active = match commit.activate {
            true => Some(id),
            false => site.pages_version,
        };
        if commit.activate {
            set_version(&mut write, owner, site.clone(), Some(id)).await?;
        }
        // A version just committed without activating stays even with
        // `keep_versions = 0`, so it can be activated.
        let keep = limits.keep_versions.max(usize::from(!commit.activate));
        prune_site(&*write, site.id, active, keep).await?;
        collect_blobs(&*write, Some(owner), now() - limits.uncommitted_ttl).await?;
        write.commit().await?;
        Ok(PagesVersion {
            id,
            site_id: site.id,
            created_at,
            created_by: created_by.to_owned(),
            files: commit.files.len() as u64,
            bytes: bytes as u64,
            not_found_handling: commit.not_found_handling,
            html_handling: commit.html_handling,
            markdown_negotiation: commit.markdown_negotiation,
            active: commit.activate,
            unchanged: false,
        })
    }

    /// Makes `version` (of `key`) the one edges serve: a deploy, or a
    /// rollback to an older version.
    pub async fn pages_activate(
        &self,
        owner: &str,
        key: &Key,
        version: Uuid,
    ) -> Result<PagesVersion, StoreError> {
        let mut write = self.begin_write().await?;
        let site = super::sites::require(&*write, owner, key).await?;
        let row = pages_version::Entity::find_by_id(version)
            .one(&*write)
            .await?
            .filter(|v| v.site_id == site.id)
            .ok_or_else(|| {
                StoreError::NotFound(format!("site {key} has no Pages version {version}"))
            })?;
        if site.pages_version != Some(version) {
            set_version(&mut write, owner, site, Some(version)).await?;
        }
        write.commit().await?;
        Ok(version_of(row, Some(version)))
    }

    /// Stops serving Pages for `key`: its origin serves again (a site
    /// without one answers "Nothing deployed yet"). The versions stay
    /// (activate one to serve it again). Returns the site's version before,
    /// if any.
    pub async fn pages_deactivate(
        &self,
        owner: &str,
        key: &Key,
    ) -> Result<Option<Uuid>, StoreError> {
        let mut write = self.begin_write().await?;
        let site = super::sites::require(&*write, owner, key).await?;
        let before = site.pages_version;
        if before.is_some() {
            set_version(&mut write, owner, site, None).await?;
        }
        write.commit().await?;
        Ok(before)
    }

    /// The newest versions of `key`, newest first (in commit order), and
    /// the active one last if it is older.
    pub async fn pages_versions(
        &self,
        owner: &str,
        key: &Key,
    ) -> Result<Vec<PagesVersion>, StoreError> {
        let site = super::sites::require(self.db(), owner, key).await?;
        let mut rows = pages_version::Entity::find()
            .filter(pages_version::Column::SiteId.eq(site.id))
            .order_by_desc(pages_version::Column::Seq)
            .order_by_desc(pages_version::Column::Id)
            .limit(MAX_LISTED)
            .all(self.db())
            .await?;
        if let Some(active) = site.pages_version
            && !rows.iter().any(|row| row.id == active)
            && let Some(row) = pages_version::Entity::find_by_id(active)
                .one(self.db())
                .await?
        {
            rows.push(row);
        }
        Ok(rows
            .into_iter()
            .map(|row| version_of(row, site.pages_version))
            .collect())
    }

    /// A version with all its files, for edges.
    pub async fn pages_manifest(&self, version: Uuid) -> Result<PagesManifest, StoreError> {
        let row = pages_version::Entity::find_by_id(version)
            .one(self.db())
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("no Pages version {version}")))?;
        let files = pages_file::Entity::find()
            .filter(pages_file::Column::VersionId.eq(version))
            .order_by_asc(pages_file::Column::Path)
            .all(self.db())
            .await?
            .into_iter()
            .map(|f| PagesManifestFile {
                path: f.path,
                hash: f.hash,
                size: f.size as u64,
                content_type: f.content_type,
            })
            .collect();
        Ok(PagesManifest {
            version,
            site_id: row.site_id,
            not_found_handling: not_found(&row.not_found),
            html_handling: html_handling(&row.html_handling),
            markdown_negotiation: row.markdown_negotiation,
            files,
        })
    }

    /// The Pages clean-up, hourly: drops the versions of every site beyond
    /// `keep_versions`, the blob rows of every owner no version uses past
    /// the TTL, then the body files on disk that no blob row and no version
    /// uses and that are older than an hour (both against `now`).
    pub async fn pages_gc(&self, now: i64, limits: &PagesLimits) -> Result<PagesGc, StoreError> {
        let blobs = self.blobs()?;
        let mut gc = PagesGc::default();

        let crowded: Vec<(Uuid, i64)> = pages_version::Entity::find()
            .select_only()
            .column(pages_version::Column::SiteId)
            .column_as(pages_version::Column::Id.count(), "versions")
            .group_by(pages_version::Column::SiteId)
            .having(
                Expr::expr(pages_version::Column::Id.count()).gt(i64::try_from(
                    limits.keep_versions,
                )
                .unwrap_or(i64::MAX - 1)
                    + 1),
            )
            .into_tuple()
            .all(self.db())
            .await?;
        for (site_id, _) in crowded {
            let write = self.begin_write().await?;
            let active = site::Entity::find_by_id(site_id)
                .one(&*write)
                .await?
                .and_then(|s| s.pages_version);
            gc.versions += prune_site(&*write, site_id, active, limits.keep_versions).await?;
            write.commit().await?;
        }

        let write = self.begin_write().await?;
        gc.blobs = collect_blobs(&*write, None, now - limits.uncommitted_ttl).await?;
        write.commit().await?;

        // The walk outside the write lock; the check and the removal under
        // it, so no commit or upload record slips in between.
        let walked = {
            let blobs = blobs.clone();
            tokio::task::spawn_blocking(move || {
                blobs.list().map(|hashes| {
                    hashes
                        .into_iter()
                        .filter_map(|h| blobs.modified(&h).map(|at| (h, at)))
                        .collect::<Vec<_>>()
                })
            })
            .await
            .map_err(|err| StoreError::Unavailable(format!("listing Pages bodies: {err}")))?
            .map_err(|err| StoreError::Unavailable(format!("listing Pages bodies: {err}")))?
        };
        let old: HashMap<String, i64> = walked
            .into_iter()
            .filter(|(_, at)| *at < now - BODY_GRACE)
            .collect();
        let candidates: Vec<String> = old.keys().cloned().collect();
        let mut used = HashSet::new();
        let write = self.begin_write().await?;
        for chunk in candidates.chunks(CHUNK) {
            let rows: Vec<String> = pages_blob::Entity::find()
                .select_only()
                .column(pages_blob::Column::Hash)
                .filter(pages_blob::Column::Hash.is_in(chunk.iter().cloned()))
                .into_tuple()
                .all(&*write)
                .await?;
            used.extend(rows);
            let files: Vec<String> = pages_file::Entity::find()
                .select_only()
                .column(pages_file::Column::Hash)
                .filter(pages_file::Column::Hash.is_in(chunk.iter().cloned()))
                .into_tuple()
                .all(&*write)
                .await?;
            used.extend(files);
        }
        // Still under the lock: an upload placing the same body now records
        // its row only after this.
        for (hash, at) in old {
            // Uploaded again since the walk: its row may be on the way.
            if used.contains(&hash) || blobs.modified(&hash) != Some(at) {
                continue;
            }
            match blobs.remove(&hash) {
                Ok(()) => gc.bodies += 1,
                Err(err) => tracing::warn!("cannot remove the Pages body {hash}: {err}"),
            }
        }
        write.commit().await?;
        Ok(gc)
    }
}

/// Refuses (conflict) a move of `site_ids` to owner `to` that would put `to`
/// over its Pages storage quota (its own limit, else `limits`): what it keeps plus
/// the bodies of the sites' versions it has no blob row for yet. Its older versions
/// make room first, as for an upload (see [`relieve`]); call it in the move's
/// transaction, before anything is written.
pub(super) async fn check_move_room(
    db: &impl ConnectionTrait,
    site_ids: &[Uuid],
    to: &str,
    limits: &PagesLimits,
) -> Result<(), StoreError> {
    let limits = &owner_pages(db, to, limits).await?;
    let mut bodies: HashMap<String, i64> = HashMap::new();
    for chunk in site_ids.chunks(IN_CHUNK) {
        let ids: Vec<Uuid> = pages_version::Entity::find()
            .select_only()
            .column(pages_version::Column::Id)
            .filter(pages_version::Column::SiteId.is_in(chunk.iter().copied()))
            .filter(pages_version::Column::Owner.ne(to))
            .into_tuple()
            .all(db)
            .await?;
        for ids in ids.chunks(IN_CHUNK) {
            let rows: Vec<(String, i64)> = pages_file::Entity::find()
                .select_only()
                .column(pages_file::Column::Hash)
                .column(pages_file::Column::Size)
                .filter(pages_file::Column::VersionId.is_in(ids.iter().copied()))
                .distinct()
                .into_tuple()
                .all(db)
                .await?;
            bodies.extend(rows);
        }
    }
    let hashes: Vec<String> = bodies.keys().cloned().collect();
    for chunk in hashes.chunks(IN_CHUNK) {
        let have: Vec<String> = pages_blob::Entity::find()
            .select_only()
            .column(pages_blob::Column::Hash)
            .filter(pages_blob::Column::Owner.eq(to))
            .filter(pages_blob::Column::Hash.is_in(chunk.iter().cloned()))
            .into_tuple()
            .all(db)
            .await?;
        for hash in have {
            bodies.remove(&hash);
        }
    }
    let incoming: u64 = bodies
        .values()
        .map(|size| u64::try_from(*size).unwrap_or(0))
        .sum();
    if incoming == 0 {
        return Ok(());
    }
    let used = relieve(db, to, incoming, limits).await?;
    let limit = limits.max_stored_per_owner;
    let total = used.saturating_add(incoming);
    if total > limit {
        return Err(StoreError::Conflict(format!(
            "{to} would store {} of {} allowed for Pages after the move; {}",
            human_bytes(total),
            human_bytes(limit),
            what_stays(limits)
        )));
    }
    Ok(())
}

/// Hands the versions of `site_ids` to `to` (the sites move to that
/// owner). The blob rows their files use are copied to `to` where it has
/// none yet (the bytes are on disk once anyway), so it can commit with them
/// and its quota counts them; the previous owners' rows that no version of
/// theirs uses any more then go as after a site delete (past `ttl`; the
/// hourly [`Store::pages_gc`] takes the rest).
pub(super) async fn move_site_versions(
    db: &impl ConnectionTrait,
    site_ids: &[Uuid],
    to: &str,
    ttl: i64,
) -> Result<(), StoreError> {
    let mut versions: Vec<(Uuid, String)> = Vec::new();
    for chunk in site_ids.chunks(IN_CHUNK) {
        let rows: Vec<(Uuid, String)> = pages_version::Entity::find()
            .select_only()
            .column(pages_version::Column::Id)
            .column(pages_version::Column::Owner)
            .filter(pages_version::Column::SiteId.is_in(chunk.iter().copied()))
            .into_tuple()
            .all(db)
            .await?;
        versions.extend(rows);
    }
    if versions.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = versions.iter().map(|(id, _)| *id).collect();
    let mut bodies: HashMap<String, i64> = HashMap::new();
    for chunk in ids.chunks(IN_CHUNK) {
        let rows: Vec<(String, i64)> = pages_file::Entity::find()
            .select_only()
            .column(pages_file::Column::Hash)
            .column(pages_file::Column::Size)
            .filter(pages_file::Column::VersionId.is_in(chunk.iter().copied()))
            .distinct()
            .into_tuple()
            .all(db)
            .await?;
        bodies.extend(rows);
        pages_version::Entity::update_many()
            .col_expr(pages_version::Column::Owner, Expr::value(to))
            .filter(pages_version::Column::Id.is_in(chunk.iter().copied()))
            .exec(db)
            .await?;
    }
    let at = now();
    let mut hashes: Vec<String> = bodies.keys().cloned().collect();
    hashes.sort();
    let rows: Vec<pages_blob::ActiveModel> = hashes
        .into_iter()
        .map(|hash| pages_blob::ActiveModel {
            owner: Set(to.to_owned()),
            size: Set(bodies[&hash]),
            hash: Set(hash),
            created_at: Set(at),
        })
        .collect();
    for chunk in rows.chunks(CHUNK) {
        pages_blob::Entity::insert_many(chunk.to_vec())
            .on_conflict(
                OnConflict::columns([pages_blob::Column::Owner, pages_blob::Column::Hash])
                    .do_nothing()
                    .to_owned(),
            )
            .exec_without_returning(db)
            .await?;
    }
    let before: HashSet<String> = versions
        .into_iter()
        .map(|(_, owner)| owner)
        .filter(|owner| owner != to)
        .collect();
    for owner in before {
        collect_blobs(db, Some(&owner), at - ttl).await?;
    }
    Ok(())
}

/// Removes the versions of a deleted site, and its owner's blob rows no
/// version uses past `ttl` (their bodies go in the next
/// [`Store::pages_gc`]).
pub(super) async fn delete_site_versions(
    db: &impl ConnectionTrait,
    owner: &str,
    site_id: Uuid,
    ttl: i64,
) -> Result<(), StoreError> {
    let ids: Vec<Uuid> = pages_version::Entity::find()
        .select_only()
        .column(pages_version::Column::Id)
        .filter(pages_version::Column::SiteId.eq(site_id))
        .into_tuple()
        .all(db)
        .await?;
    delete_versions(db, &ids).await?;
    collect_blobs(db, Some(owner), now() - ttl).await?;
    Ok(())
}

/// Removes versions with their files; returns how many.
async fn delete_versions(db: &impl ConnectionTrait, ids: &[Uuid]) -> Result<u64, StoreError> {
    let mut removed = 0;
    for chunk in ids.chunks(CHUNK) {
        pages_file::Entity::delete_many()
            .filter(pages_file::Column::VersionId.is_in(chunk.iter().copied()))
            .exec(db)
            .await?;
        removed += pages_version::Entity::delete_many()
            .filter(pages_version::Column::Id.is_in(chunk.iter().copied()))
            .exec(db)
            .await?
            .rows_affected;
    }
    Ok(removed)
}

/// Drops a site's versions beyond the `keep` newest besides `active`.
async fn prune_site(
    db: &impl ConnectionTrait,
    site_id: Uuid,
    active: Option<Uuid>,
    keep: usize,
) -> Result<u64, StoreError> {
    let ids: Vec<Uuid> = pages_version::Entity::find()
        .select_only()
        .column(pages_version::Column::Id)
        .filter(pages_version::Column::SiteId.eq(site_id))
        .order_by_desc(pages_version::Column::Seq)
        .order_by_desc(pages_version::Column::Id)
        .into_tuple()
        .all(db)
        .await?;
    let old: Vec<Uuid> = ids
        .into_iter()
        .filter(|id| Some(*id) != active)
        .skip(keep)
        .collect();
    delete_versions(db, &old).await
}

/// Removes the blob rows of `owner` (of every owner for `None`) that no
/// version of the same owner uses and that were last uploaded or confirmed
/// before `cutoff`. Returns how many.
async fn collect_blobs(
    db: &impl ConnectionTrait,
    owner: Option<&str>,
    cutoff: i64,
) -> Result<u64, StoreError> {
    let used = Query::select()
        .expr(Expr::val(1))
        .from(pages_file::Entity)
        .inner_join(
            pages_version::Entity,
            Expr::col((pages_version::Entity, pages_version::Column::Id))
                .equals((pages_file::Entity, pages_file::Column::VersionId)),
        )
        .and_where(
            Expr::col((pages_file::Entity, pages_file::Column::Hash))
                .equals((pages_blob::Entity, pages_blob::Column::Hash)),
        )
        .and_where(
            Expr::col((pages_version::Entity, pages_version::Column::Owner))
                .equals((pages_blob::Entity, pages_blob::Column::Owner)),
        )
        .to_owned();
    let mut delete = pages_blob::Entity::delete_many()
        .filter(pages_blob::Column::CreatedAt.lt(cutoff))
        .filter(Expr::not_exists(used));
    if let Some(owner) = owner {
        delete = delete.filter(pages_blob::Column::Owner.eq(owner));
    }
    Ok(delete.exec(db).await?.rows_affected)
}

/// Makes room in `owner`'s quota for `room` more bytes: drops its oldest
/// inactive versions (across its sites, by `created_at`, then `seq`), one
/// at a time, each followed by the collection of its blob rows no version
/// uses past the TTL, until `room` fits or nothing is left to drop. Never a
/// site's active version nor its newest other one (the rollback target).
/// Returns the bytes stored then.
async fn relieve(
    db: &impl ConnectionTrait,
    owner: &str,
    room: u64,
    limits: &PagesLimits,
) -> Result<u64, StoreError> {
    let limit = limits.max_stored_per_owner;
    let mut used = stored(db, owner).await?;
    if used.saturating_add(room) <= limit {
        return Ok(used);
    }
    let active: HashSet<Uuid> = site::Entity::find()
        .filter(site::Column::Owner.eq(owner))
        .all(db)
        .await?
        .into_iter()
        .filter_map(|s| s.pages_version)
        .collect();
    let versions: Vec<(Uuid, Uuid, i64)> = pages_version::Entity::find()
        .select_only()
        .column(pages_version::Column::Id)
        .column(pages_version::Column::SiteId)
        .column(pages_version::Column::Seq)
        .filter(pages_version::Column::Owner.eq(owner))
        .order_by_asc(pages_version::Column::CreatedAt)
        .order_by_asc(pages_version::Column::Seq)
        .into_tuple()
        .all(db)
        .await?;
    // The newest inactive version per site.
    let mut previous: HashMap<Uuid, i64> = HashMap::new();
    for (id, site_id, seq) in &versions {
        if active.contains(id) {
            continue;
        }
        let newest = previous.entry(*site_id).or_insert(*seq);
        if *seq > *newest {
            *newest = *seq;
        }
    }
    let cutoff = now() - limits.uncommitted_ttl;
    for (id, site_id, seq) in versions {
        if active.contains(&id) || previous.get(&site_id) == Some(&seq) {
            continue;
        }
        delete_versions(db, &[id]).await?;
        collect_blobs(db, Some(owner), cutoff).await?;
        used = stored(db, owner).await?;
        if used.saturating_add(room) <= limit {
            break;
        }
    }
    Ok(used)
}

/// Bytes of the bodies `owner` keeps.
pub(super) async fn stored(db: &impl ConnectionTrait, owner: &str) -> Result<u64, StoreError> {
    // SUM of a bigint is numeric on Postgres: cast back.
    let sum: Option<i64> = pages_blob::Entity::find()
        .select_only()
        .expr(Func::coalesce([
            Expr::from(Func::cast_as(
                Func::sum(Expr::col(pages_blob::Column::Size)),
                Alias::new("BIGINT"),
            )),
            Expr::val(0_i64),
        ]))
        .filter(pages_blob::Column::Owner.eq(owner))
        .into_tuple()
        .one(db)
        .await?;
    Ok(u64::try_from(sum.unwrap_or(0)).unwrap_or(0))
}

/// The highest `seq` of a site's versions (0 for none).
async fn last_seq(db: &impl ConnectionTrait, site_id: Uuid) -> Result<i64, StoreError> {
    Ok(pages_version::Entity::find()
        .filter(pages_version::Column::SiteId.eq(site_id))
        .order_by_desc(pages_version::Column::Seq)
        .one(db)
        .await?
        .map_or(0, |v| v.seq))
}

/// The owner is at its quota, after [`relieve`]: nothing new goes in.
fn quota_full(used: u64, limits: &PagesLimits) -> StoreError {
    StoreError::TooLarge(format!(
        "Pages storage quota reached: {} of {} stored; {}",
        human_bytes(used),
        human_bytes(limits.max_stored_per_owner),
        what_stays(limits)
    ))
}

/// An upload does not fit in what is left of the quota, after [`relieve`].
pub fn quota_exceeded(used: u64, limits: &PagesLimits) -> StoreError {
    let limit = limits.max_stored_per_owner;
    StoreError::TooLarge(format!(
        "Pages storage quota: {} of {} stored, this body does not fit in the {} left; {}",
        human_bytes(used),
        human_bytes(limit),
        human_bytes(limit.saturating_sub(used)),
        what_stays(limits)
    ))
}

/// The end of a quota error: what still counts once older versions made room.
fn what_stays(limits: &PagesLimits) -> String {
    format!(
        "older versions were removed already; what is left is the active and the previous version \
         of each site and uploads of the last {} that no version uses",
        human_secs(limits.uncommitted_ttl)
    )
}

/// `90 s`, `30 min`, `24 h`.
fn human_secs(secs: i64) -> String {
    match secs {
        s if s >= 3600 && s % 3600 == 0 => format!("{} h", s / 3600),
        s if s >= 60 && s % 60 == 0 => format!("{} min", s / 60),
        s => format!("{s} s"),
    }
}

/// `512 B`, `1.5 KiB`, `1.0 GiB`.
fn human_bytes(bytes: u64) -> String {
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

async fn set_version(
    write: &mut super::Write<'_>,
    owner: &str,
    site: site::Model,
    version: Option<Uuid>,
) -> Result<(), StoreError> {
    let id = site.id;
    let mut model: site::ActiveModel = site.into();
    model.pages_version = Set(version);
    model.updated_at = Set(now());
    model.update(&**write).await?;
    write.record(owner, kind::SITE, id, "pages").await
}

fn not_found(text: &str) -> NotFoundHandling {
    NotFoundHandling::parse(text).unwrap_or_default()
}

fn html_handling(text: &str) -> HtmlHandling {
    HtmlHandling::parse(text).unwrap_or_default()
}

fn version_of(row: pages_version::Model, active: Option<Uuid>) -> PagesVersion {
    PagesVersion {
        id: row.id,
        site_id: row.site_id,
        created_at: row.created_at,
        created_by: row.created_by,
        files: row.files as u64,
        bytes: row.bytes as u64,
        not_found_handling: not_found(&row.not_found),
        html_handling: html_handling(&row.html_handling),
        markdown_negotiation: row.markdown_negotiation,
        active: active == Some(row.id),
        unchanged: false,
    }
}

/// Version `id` if `commit` would make the same one: the same handling and
/// files (path, hash, content type as stored). Read in the commit's
/// transaction, so no deploy slips in between.
async fn same_as(
    db: &impl ConnectionTrait,
    id: Uuid,
    commit: &PagesCommit,
) -> Result<Option<pages_version::Model>, StoreError> {
    let Some(row) = pages_version::Entity::find_by_id(id).one(db).await? else {
        return Ok(None);
    };
    if row.files != commit.files.len() as i64
        || not_found(&row.not_found) != commit.not_found_handling
        || html_handling(&row.html_handling) != commit.html_handling
        || row.markdown_negotiation != commit.markdown_negotiation
    {
        return Ok(None);
    }
    let mut wanted: HashMap<&str, (&str, &str)> = commit
        .files
        .iter()
        .map(|f| {
            let content_type = f
                .content_type
                .as_deref()
                .unwrap_or_else(|| content_type_for(&f.path));
            (f.path.as_str(), (f.hash.as_str(), content_type))
        })
        .collect();
    let stored = pages_file::Entity::find()
        .filter(pages_file::Column::VersionId.eq(id))
        .all(db)
        .await?;
    for file in &stored {
        match wanted.remove(file.path.as_str()) {
            Some((hash, content_type))
                if hash == file.hash && content_type == file.content_type => {}
            _ => return Ok(None),
        }
    }
    Ok(wanted.is_empty().then_some(row))
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use mycel_api::types::{HtmlHandling, PagesCommit, PagesFile};

    use crate::{
        blobs::hash_hex,
        store::{DEFAULT_OWNER, Key, PagesLimits, SiteSpec, StoreError, testing},
    };

    fn limits(max_files: usize) -> PagesLimits {
        PagesLimits {
            max_files,
            ..Default::default()
        }
    }

    fn spec(name: &str, host: &str) -> SiteSpec {
        testing::site_spec(name, &[host], "http://10.0.0.1:8080")
    }

    fn file(path: &str, hash: &str) -> PagesFile {
        PagesFile {
            path: path.into(),
            hash: hash.into(),
            content_type: None,
        }
    }

    #[tokio::test]
    async fn a_commit_like_the_active_version_makes_none() {
        for test in testing::all().await {
            let store = &test.store;
            store
                .create_site(DEFAULT_OWNER, spec("web", "web.test"))
                .await
                .unwrap();
            let key = Key::Name("web".into());
            let blobs = store.blobs().unwrap();
            let (index, css) = (
                Bytes::from_static(b"<h1>hi</h1>"),
                Bytes::from_static(b"body{}"),
            );
            let (hi, hc) = (hash_hex(&index), hash_hex(&css));
            for (hash, data) in [(&hi, &index), (&hc, &css)] {
                let size = blobs.put_bytes(hash, data.clone()).await.unwrap();
                store
                    .pages_blob_uploaded(DEFAULT_OWNER, hash, size, &limits(10))
                    .await
                    .unwrap();
            }
            let a = PagesCommit {
                files: vec![file("/index.html", &hi), file("/a.css", &hc)],
                not_found_handling: Default::default(),
                html_handling: Default::default(),
                markdown_negotiation: false,
                activate: true,
            };
            let ten = limits(10);
            let commit = |c: PagesCommit| store.pages_commit(DEFAULT_OWNER, &key, c, "local", &ten);
            let count = || async {
                store
                    .pages_versions(DEFAULT_OWNER, &key)
                    .await
                    .unwrap()
                    .len()
            };

            let v1 = commit(a.clone()).await.unwrap();
            assert!(!v1.unchanged);

            // The same again, in another order and with a content type
            // spelled out as the default: the active one, no change.
            let before = store.version().await.unwrap();
            let mut same = a.clone();
            same.files.reverse();
            same.files[0].content_type = Some("text/css; charset=utf-8".into());
            let again = commit(same).await.unwrap();
            assert!(again.unchanged && again.active);
            assert_eq!(again.id, v1.id);
            assert_eq!(store.version().await.unwrap(), before);
            assert_eq!(count().await, 1);

            // Without activate: always a new version.
            let kept = commit(PagesCommit {
                activate: false,
                ..a.clone()
            })
            .await
            .unwrap();
            assert!(!kept.unchanged && kept.id != v1.id);

            // Other handling, another content type, a file less: new ones.
            let handling = commit(PagesCommit {
                html_handling: HtmlHandling::DropTrailingSlash,
                ..a.clone()
            })
            .await
            .unwrap();
            assert!(!handling.unchanged && handling.id != v1.id);
            let markdown = commit(PagesCommit {
                markdown_negotiation: true,
                ..a.clone()
            })
            .await
            .unwrap();
            assert!(!markdown.unchanged && markdown.id != v1.id && markdown.markdown_negotiation);
            let mut typed = a.clone();
            typed.files[1].content_type = Some("text/plain".into());
            let typed = commit(typed).await.unwrap();
            assert!(!typed.unchanged && typed.id != handling.id);
            let fewer = commit(PagesCommit {
                files: vec![file("/index.html", &hi)],
                ..a.clone()
            })
            .await
            .unwrap();
            assert!(!fewer.unchanged && fewer.id != typed.id);

            // Like an older version but not the active one: a new one.
            let back = commit(a.clone()).await.unwrap();
            assert!(!back.unchanged);
            assert!(back.id != v1.id && back.active);
            assert_eq!(count().await, 7);
        }
    }

    #[tokio::test]
    async fn upload_commit_activate() {
        for test in testing::all().await {
            let store = &test.store;
            let site = store
                .create_site(DEFAULT_OWNER, spec("web", "web.test"))
                .await
                .unwrap();
            let key = Key::Name("web".into());
            let index = Bytes::from_static(b"<h1>hi</h1>");
            let css = Bytes::from_static(b"body{}");
            let (hi, hc) = (hash_hex(&index), hash_hex(&css));

            let missing = store
                .pages_missing(
                    DEFAULT_OWNER,
                    &[hi.clone(), hc.clone(), hi.clone()],
                    &limits(10),
                )
                .await
                .unwrap();
            assert_eq!(missing, vec![hi.clone(), hc.clone()]);

            // Committing before the upload fails.
            let commit = PagesCommit {
                files: vec![file("/index.html", &hi), file("/a.css", &hc)],
                not_found_handling: Default::default(),
                html_handling: HtmlHandling::ForceTrailingSlash,
                markdown_negotiation: true,
                activate: true,
            };
            let err = store
                .pages_commit(DEFAULT_OWNER, &key, commit.clone(), "local", &limits(10))
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::Invalid(_)), "{err}");

            let blobs = store.blobs().unwrap();
            for (hash, data) in [(&hi, &index), (&hc, &css)] {
                let size = blobs.put_bytes(hash, data.clone()).await.unwrap();
                store
                    .pages_blob_uploaded(DEFAULT_OWNER, hash, size, &limits(10))
                    .await
                    .unwrap();
            }
            // Uploaded twice: no error.
            store
                .pages_blob_uploaded(DEFAULT_OWNER, &hi, 11, &limits(10))
                .await
                .unwrap();
            assert!(
                store
                    .pages_missing(DEFAULT_OWNER, &[hi.clone(), hc.clone()], &limits(10))
                    .await
                    .unwrap()
                    .is_empty()
            );
            // Another owner has not uploaded them.
            assert_eq!(
                store
                    .pages_missing("other", std::slice::from_ref(&hi), &limits(10))
                    .await
                    .unwrap(),
                vec![hi.clone()]
            );

            let before = store.version().await.unwrap();
            let v1 = store
                .pages_commit(DEFAULT_OWNER, &key, commit.clone(), "local", &limits(10))
                .await
                .unwrap();
            assert!(v1.active);
            assert_eq!((v1.files, v1.bytes), (2, 17));
            assert_eq!(v1.html_handling, HtmlHandling::ForceTrailingSlash);
            assert!(v1.markdown_negotiation);
            assert!(store.version().await.unwrap() > before);
            let got = store.get_site(DEFAULT_OWNER, &key).await.unwrap();
            assert_eq!(got.pages_version, Some(v1.id));
            let snapshot = store.snapshot().await.unwrap();
            assert_eq!(snapshot.site("web.test").unwrap().pages, Some(v1.id));

            let manifest = store.pages_manifest(v1.id).await.unwrap();
            assert_eq!(manifest.site_id, site.id);
            assert_eq!(manifest.files[0].path, "/a.css");
            assert_eq!(manifest.files[0].content_type, "text/css; charset=utf-8");
            assert_eq!(manifest.files[1].size, 11);
            assert_eq!(manifest.html_handling, HtmlHandling::ForceTrailingSlash);
            assert!(manifest.markdown_negotiation);

            // A version committed without it is served the default way.
            let v0 = store
                .pages_commit(
                    DEFAULT_OWNER,
                    &key,
                    PagesCommit {
                        html_handling: Default::default(),
                        markdown_negotiation: false,
                        activate: false,
                        ..commit.clone()
                    },
                    "local",
                    &limits(10),
                )
                .await
                .unwrap();
            assert_eq!(v0.html_handling, HtmlHandling::AutoTrailingSlash);
            assert!(!v0.markdown_negotiation);
            assert!(
                !store
                    .pages_manifest(v0.id)
                    .await
                    .unwrap()
                    .markdown_negotiation
            );
            assert_eq!(
                store.pages_manifest(v0.id).await.unwrap().html_handling,
                HtmlHandling::AutoTrailingSlash
            );

            let v2 = store
                .pages_commit(
                    DEFAULT_OWNER,
                    &key,
                    PagesCommit {
                        activate: false,
                        ..commit.clone()
                    },
                    "local",
                    &limits(10),
                )
                .await
                .unwrap();
            assert!(!v2.active);
            store
                .pages_activate(DEFAULT_OWNER, &key, v2.id)
                .await
                .unwrap();
            let listed = store.pages_versions(DEFAULT_OWNER, &key).await.unwrap();
            assert_eq!(listed.len(), 3);
            assert!(listed.iter().any(|v| v.id == v2.id && v.active));
            assert!(listed.iter().any(|v| v.id == v1.id && !v.active));
            // Rollback.
            store
                .pages_activate(DEFAULT_OWNER, &key, v1.id)
                .await
                .unwrap();
            assert_eq!(
                store
                    .get_site(DEFAULT_OWNER, &key)
                    .await
                    .unwrap()
                    .pages_version,
                Some(v1.id)
            );
            // Back to the origin, and again (no change the second time).
            assert_eq!(
                store.pages_deactivate(DEFAULT_OWNER, &key).await.unwrap(),
                Some(v1.id)
            );
            let version = store.version().await.unwrap();
            assert_eq!(
                store.pages_deactivate(DEFAULT_OWNER, &key).await.unwrap(),
                None
            );
            assert_eq!(store.version().await.unwrap(), version);
            let snapshot = store.snapshot().await.unwrap();
            assert_eq!(snapshot.site("web.test").unwrap().pages, None);
            store
                .pages_activate(DEFAULT_OWNER, &key, v1.id)
                .await
                .unwrap();

            // Bad input.
            for bad in [
                vec![file("index.html", &hi)],
                vec![file("/a", &hi), file("/a", &hc)],
                vec![file("/a", "nothex")],
            ] {
                let commit = PagesCommit {
                    files: bad,
                    ..commit.clone()
                };
                assert!(
                    store
                        .pages_commit(DEFAULT_OWNER, &key, commit, "local", &limits(10))
                        .await
                        .is_err()
                );
            }
            assert!(
                store
                    .pages_commit(DEFAULT_OWNER, &key, commit.clone(), "local", &limits(1))
                    .await
                    .is_err()
            );
            // Another owner cannot use this owner's bodies.
            store
                .create_site("other", spec("o", "o.test"))
                .await
                .unwrap();
            assert!(
                store
                    .pages_commit(
                        "other",
                        &Key::Name("o".into()),
                        commit,
                        "local",
                        &limits(10)
                    )
                    .await
                    .is_err()
            );

            store.delete_site(DEFAULT_OWNER, &key).await.unwrap();
            assert!(store.pages_manifest(v1.id).await.is_err());
        }
    }

    /// Uploads `data` for `owner` and returns its hash.
    async fn upload(store: &crate::store::Store, owner: &str, data: &[u8]) -> String {
        let hash = hash_hex(data);
        let size = store
            .blobs()
            .unwrap()
            .put_bytes(&hash, Bytes::copy_from_slice(data))
            .await
            .unwrap();
        store
            .pages_blob_uploaded(owner, &hash, size, &limits(10))
            .await
            .unwrap();
        hash
    }

    fn one_file(hash: &str, activate: bool) -> PagesCommit {
        PagesCommit {
            files: vec![file("/index.html", hash)],
            not_found_handling: Default::default(),
            html_handling: Default::default(),
            markdown_negotiation: false,
            activate,
        }
    }

    #[tokio::test]
    async fn versions_of_one_second_are_listed_newest_first() {
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, sea_query::Expr};

        use crate::store::entity::pages_version;

        for test in testing::all().await {
            let store = &test.store;
            let site = store
                .create_site(DEFAULT_OWNER, spec("web", "web.test"))
                .await
                .unwrap();
            let key = Key::Name("web".into());
            for round in 0..8 {
                let a = upload(store, DEFAULT_OWNER, format!("a{round}").as_bytes()).await;
                let b = upload(store, DEFAULT_OWNER, format!("b{round}").as_bytes()).await;
                let first = store
                    .pages_commit(
                        DEFAULT_OWNER,
                        &key,
                        one_file(&a, true),
                        "local",
                        &limits(10),
                    )
                    .await
                    .unwrap();
                let second = store
                    .pages_commit(
                        DEFAULT_OWNER,
                        &key,
                        one_file(&b, true),
                        "local",
                        &limits(10),
                    )
                    .await
                    .unwrap();
                // All in one second, whatever the clock did.
                pages_version::Entity::update_many()
                    .col_expr(pages_version::Column::CreatedAt, Expr::value(1_000_i64))
                    .filter(pages_version::Column::SiteId.eq(site.id))
                    .exec(store.db())
                    .await
                    .unwrap();
                let listed = store.pages_versions(DEFAULT_OWNER, &key).await.unwrap();
                assert_eq!(listed[0].id, second.id, "round {round}");
                assert!(listed[0].active);
                assert_eq!(listed[1].id, first.id, "round {round}");
            }
        }
    }

    #[tokio::test]
    async fn the_active_version_is_always_listed() {
        for test in testing::all().await {
            let store = &test.store;
            store
                .create_site(DEFAULT_OWNER, spec("web", "web.test"))
                .await
                .unwrap();
            let key = Key::Name("web".into());
            let keep = PagesLimits {
                keep_versions: 100,
                ..Default::default()
            };
            let hash = upload(store, DEFAULT_OWNER, b"<h1>hi</h1>").await;
            let active = store
                .pages_commit(DEFAULT_OWNER, &key, one_file(&hash, true), "local", &keep)
                .await
                .unwrap();
            for _ in 0..101 {
                store
                    .pages_commit(DEFAULT_OWNER, &key, one_file(&hash, false), "local", &keep)
                    .await
                    .unwrap();
            }
            let listed = store.pages_versions(DEFAULT_OWNER, &key).await.unwrap();
            assert_eq!(listed.len(), 101);
            assert!(listed[..100].iter().all(|v| !v.active));
            assert_eq!(listed[100].id, active.id);
            assert!(listed[100].active);
        }
    }

    /// Moves the last upload or confirmation of `owner`'s bodies back.
    async fn age_uploads(store: &crate::store::Store, owner: &str, secs: i64) {
        use sea_orm::{
            ColumnTrait, EntityTrait, QueryFilter,
            sea_query::{Expr, ExprTrait},
        };

        use crate::store::entity::pages_blob;

        pages_blob::Entity::update_many()
            .col_expr(
                pages_blob::Column::CreatedAt,
                Expr::col(pages_blob::Column::CreatedAt).sub(secs),
            )
            .filter(pages_blob::Column::Owner.eq(owner))
            .exec(store.db())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn old_versions_are_pruned_but_never_the_active_one() {
        for test in testing::all().await {
            let store = &test.store;
            store
                .create_site(DEFAULT_OWNER, spec("web", "web.test"))
                .await
                .unwrap();
            let key = Key::Name("web".into());
            let hash = upload(store, DEFAULT_OWNER, b"<h1>hi</h1>").await;
            let (key, hash) = (&key, &hash);
            let commit = move |activate, limits: PagesLimits| async move {
                store
                    .pages_commit(
                        DEFAULT_OWNER,
                        key,
                        one_file(hash, activate),
                        "local",
                        &limits,
                    )
                    .await
                    .unwrap()
            };
            let ids = |listed: Vec<mycel_api::types::PagesVersion>| {
                listed.into_iter().map(|v| v.id).collect::<Vec<_>>()
            };
            let keep2 = PagesLimits {
                keep_versions: 2,
                ..Default::default()
            };

            let active = commit(true, keep2).await;
            let mut newer = Vec::new();
            for _ in 0..4 {
                newer.push(commit(false, keep2).await.id);
            }
            let listed = ids(store.pages_versions(DEFAULT_OWNER, key).await.unwrap());
            assert_eq!(listed, vec![newer[3], newer[2], active.id]);
            // Gone with their files.
            assert!(store.pages_manifest(newer[0]).await.is_err());

            // Kept under a larger limit, pruned by the GC under a smaller.
            for _ in 0..3 {
                commit(false, PagesLimits::default()).await;
            }
            assert_eq!(
                store
                    .pages_versions(DEFAULT_OWNER, key)
                    .await
                    .unwrap()
                    .len(),
                6
            );
            let gc = store.pages_gc(crate::store::now(), &keep2).await.unwrap();
            assert_eq!(gc.versions, 3);
            let listed = store.pages_versions(DEFAULT_OWNER, key).await.unwrap();
            assert_eq!(listed.len(), 3);
            assert_eq!(listed[2].id, active.id);
            assert!(listed[2].active);

            // 0: only the active one, and the one just made (to activate).
            let keep0 = PagesLimits {
                keep_versions: 0,
                ..Default::default()
            };
            let fresh = commit(false, keep0).await;
            let listed = ids(store.pages_versions(DEFAULT_OWNER, key).await.unwrap());
            assert_eq!(listed, vec![fresh.id, active.id]);
            store
                .pages_activate(DEFAULT_OWNER, key, fresh.id)
                .await
                .unwrap();
            store.pages_gc(crate::store::now(), &keep0).await.unwrap();
            let listed = ids(store.pages_versions(DEFAULT_OWNER, key).await.unwrap());
            assert_eq!(listed, vec![fresh.id]);
        }
    }

    #[tokio::test]
    async fn unused_uploads_and_bodies_are_collected() {
        for test in testing::all().await {
            let store = &test.store;
            let blobs = store.blobs().unwrap();
            let limits = PagesLimits::default();
            let ttl = limits.uncommitted_ttl;
            store
                .create_site(DEFAULT_OWNER, spec("web", "web.test"))
                .await
                .unwrap();
            store
                .create_site("other", spec("o", "o.test"))
                .await
                .unwrap();
            let key = Key::Name("web".into());

            // Never committed: kept within the TTL, then the row and the
            // body go.
            let lone = upload(store, DEFAULT_OWNER, b"never committed").await;
            let t = crate::store::now();
            let gc = store.pages_gc(t + ttl - 10, &limits).await.unwrap();
            assert_eq!((gc.blobs, gc.bodies), (0, 0));
            assert!(blobs.has(&lone));
            assert_eq!(store.pages_stored(DEFAULT_OWNER).await.unwrap(), 15);
            // `missing` confirms it: a full TTL again.
            age_uploads(store, DEFAULT_OWNER, 100).await;
            assert!(
                store
                    .pages_missing(DEFAULT_OWNER, std::slice::from_ref(&lone), &limits)
                    .await
                    .unwrap()
                    .is_empty()
            );
            let gc = store.pages_gc(t + ttl - 10, &limits).await.unwrap();
            assert_eq!(gc.blobs, 0);
            let gc = store.pages_gc(t + ttl + 1, &limits).await.unwrap();
            assert_eq!((gc.blobs, gc.bodies), (1, 1));
            assert!(!blobs.has(&lone));
            assert_eq!(store.pages_stored(DEFAULT_OWNER).await.unwrap(), 0);

            // A body two owners uploaded stays while one still has it.
            let shared = upload(store, DEFAULT_OWNER, b"shared").await;
            upload(store, "other", b"shared").await;
            age_uploads(store, DEFAULT_OWNER, 2 * ttl).await;
            let t = crate::store::now();
            let gc = store.pages_gc(t + 2 * 3600, &limits).await.unwrap();
            assert_eq!((gc.blobs, gc.bodies), (1, 0));
            assert!(blobs.has(&shared));
            assert_eq!(store.pages_stored("other").await.unwrap(), 6);

            // A body a version uses stays past the TTL; the version's site
            // deleted, the row goes at once when past the TTL, the body in
            // the next GC.
            let used = upload(store, DEFAULT_OWNER, b"<h1>used</h1>").await;
            let v = store
                .pages_commit(DEFAULT_OWNER, &key, one_file(&used, true), "local", &limits)
                .await
                .unwrap();
            age_uploads(store, DEFAULT_OWNER, 2 * ttl).await;
            let t = crate::store::now();
            let gc = store.pages_gc(t + 2 * 3600, &limits).await.unwrap();
            assert_eq!((gc.blobs, gc.bodies), (0, 0));
            assert!(blobs.has(&used));
            assert_eq!(store.pages_stored(DEFAULT_OWNER).await.unwrap(), 13);
            store.delete_site(DEFAULT_OWNER, &key).await.unwrap();
            assert!(store.pages_manifest(v.id).await.is_err());
            assert_eq!(store.pages_stored(DEFAULT_OWNER).await.unwrap(), 0);
            let gc = store.pages_gc(t + 2 * 3600, &limits).await.unwrap();
            assert_eq!((gc.blobs, gc.bodies), (0, 1));
            assert!(!blobs.has(&used));
            // The other owner's row still holds the shared body.
            assert!(blobs.has(&shared));
        }
    }

    #[tokio::test]
    async fn the_quota_counts_each_body_of_an_owner_once() {
        for test in testing::all().await {
            let store = &test.store;
            let limits = PagesLimits {
                max_stored_per_owner: 20,
                ..Default::default()
            };
            let blobs = store.blobs().unwrap();
            let put = |data: &'static [u8]| async move {
                let hash = hash_hex(data);
                let size = blobs
                    .put_bytes(&hash, Bytes::from_static(data))
                    .await
                    .unwrap();
                (
                    hash.clone(),
                    store
                        .pages_blob_uploaded(DEFAULT_OWNER, &hash, size, &limits)
                        .await,
                )
            };
            let (a, ok) = put(b"twelve bytes").await;
            ok.unwrap();
            assert_eq!(
                store
                    .pages_upload_room(DEFAULT_OWNER, &a, 12, &limits)
                    .await
                    .unwrap()
                    .0,
                None
            );
            let b = hash_hex(b"nine byte");
            assert_eq!(
                store
                    .pages_upload_room(DEFAULT_OWNER, &b, 9, &limits)
                    .await
                    .unwrap()
                    .0,
                Some(8)
            );
            // Too large for what is left (an upload side by side).
            let (_, err) = put(b"nine byte").await;
            let err = err.unwrap_err();
            assert!(matches!(err, StoreError::TooLarge(_)), "{err}");
            assert!(
                err.to_string()
                    .starts_with("Pages storage quota: 12 B of 20 B stored"),
                "{err}"
            );
            // Again: counts nothing.
            put(b"twelve bytes").await.1.unwrap();
            put(b"8 bytes!").await.1.unwrap();
            assert_eq!(store.pages_stored(DEFAULT_OWNER).await.unwrap(), 20);

            // At the quota: nothing new; what it has is fine.
            let err = store
                .pages_upload_room(DEFAULT_OWNER, &b, 9, &limits)
                .await
                .unwrap_err();
            assert!(
                err.to_string()
                    .starts_with("Pages storage quota reached: 20 B of 20 B"),
                "{err}"
            );
            put(b"twelve bytes").await.1.unwrap();
            let err = store
                .pages_missing(DEFAULT_OWNER, &[a.clone(), b.clone()], &limits)
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::TooLarge(_)), "{err}");
            assert!(
                store
                    .pages_missing(DEFAULT_OWNER, std::slice::from_ref(&a), &limits)
                    .await
                    .unwrap()
                    .is_empty()
            );
            // Another owner has a quota of its own.
            assert_eq!(
                store
                    .pages_missing("other", std::slice::from_ref(&a), &limits)
                    .await
                    .unwrap(),
                vec![a.clone()]
            );
        }
    }

    /// A deploy as the CLI makes it: ask, upload what is missing, commit.
    async fn deploy(
        store: &crate::store::Store,
        key: &Key,
        data: &'static [u8],
        limits: &PagesLimits,
    ) -> Result<mycel_api::types::PagesVersion, StoreError> {
        let hash = hash_hex(data);
        let missing = store
            .pages_missing(DEFAULT_OWNER, std::slice::from_ref(&hash), limits)
            .await?;
        if !missing.is_empty() {
            let (room, _) = store
                .pages_upload_room(DEFAULT_OWNER, &hash, data.len() as u64, limits)
                .await?;
            assert!(room.is_none_or(|room| room >= data.len() as u64));
            let blobs = store.blobs().unwrap();
            let size = blobs
                .put_bytes(&hash, Bytes::from_static(data))
                .await
                .unwrap();
            store
                .pages_blob_uploaded(DEFAULT_OWNER, &hash, size, limits)
                .await?;
        }
        store
            .pages_commit(DEFAULT_OWNER, key, one_file(&hash, true), "local", limits)
            .await
    }

    #[tokio::test]
    async fn older_versions_make_room_at_the_quota() {
        use sea_orm::EntityTrait;

        use crate::store::entity::pages_blob;

        for test in testing::all().await {
            let store = &test.store;
            let ttl = PagesLimits::default().uncommitted_ttl;
            let limits = PagesLimits {
                keep_versions: 100,
                max_stored_per_owner: 40,
                ..Default::default()
            };
            store
                .create_site(DEFAULT_OWNER, spec("web", "web.test"))
                .await
                .unwrap();
            let key = Key::Name("web".into());
            let bodies: [&'static [u8]; 6] = [
                b"version 01",
                b"version 02",
                b"version 03",
                b"version 04",
                b"version 05",
                b"version 06",
            ];
            let mut ids = Vec::new();
            for data in &bodies[..4] {
                ids.push(deploy(store, &key, data, &limits).await.unwrap().id);
            }
            assert_eq!(store.pages_stored(DEFAULT_OWNER).await.unwrap(), 40);
            // Bodies uploaded within the TTL stay: no room yet.
            let err = deploy(store, &key, bodies[4], &limits).await.unwrap_err();
            assert!(matches!(err, StoreError::TooLarge(_)), "{err}");
            assert_eq!(
                store
                    .pages_versions(DEFAULT_OWNER, &key)
                    .await
                    .unwrap()
                    .len(),
                4
            );

            // Past the TTL: the oldest version goes, the deploy works.
            age_uploads(store, DEFAULT_OWNER, 2 * ttl).await;
            ids.push(deploy(store, &key, bodies[4], &limits).await.unwrap().id);
            let listed: Vec<_> = store
                .pages_versions(DEFAULT_OWNER, &key)
                .await
                .unwrap()
                .into_iter()
                .map(|v| v.id)
                .collect();
            assert_eq!(listed, vec![ids[4], ids[3], ids[2], ids[1]]);
            assert_eq!(store.pages_stored(DEFAULT_OWNER).await.unwrap(), 40);

            // Rolled back to an older one: the active and the newest other
            // stay, the rest goes as needed.
            store
                .pages_activate(DEFAULT_OWNER, &key, ids[1])
                .await
                .unwrap();
            age_uploads(store, DEFAULT_OWNER, 2 * ttl).await;
            let latest = deploy(store, &key, bodies[5], &limits).await.unwrap();
            let listed: Vec<_> = store
                .pages_versions(DEFAULT_OWNER, &key)
                .await
                .unwrap()
                .into_iter()
                .map(|v| v.id)
                .collect();
            assert_eq!(listed, vec![latest.id, ids[4], ids[3], ids[1]]);

            // Nothing left to drop: the active and the previous version
            // fill the quota; refused, and nothing confirmed or dropped.
            let tight = PagesLimits {
                max_stored_per_owner: 20,
                ..limits
            };
            store
                .pages_activate(DEFAULT_OWNER, &key, ids[4])
                .await
                .unwrap();
            let gc = store
                .pages_gc(
                    crate::store::now(),
                    &PagesLimits {
                        keep_versions: 1,
                        ..limits
                    },
                )
                .await
                .unwrap();
            assert_eq!((gc.versions, gc.blobs), (2, 2));
            assert_eq!(
                store
                    .pages_versions(DEFAULT_OWNER, &key)
                    .await
                    .unwrap()
                    .len(),
                2
            );
            age_uploads(store, DEFAULT_OWNER, 2 * ttl).await;
            assert_eq!(store.pages_stored(DEFAULT_OWNER).await.unwrap(), 20);
            let have = hash_hex(bodies[5]);
            let before = pages_blob::Entity::find_by_id((DEFAULT_OWNER.to_owned(), have.clone()))
                .one(store.db())
                .await
                .unwrap()
                .unwrap()
                .created_at;
            let err = store
                .pages_missing(DEFAULT_OWNER, &[have.clone(), hash_hex(b"new")], &tight)
                .await
                .unwrap_err();
            assert!(
                err.to_string().starts_with(
                    "Pages storage quota reached: 20 B of 20 B stored; older versions were \
                     removed already"
                ),
                "{err}"
            );
            assert!(
                err.to_string()
                    .ends_with("uploads of the last 24 h that no version uses")
            );
            let after = pages_blob::Entity::find_by_id((DEFAULT_OWNER.to_owned(), have))
                .one(store.db())
                .await
                .unwrap()
                .unwrap()
                .created_at;
            assert_eq!(after, before);
            assert_eq!(
                store
                    .pages_versions(DEFAULT_OWNER, &key)
                    .await
                    .unwrap()
                    .len(),
                2
            );
        }
    }

    #[test]
    fn human_bytes() {
        assert_eq!(super::human_bytes(0), "0 B");
        assert_eq!(super::human_bytes(1023), "1023 B");
        assert_eq!(super::human_bytes(1536), "1.5 KiB");
        assert_eq!(super::human_bytes(1 << 30), "1.0 GiB");
    }

    #[tokio::test]
    async fn an_owners_own_pages_storage_replaces_the_default() {
        for test in testing::all().await {
            let store = &test.store;
            let limits = PagesLimits {
                max_stored_per_owner: 20,
                ..Default::default()
            };
            let blobs = store.blobs().unwrap();
            let put = |owner: &'static str, data: &'static [u8]| async move {
                let hash = hash_hex(data);
                let size = blobs
                    .put_bytes(&hash, Bytes::from_static(data))
                    .await
                    .unwrap();
                store.pages_blob_uploaded(owner, &hash, size, &limits).await
            };
            let own = |bytes| mycel_api::types::OwnerLimits {
                pages_storage: Some(bytes),
                ..Default::default()
            };
            let new = hash_hex(b"new");
            // Up: 30 bytes fit, the default would refuse them.
            store.set_owner_limits("big", &own(30)).await.unwrap();
            let (room, own_limits) = store
                .pages_upload_room("big", &new, 1, &limits)
                .await
                .unwrap();
            assert_eq!(room, Some(30));
            assert_eq!(own_limits.max_stored_per_owner, 30);
            put("big", &[b'a'; 30]).await.unwrap();
            let err = put("other", &[b'a'; 30]).await.unwrap_err();
            assert!(matches!(err, StoreError::TooLarge(_)), "{err}");

            // Down: 10 bytes at most.
            store.set_owner_limits("small", &own(10)).await.unwrap();
            let err = put("small", &[b'b'; 11]).await.unwrap_err();
            assert!(
                matches!(&err, StoreError::TooLarge(m) if m.contains("0 B of 10 B stored")),
                "{err}"
            );
            put("small", &[b'b'; 10]).await.unwrap();
            let err = store
                .pages_upload_room("small", &new, 1, &limits)
                .await
                .unwrap_err();
            assert!(
                matches!(&err, StoreError::TooLarge(m) if m.contains("10 B of 10 B")),
                "{err}"
            );
            let err = store
                .pages_missing("small", std::slice::from_ref(&new), &limits)
                .await
                .unwrap_err();
            assert!(matches!(err, StoreError::TooLarge(_)), "{err}");

            // Back to the default.
            store
                .set_owner_limits("small", &Default::default())
                .await
                .unwrap();
            let (room, own_limits) = store
                .pages_upload_room("small", &new, 1, &limits)
                .await
                .unwrap();
            assert_eq!(room, Some(10));
            assert_eq!(own_limits.max_stored_per_owner, 20);
        }
    }
}
