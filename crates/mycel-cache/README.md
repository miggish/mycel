# mycel-cache

The HTTP cache of the Mycel edge (`mycel`), without the HTTP server around it.

- `control`: `Cache-Control` and `CDN-Cache-Control` directives
- `policy`: what a shared cache may store, for how long, and when it may serve
  stale content (RFC 9111, RFC 5861, RFC 9213). A site's fallback TTL applies
  only when the origin sends no freshness of its own.
- `rules`: a site's cache rules (path pattern -> TTL or bypass), first match
  wins
- `key`: cache keys (`site ‖ host ‖ path`, so a site, a host or a path prefix
  is one range), `Vary` variants, `Accept-Encoding` buckets (br, gzip,
  identity)
- `compress`: which bodies are worth compressing, brotli / zstd / gzip
  copies, decoding (with a size limit) what an origin sent
- `store`: bodies by BLAKE3 hash, stored once however many URLs and sites
  serve them (up to 16 KiB inside the index, larger ones as files, synced in
  batches); compressed copies per entry, derived once per body; an index in
  redb that survives restarts; small hot bodies in RAM; LRU eviction; purges
  by site, host, path prefix, URL or tag

Licensed under the GNU Affero General Public License, version 3
([LICENSE](LICENSE), `AGPL-3.0-only`).
