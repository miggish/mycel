# mycel-api

The Mycel API (v1, JSON) for Rust: the request and response types the Mycel
server itself uses, so clients and server share one definition.

- `types::sites`: sites, their patches, origins (`tunnel:<name>`,
  `http://host[:port]` or `https://host[:port]`; none = Pages only) and the
  checks for names and hostnames
- `types::cache`: a site's cache rules (path pattern → TTL or bypass).
  Cache, header and route rules share the pattern: `*` matches any run of
  characters (at most 8 stars), in time linear in pattern and path; edges
  match it against the percent-decoded path
- `types::headers`, `types::routes`, `types::redirects`, `types::rules`: a
  site's header rules, routes (origin or Pages per path), redirects and
  rewrites, and access rules (block, allow, rate limit)
- `types::addresses`: which IP addresses an origin may point at
- `types::pages`: Pages uploads, versions and their activation
- `types::tunnels`: tunnels and enrollment tokens for `hypha`
- `types::tokens`: API tokens and scopes
- `types::certs`, `types::purges`: certificate status, cache purges
- `types::stats`: traffic and cache stats of sites and tunnels, and their
  query (`StatsQuery`); top lists of paths, statuses, referrers, user
  agents and protocols (`EdgeTop`, `TopQuery`)
- `types::zones`: zones whose sites share one certificate for the zone and
  its wildcard (DNS-01), as the DNS side reports them
- `types::usage`: delivered bytes per owner and UTC day (`UsageDays`)
- `types::owners`: an owner's state (active, frozen, paused) and limits,
  moving its zones, sites and tunnels to another owner
- `types::events`: the events feed (`GET /v1/events`) and its cursor
- `types::info`: what this Mycel is and runs (`GET /v1/info`), for clients
  that adapt to it
- `types::api`: health, the caller, error bodies and codes

`types` has light dependencies only: serde, serde_json, uuid and http.

With the `client` feature, `Client` calls the API: one method per route
(`list_sites`, `create_site`, `update_site`, `purge_site`, `edge_stats`,
`edge_top`, `usage`, `create_tunnel`, `tunnel_stats`, `create_enrollment`,
...), pooled HTTP/1.1 and HTTP/2 connections (hyper), rustls with ring, the
system's roots (the bundled webpki roots where the system has none) plus an
optional private CA, a Bearer token, a connect timeout (5 s) and a timeout
for the whole request (30 s). Errors from the API come back as
`Error::Api { status, code, message }`.

Pages: `pages_missing`, `pages_put_blob`, `pages_put_blob_stream` (a body of
unknown length, sent chunked; `UploadBody`), `pages_commit`, `pages_versions`,
`pages_activate` and `pages_deactivate`. An upload may take 5 minutes.

With the `deploy` feature, `deploy` has what `mycel deploy` and other
deploy clients share: reading `mycel.json(c)` (`Project`), walking and
hashing the output directory (`collect_files`) and `deploy`, which uploads what
the API lacks (8 at a time) and commits over a `PagesBackend` of the caller's
own client.

`resolve` (always on) is how an edge picks the file for a path:
`html_handling`, `not_found_handling` and `normalize_path` (the one path an
edge matches rules and files against). With the `preview` feature,
`preview::serve` serves a build output with it locally and reports
each request as a `Trace`, for `mycel pages preview` and other clients.
`negotiate` decides `markdown_negotiation` (`Accept` against the `.md`
sibling of a page) for the edge and the preview alike.

```rust
let client = mycel_api::Client::builder("https://mycel.example.net")
    .token("mycel_…")
    .build()?;
for site in client.list_sites("acme").await? {
    let origin = site.origin.map_or("Pages only".into(), |o| o.to_string());
    println!("{}: {origin}", site.name);
}
```

Licensed under either of Apache-2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT
([LICENSE-MIT](LICENSE-MIT)) at your option.
