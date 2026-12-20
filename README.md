# Mycel

CDN on your own network: edges that serve your sites, and **hypha**, an agent
next to each origin that dials out to the edges, so the origin needs no public
IP and no open port.

Early stage. What works today:

- **sites** by `Host` on HTTP and HTTPS, with a tunnel or a plain `http://` /
  `https://` server as origin ([sites](https://docs.miggi.sh/mycel/sites/sites-and-tunnels))
- **HTTP/3** for visitors (edge `[http3]`, per-site switch) and **HSTS** per
  site ([HTTPS](https://docs.miggi.sh/mycel/sites/https#http3))
- **certificates** from Let's Encrypt or any ACME CA, HTTP-01 and DNS-01
  (wildcards, one certificate per zone) ([HTTPS](https://docs.miggi.sh/mycel/sites/https))
- **cache** that follows the origin's headers plus per-site rules, with purges
  on every edge and compression by the edge ([cache](https://docs.miggi.sh/mycel/sites/cache))
- **header rules**, **routes**, **redirects** and **rewrites** per site
  ([sites](https://docs.miggi.sh/mycel/sites/sites-and-tunnels), [pages](https://docs.miggi.sh/mycel/sites/pages#redirects-and-rewrites))
- **fallback origins** per site, tried in order when the origin fails
  ([sites](https://docs.miggi.sh/mycel/sites/failover#fallback-origins))
- **WebSockets** to every kind of origin, tunnels included, with an idle
  timeout and a cap per site ([sites](https://docs.miggi.sh/mycel/sites/sites-and-tunnels#websockets))
- **access rules** per site: block, allow or rate-limit by path, method,
  client address, country and User-Agent ([sites](https://docs.miggi.sh/mycel/sites/access-rules))
- **pages**: static builds uploaded once, served by every edge; a project's
  `mycel.jsonc` can set the whole site too ([pages](https://docs.miggi.sh/mycel/sites/pages))
- **tunnels**: hypha keeps QUIC connections with mutual TLS to every edge;
  several agents per tunnel, with retries on another agent, back-off and
  health checks ([tunnels](https://docs.miggi.sh/mycel/hypha))
- **API** with scoped tokens; the CLI is a client of it; `GET /v1/info` tells
  clients the version, features, operator and where DNS points
  ([API](https://docs.miggi.sh/mycel/self-hosting/api))
- **traffic stats**, top lists and usage per site ([stats](https://docs.miggi.sh/mycel/sites/stats))
- **several PoPs**: remote edges sync their config from the API and serve
  through API outages ([remote edges](https://docs.miggi.sh/mycel/self-hosting/remote-edges))

Not yet: edge-to-edge cache fill.

## Try it locally

Needs a recent Rust toolchain and a C compiler. Run every terminal below in this directory,
with this `PATH`:

```sh
cargo build --release
export PATH=$PWD/target/release:$PATH

# Edge
cat > mycel.toml <<'EOF'
pop = "local"
state_dir = "./edge-state"
tunnel_listen = "127.0.0.1:4443"   # agents (UDP)  [default: [::]:443]
http_listen = "127.0.0.1:8080"     # visitors      [default: [::]:80]
https_listen = "127.0.0.1:8443"    # visitors, TLS [default: [::]:443]
# listen keys take one address or a list; HTTP/3: [http3], see https://docs.miggi.sh/mycel/sites/https
# operator = "Example CDN"         # name on the edge's own pages [default: Mycel]
# help_url = "https://help.example.com"   # "Get help" link on them [default: none]
EOF
mycel ca init --server-name edge.local         # only needed for tunnels
mycel                                          # run the edge and the API
# another terminal:
mycel tunnel create site --hostname site.local # tunnel + site; prints `hypha enroll <token>`

# Origin (another terminal)
python3 -m http.server 8000 --bind 127.0.0.1 &
hypha enroll hypha1_… --credentials-dir ./hypha-creds
cat > hypha.toml <<'EOF'
credentials_dir = "./hypha-creds"

[[ingress]]
service = "http://127.0.0.1:8000"
EOF
hypha

# Visitor (another terminal)
curl -H 'Host: site.local' http://127.0.0.1:8080/
```

More in [getting started](https://docs.miggi.sh/mycel/self-hosting/install#try-it-on-one-machine). The full reference is in
[docs.miggi.sh/mycel](https://docs.miggi.sh/mycel).

## Crates

| crate | what | license |
|---|---|---|
| [`mycel`](crates/mycel) | the edge daemon, its API, store and CLI | `AGPL-3.0-only` |
| [`mycel-cache`](crates/mycel-cache) | cache rules (RFC 9111), keys, compression, store on disk (redb index, BLAKE3 bodies) | `AGPL-3.0-only` |
| [`anasto`](crates/anasto) | WireGuard mesh daemon next to an edge (owns the key and the mesh interface) | `AGPL-3.0-only` |
| [`mycel-api`](crates/mycel-api) | types of the Mycel API (sites, cache rules, tunnels, tokens), shared by server and clients; a typed client (feature `client`) | `MIT OR Apache-2.0` |
| [`mycel-tunnel`](crates/mycel-tunnel) | wire protocol (frames, postcard), certificates, QUIC/TLS config, tunnel tokens | `MIT OR Apache-2.0` |
| [`hypha`](crates/hypha) | the origin agent ([README](crates/hypha/README.md)) | `MIT OR Apache-2.0` |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: [SECURITY.md](SECURITY.md).

## License

Copyright (C) 2026 Miguel da Mota

Mycel is free software: you can redistribute it and/or modify it under the
terms of the [GNU Affero General Public License, version 3](LICENSE), as
published by the Free Software Foundation (`AGPL-3.0-only`). It comes without
any warranty; see the license for details. Files outside the crates (docs,
packaging, scripts) are under the same license.

The three permissive crates (`mycel-api`, `mycel-tunnel`, `hypha`) are
licensed under either of
[Apache License, Version 2.0](crates/mycel-api/LICENSE-APACHE) or
[MIT license](crates/mycel-api/LICENSE-MIT) at your option (each crate folder
has both texts), so that other programs can link the API types, the tunnel
protocol and the agent whatever their license.
