# hypha

The Mycel origin agent. It runs next to an origin, dials out to the Mycel
edges over QUIC (mutual TLS) and answers their requests from local
services, so the origin needs no public IP and no open port.

## Enroll

`mycel tunnel create app --hostname app.example.com` (or `mycel tunnel
token app` for a new one) prints the command, with a tunnel token that is
valid once, for 24 hours:

```sh
hypha enroll hypha1_… --credentials-dir /var/lib/hypha
```

The token holds where to connect (`endpoint`), the SHA-256 of the edge CA
and the one-time secret. hypha makes its key, trusts the edge only if the
chain it presents holds the CA with that fingerprint, and gets its client
certificate. Without a tunnel token (the API knows no endpoint), enroll by
hand: `hypha enroll --edge 203.0.113.10:443 --server-name
pop-c.edge.example.com --edge-ca edge-ca.pem --token mycel_enroll_…`.

The credentials directory then holds:

| file | what |
|---|---|
| `hypha.key` | the agent's private key (never leaves the machine) |
| `hypha.pem` | its client certificate (names the tunnel, valid for 90 days) |
| `edge-ca.pem` | the CA the edges' certificates must chain to |
| `endpoint` | `host:port` to dial first |
| `edges.json` | the edges hypha learned (a cache, rewritten on change) |

With less than 30 days left, hypha renews the certificate over one of its
connections, on the same key, and writes the new `hypha.pem` (keeping the
file's permissions); new connections use it at once. It then replaces its
other connections one at a time with connections on the new certificate;
requests in flight on a replaced connection are cut. hypha needs write
access to the credentials directory for that; without, it keeps the new
certificate in memory and logs a warning. An expired certificate needs
`hypha enroll` again.

## Run

```toml
# /etc/hypha/hypha.toml
credentials_dir = "/var/lib/hypha"
# connections = 2                          # per edge
# endpoint = "tunnel.example.com:443"      # default: the file `endpoint`

[[ingress]]
hostname = "app.example.com"
service = "http://127.0.0.1:3000"

[[ingress]]
hostname = "secure.example.com"
service = "https://127.0.0.1:8443"
# verify = "none"                  # accept any certificate (insecure)
# ca = "/etc/hypha/service-ca.pem" # trust this CA instead of the public ones
# server_name = "app.internal"     # SNI and certificate name [default: the URL's host]

[[ingress]]
service = "http_status:404"
```

An `https://` service is checked against the public CAs and its name; a
failure reaches visitors as 525 (handshake) or 526 (certificate).
`verify = "none"` and `ca` exclude each other, and `verify = "none"`
prints a warning.

```sh
hypha --config /etc/hypha/hypha.toml check   # configuration, credentials, how hypha finds the edges
hypha --config /etc/hypha/hypha.toml         # run
```

Without `[[edge]]` entries hypha finds the edges itself: it dials the
endpoint, the edge sends the list of all edges (and every change), and
hypha keeps `connections` connections to each of them, since an edge
without a relay to the other edges serves a tunnel only through the
agents connected to it. It dials the endpoint again while the list is
empty or no listed edge can be reached. On the endpoint the edge's
certificate must come from the edge CA (any name: the endpoint can lead
to any edge); listed edges must also have their own name.

Every name (the endpoint, a listed edge, an `[[edge]]` address) is
resolved on each connection attempt, and hypha tries its addresses in the
order the resolver gives until one completes the handshake: an address
gets 3 s while more are left, the last one 10 s. A reconnect starts with
the address that worked last (also while the name does not resolve). So
an edge should advertise a name with A and AAAA when agents may be IPv4-
or IPv6-only; an agent on an IPv6-only host reaches it over IPv6, one on
an IPv4-only host over IPv4. The endpoint's connections start at
different addresses of its name, so they spread over them.

With `[[edge]]` entries hypha connects to exactly those:

```toml
[[edge]]
address = "203.0.113.10:443"
server_name = "pop-c.edge.example.com"
```

## Health checks

An ingress rule with an `http://` or `https://` service can have its
service checked:

```toml
[[ingress]]
hostname = "app.example.com"
service = "http://127.0.0.1:3000"
health = { path = "/healthz", interval = "10s" }   # interval: 500ms, 10s, 1m [default: 10s]
```

hypha requests the path with GET (the rule's hostname as `Host` when it is
an exact name; an `https://` service with the rule's TLS settings); a 2xx
or 3xx answer within the interval (at most 5 s) passes. The first result
counts at once; after that, two failed checks in a row take the service
down and one passing check brings it back. hypha reports the result to
every edge over its control stream, and edges
send the rule's requests to another agent of the tunnel while one is
healthy (and to this one when none is). The connector list of the tunnel
shows the failing rules per session.

## WebSockets

Requests that switch protocols (WebSockets: `GET` with `Connection:
upgrade` and `Upgrade: websocket`) reach the service with both fields;
after its 101 hypha passes the bytes both ways until both sides closed.

Ingress rules, the edge side and the protocol: see
[hypha](https://docs.miggi.sh/mycel/hypha) ("Enroll", "Finding the edges",
"Ingress rules", "Protocol"); several agents per tunnel:
[Failover](https://docs.miggi.sh/mycel/sites/failover#tunnels-with-several-agents).

Licensed under either of Apache-2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT
([LICENSE-MIT](LICENSE-MIT)) at your option.
