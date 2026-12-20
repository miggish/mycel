# mycel-tunnel

Wire protocol, certificates and transport of the Mycel origin tunnel, shared by
the edge (`mycel`) and the agent (`hypha`).

- `frame`: frames on a stream (`[type][LEB128 length][payload]`, postcard
  messages, raw `Data`) and their tokio codec
- `conn`: a tunnel connection (QUIC) and its streams as frames
- `body`: HTTP heads and bodies to and from frames
- `pki`: the edge and tunnel CAs; agent certificates carry their tunnel as
  `urn:mycel:tunnel:<uuid>`
- `tls`: rustls and quinn configuration (TLS 1.3, mutual TLS); agents
  trust edges by the edge CA, or by its SHA-256 before they have it
- `token`: the tunnel token (`hypha1_` + base64url JSON: endpoint, edge CA
  fingerprint, one-time secret)
- `upgrade`: WebSocket upgrades: detecting upgrade requests, the tunnel
  stream as raw bytes after the 101, and copying both ways with an idle
  timeout

Tunnel connections use the ALPN `mycel-tunnel-v1`, and `Hello` carries
protocol version 1. The agent sends `Hello` and its details (`Agent`), the
edge answers `Welcome` and then the edge list (`Edges`) on the control
stream, again whenever it changes; the agent sends its health checks there
(`Health`). A request stream starts with `RequestHead`, or with
`UpgradeHead` for an upgrade (WebSockets: raw bytes after the agent's 101).
Enrollment uses `mycel-enroll/1`, the relay between edges `mycel-relay/1`.

Licensed under either of Apache-2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT
([LICENSE-MIT](LICENSE-MIT)) at your option.
