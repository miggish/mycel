# AGENTS.md

Notes for coding agents working on Mycel. People start with
[README.md](README.md) and [CONTRIBUTING.md](CONTRIBUTING.md); this file
covers what an agent tends to get wrong.

## Layout

- `crates/mycel`: the edge daemon (`mycel`): HTTP/HTTPS/HTTP3 listeners,
  certificates, the API, the store (SQLite or Postgres) and the CLI.
- `crates/mycel-cache`: cache rules (RFC 9111), keys, compression and the
  on-disk store.
- `crates/anasto`: the WireGuard mesh daemon next to an edge. It owns the
  key and the mesh interface.
- `crates/mycel-api`: the API types and the typed client. This crate,
  `mycel-tunnel` and `hypha` are permissively licensed; read the license
  rules in [CONTRIBUTING.md](CONTRIBUTING.md#license) before moving code
  between crates or adding a dependency.
- `crates/mycel-tunnel`: the tunnel wire protocol, certificates, QUIC/TLS
  config and tunnel tokens.
- `crates/hypha`: the origin agent.
- `docs/`: user documentation. `dist/`: packaging.

## Before editing

- Find the nearest existing implementation and its tests first; extend them
  instead of adding a parallel helper or harness.
- Keep unrelated changes in the worktree as they are. Never revert or
  reformat code you did not change.

## Done means

- `just check`: rustfmt and clippy, warnings are errors.
- `just test`: all tests on SQLite.
- `just test-pg` runs them against Postgres and `just test-acme` runs the
  certificate tests against Pebble; both need Docker. Run them when you
  change the store or the certificate code.
- `just build-dev` is a debug build; use it while you work. `just build` is
  the release build.
- Don't write off a clippy warning or a failing test as "already there";
  find out why it fails.

Format with nightly: `rustfmt.toml` uses nightly-only options, pinned to
`nightly-2026-11-29` (`just fmt`, or `cargo +nightly-2026-11-29 fmt --all`).
Clippy runs on the toolchain from `rust-toolchain.toml`.

## Code style

Follow [Code style in CONTRIBUTING.md](CONTRIBUTING.md#code-style). Also add
or change tests together with the code they cover.

## Comments and docs

- Write comments, docs and commit messages for someone reading the code at
  HEAD who has not seen your session. Say what the code does and why, not
  how it came to be: no "changed from", "previously", "new:", no discarded
  alternatives, no references to a task, prompt or chat.
- When you are done, reread every comment you added or changed in the
  finished file, not in the diff, and fix the ones that only make sense next
  to the old code.
- Don't put secrets in code, tests, logs or messages.
- If you change behaviour that a page in `docs/` describes, update the page
  in the same change.

## Commits

- You may use AI tools. Whoever submits the change must understand it and
  answer review questions themselves.
- Commits need a DCO sign-off (`git commit -s`). The sign-off is the human
  author's certification: an agent only adds it with that person's own git
  identity and when they submit the change, and never signs off for itself.
- One topic per commit; the message says what changed and why.
- A pull request says how the change was checked: the commands that ran and
  passed, and anything not run, with the reason.
