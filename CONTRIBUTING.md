# Contributing to Mycel

Issues and pull requests are welcome. For larger changes, open an issue
first so we can agree on the approach.

## Build and test

You need Rust (the version in `rust-toolchain.toml`, installed by rustup) and
[just](https://github.com/casey/just), and Docker for the Postgres and ACME tests.

```sh
just build-dev     # debug build
just test          # all tests, store on SQLite
just test-pg       # the same against Postgres in a throwaway container (docker)
just test-acme     # certificates end to end against Pebble (docker)
just check         # formatting and clippy, as CI runs them
```

## Formatting and lints

`rustfmt.toml` uses options that are nightly-only, so formatting runs on a
pinned nightly:

```sh
rustup toolchain install nightly-2026-11-29 --profile minimal -c rustfmt
just fmt
```

Clippy runs with the toolchain from `rust-toolchain.toml` and must pass with
`-D warnings` (`cargo clippy --workspace --all-targets -- -D warnings`).

## Code style

- Keep the structure and naming of the code around your change.
- Comments only where needed, short and plain. Doc comments on pub items say
  what the signature does not: invariants, units ("Unix seconds"), ordering,
  RFC references, wire-format and compatibility constraints, stated as
  present-tense facts.
- No comments that restate the code or tell the history of a change; that
  belongs in the commit message.
- Wire formats (tunnel frames, edge sync, postcard structs), JSON field names,
  routes and store migrations are compatibility surfaces: change them only
  in a compatible way.

## Sign-off

Every commit needs a Developer Certificate of Origin sign-off
([developercertificate.org](https://developercertificate.org)):

```sh
git commit -s
```

## License

Contributions are licensed under the license of the crate they touch:

- `crates/mycel`, `crates/mycel-cache`, `crates/anasto`: the
  [GNU Affero General Public License v3.0](LICENSE) (`AGPL-3.0-only`).
- `crates/mycel-api`, `crates/mycel-tunnel`, `crates/hypha`: `MIT OR
  Apache-2.0` (`LICENSE-MIT` and `LICENSE-APACHE` in the crate folder). Don't
  move code from the AGPL crates into them, and don't make them depend on
  those crates (only `hypha`'s tests use `mycel`, as a dev-dependency).
- Everything outside the crates (docs, packaging, scripts): `AGPL-3.0-only`.
