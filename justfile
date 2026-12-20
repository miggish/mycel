build-dev:
    cargo build

build:
    cargo build --release

test:
    cargo test

# rustfmt.toml uses nightly-only options.
fmt:
    cargo +nightly-2026-11-29 fmt --all

check:
    cargo +nightly-2026-11-29 fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings

# Tests against Postgres too: a throwaway container (needs docker).
test-pg:
    #!/usr/bin/env sh
    set -e
    docker run -d --rm --name mycel-test-pg --shm-size=256m -e POSTGRES_PASSWORD=mycel \
        -p 127.0.0.1:54399:5432 postgres:18-alpine >/dev/null
    trap 'docker stop mycel-test-pg >/dev/null' EXIT
    until docker exec mycel-test-pg pg_isready -q -h 127.0.0.1 -U postgres; do sleep 0.5; done
    MYCEL_TEST_PG=postgres://postgres:mycel@127.0.0.1:54399/postgres cargo test

# Certificates for visitors end to end against Pebble, Let's Encrypt's test
# CA (needs docker). challtestsrv answers every DNS name with 127.0.0.1, so
# Pebble really validates HTTP-01 against the test edge on 127.0.0.1:5002.
# For DNS-01 the test's own RFC 2136 server copies its TXT records into
# challtestsrv (management API on 127.0.0.1:8055), next to the CNAME.
test-acme:
    #!/usr/bin/env sh
    set -e
    docker run -d --rm --name mycel-test-challtestsrv --network host \
        ghcr.io/letsencrypt/pebble-challtestsrv:latest -dnsserver 127.0.0.1:8053 \
        -defaultIPv4 127.0.0.1 -defaultIPv6 "" -http01 "" -https01 "" -tlsalpn01 "" \
        -doh "" -management 127.0.0.1:8055 >/dev/null
    trap 'docker stop mycel-test-pebble mycel-test-challtestsrv >/dev/null 2>&1' EXIT
    docker run -d --rm --name mycel-test-pebble --network host -e PEBBLE_VA_NOSLEEP=1 \
        ghcr.io/letsencrypt/pebble:latest -config test/config/pebble-config.json \
        -dnsserver 127.0.0.1:8053 >/dev/null
    mkdir -p target
    docker cp -q mycel-test-pebble:/test/certs/pebble.minica.pem target/pebble.minica.pem
    until curl -sfk https://localhost:14000/dir >/dev/null; do sleep 0.5; done
    MYCEL_TEST_PEBBLE=https://localhost:14000/dir \
    MYCEL_TEST_PEBBLE_CA=$PWD/target/pebble.minica.pem \
    MYCEL_TEST_CHALLTESTSRV=127.0.0.1:8055 \
        cargo test -p mycel --test acme_pebble -- --nocapture
