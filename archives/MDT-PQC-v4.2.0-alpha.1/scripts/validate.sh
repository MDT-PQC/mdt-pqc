#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cc -std=c11 -Wall -Wextra -Werror -O2 native/c/crypto.c native/c/test_crypto.c -lcrypto -o "$TMP/primitive"
"$TMP/primitive"
python3 -m unittest discover -s tests -v
cargo test --manifest-path native/Cargo.toml --offline
