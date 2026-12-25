#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
command -v tamarin-prover >/dev/null
command -v proverif >/dev/null
for m in formal/temporal.spthy formal/temporal-leak.spthy; do
  echo "=== $m ==="
  tamarin-prover --prove "$m"
done
for m in formal/temporal.pv formal/temporal-leak.pv; do
  echo "=== $m ==="
  proverif "$m"
done
# Exit status alone is not evidence of theorem success. Inspect all results.
