#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Keeps the advisory ignores in .cargo/audit.toml from outliving their reason. Fails when:
#   - there are ignores but no `wherein-ignores-expire: YYYY-MM-DD` date,
#   - that date has passed, or
#   - an ignored advisory no longer matches Cargo.lock (the ignore is stale: remove it).
# Needs cargo-audit. Run from the repository root (`make security` and CI do).
set -euo pipefail

config=.cargo/audit.toml
[ -f "$config" ] || exit 0

ids=$(sed 's/#.*//' "$config" | grep -oE 'RUSTSEC-[0-9]{4}-[0-9]{4}' | sort -u || true)
if [ -z "$ids" ]; then
    exit 0
fi

expires=$(grep -oE 'wherein-ignores-expire: *[0-9]{4}-[0-9]{2}-[0-9]{2}' "$config" | grep -oE '[0-9-]{10}$' || true)
if [ -z "$expires" ]; then
    echo "error: $config ignores advisories but has no 'wherein-ignores-expire: YYYY-MM-DD' date" >&2
    exit 1
fi
today=$(date -u +%Y-%m-%d)
if [[ "$today" > "$expires" ]]; then
    echo "error: the advisory ignores in $config expired on $expires." >&2
    echo "       Update the dependencies and remove the ignores, or extend the date with a reason." >&2
    exit 1
fi

# Audit Cargo.lock from an empty folder, so this project's ignores do not apply, and check
# that every ignored advisory is still really reported.
lock="$(pwd)/Cargo.lock"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
report=$(cd "$scratch" && cargo audit --json --file "$lock" 2>/dev/null || true)
if ! printf '%s' "$report" | grep -q '"vulnerabilities"'; then
    echo "error: could not run 'cargo audit --json' to check the ignores in $config" >&2
    exit 1
fi
stale=0
for id in $ids; do
    if ! printf '%s' "$report" | grep -q "\"$id\""; then
        echo "error: $id is ignored in $config but no longer affects Cargo.lock; remove it." >&2
        stale=1
    fi
done
[ "$stale" -eq 0 ] || exit 1
echo "==> Advisory ignores in $config are still needed and expire on $expires"
