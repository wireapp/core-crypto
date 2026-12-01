#!/usr/bin/env bash
# Update locked packages except workspace members and direct library dependencies.
# Run from a checkout with Cargo, jq, and yq on PATH.
#
# Direct normal and build dependencies of workspace libraries stay pinned across
# targets and features. Dependencies of interop and test-wire-server count as
# test dependencies. Dependencies of tools, library transitives, and inactive
# lockfile entries are eligible unless a library also depends on them directly.
#
# Cargo may need to move a protected package to update an eligible one. If it
# does, or if the update or verification fails, the script restores the entire
# original Cargo.lock, including rolling back unrelated updates in the batch.
# A run with no eligible packages or no available updates succeeds.
set -euo pipefail

readonly TEST_ONLY_CRATES=(
    interop
    test-wire-server
)

if (( $# != 0 )); then
    echo "Usage: $0" >&2
    exit 2
fi

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
scratch=$(mktemp -d)
restore_lockfile=false

cleanup() {
    local status=$?
    if [[ $restore_lockfile == true ]]; then
        if ! cp -- "$scratch/Cargo.lock" Cargo.lock; then
            echo "Could not restore Cargo.lock. The original is at $scratch/Cargo.lock." >&2
            return 1
        fi
        echo "Restored Cargo.lock." >&2
    fi
    rm -rf -- "$scratch"
    return "$status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cp -- Cargo.lock "$scratch/Cargo.lock"

snapshot() {
    local output=$1
    cargo metadata --locked --all-features --format-version 1 |
        jq --args '
            # Cargo stores dependency edges and package details separately.
            # Index the package details by ID so each edge can look them up.
            .workspace_members as $members
            | INDEX(.packages[]; .id) as $packages
            | [
                # Only workspace members with library targets protect their
                # dependencies. The Bash array supplies the test-only exceptions.
                .resolve.nodes[]
                | select(.id as $id | $members | index($id))
                | $packages[.id] as $member
                | select(($ARGS.positional | index($member.name)) == null)
                | select(any($member.targets[].kind[];
                    IN("lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro")))

                # Walk one hop and keep each normal or build declaration,
                # including its target condition. Cargo uses null for normal.
                | .deps[] as $dep
                | $dep.dep_kinds[]
                | select(.kind == null or .kind == "build")
                | {
                    member: $member.name,
                    dependency: $dep.name,
                    kind: (.kind // "normal"),
                    target,
                    package: ($packages[$dep.pkg] | {id, name, version, source})
                }
            # Sort the edge records for the before-and-after diff.
            ] | sort_by(.member, .dependency, .kind, .target, .package.id) as $protected
            | {
                protected: $protected,
                # Start with every locked package ID and remove workspace
                # members and packages with any protected edge.
                candidates: (
                    ($packages | keys) - $members - ($protected | map(.package.id))
                ),
                # Compare these fields with the literal Cargo.lock inventory.
                inventory: ($packages | map({name, version, source}) | sort)
            }
        ' "${TEST_ONLY_CRATES[@]}" > "$output"

    yq -p toml -o json '.package' Cargo.lock |
        jq -e --slurpfile metadata "$output" '
            (map({name, version, source}) | sort) == $metadata[0].inventory
        ' > /dev/null || {
            echo "Cargo metadata and Cargo.lock contain different package inventories." >&2
            return 1
        }
}

snapshot "$scratch/before.json"
jq -r '.candidates[]' "$scratch/before.json" > "$scratch/candidates"
if [[ ! -s $scratch/candidates ]]; then
    echo "No eligible dependencies to update."
    exit 0
fi

candidates=()
while IFS= read -r package; do
    candidates+=("$package")
done < "$scratch/candidates"

echo "Checking ${#candidates[@]} locked packages for updates."
printf '%s\n' "${candidates[@]}"
restore_lockfile=true
cargo update -- "${candidates[@]}"
snapshot "$scratch/after.json"
jq -c '.protected[]' "$scratch/before.json" > "$scratch/protected-before"
jq -c '.protected[]' "$scratch/after.json" > "$scratch/protected-after"
if ! diff -u "$scratch/protected-before" "$scratch/protected-after"; then
    echo "Direct library dependencies changed. Rejecting the entire update." >&2
    exit 1
fi
restore_lockfile=false
