#!/usr/bin/env bash
set -Eeuo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
next_version="$script_dir/next-version.sh"
repo="$(mktemp -d)"
trap 'rm -rf "$repo"' EXIT

git -C "$repo" init -q
git -C "$repo" config user.name "Version Script Test"
git -C "$repo" config user.email "version-test@example.invalid"

commit() {
    printf '%s\n' "$1" >> "$repo/changes.txt"
    git -C "$repo" add changes.txt
    git -C "$repo" commit -q -m "$1"
    git -C "$repo" rev-parse HEAD
}

assert_version() {
    local expected="$1"
    shift
    local actual
    actual="$(cd "$repo" && "$next_version" "$@")"
    [[ "$actual" == "$expected" ]] || {
        printf 'expected %s, got %s\n' "$expected" "$actual" >&2
        exit 1
    }
}

first="$(commit 'initial commit')"
assert_version v0.0.1 "$first"
git -C "$repo" tag v0.0.1

second="$(commit 'fix: patch release')"
assert_version v0.0.2 "$second"
git -C "$repo" tag v0.0.2

minor="$(commit 'feat: request [minor]')"
assert_version v0.1.0 "$minor" "$second"
git -C "$repo" tag v0.1.0

major="$(commit 'release [major]')"
assert_version v1.0.0 "$major" "$minor"
git -C "$repo" tag v1.0.0
assert_version v1.0.0 "$major" "$major"

combined="$(commit 'change [minor]')"
combined="$(commit 'urgent [major]')"
assert_version v2.0.0 "$combined" "$major"

printf 'next-version tests passed\n'
