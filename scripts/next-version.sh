#!/usr/bin/env bash
set -Eeuo pipefail

head_sha="${1:-${GITHUB_SHA:-HEAD}}"

latest_tag="$(
    git tag --list 'v*' |
        grep -E '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' |
        sort -V |
        tail -n 1 || true
)"

if [[ -n "$latest_tag" ]]; then
    if [[ "$(git rev-list -n 1 "$latest_tag")" == "$head_sha" ]]; then
        printf '%s\n' "$latest_tag"
        exit 0
    fi
    IFS=. read -r major minor patch <<< "${latest_tag#v}"
    major=$((10#$major))
    minor=$((10#$minor))
    patch=$((10#$patch))
    messages="$(git log --format=%B "$latest_tag..$head_sha")"
else
    major=0
    minor=0
    patch=0
    messages="$(git log --format=%B "$head_sha")"
fi

# Markers are read across all unreleased commits; major takes precedence.
if grep -Fiq '[major]' <<< "$messages"; then
    major=$((major + 1))
    minor=0
    patch=0
elif grep -Fiq '[minor]' <<< "$messages"; then
    minor=$((minor + 1))
    patch=0
else
    patch=$((patch + 1))
fi

printf 'v%d.%d.%d\n' "$major" "$minor" "$patch"
