#!/usr/bin/env bash
# Main builds unsigned archives in parallel with tests. The tag is local to this runner.
set -euo pipefail
version=$(sed -n 's/^var version = "\([0-9.]*\)"$/\1/p' main.go)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
if git show-ref --verify --quiet "refs/tags/v$version"; then
  echo "Already tagged v$version, skipping preparation."
  exit 0
fi
export GORELEASER_CURRENT_TAG="v$version"
git tag "$GORELEASER_CURRENT_TAG"
# The local tag does not exist on GitHub yet. Supply a local notes file so the
# unsigned build never asks GitHub to generate a changelog for that tag.
goreleaser release --clean --skip=publish,sign --release-notes README.md
python3 -B scripts/release-archives.py verify dist "$GORELEASER_CURRENT_TAG"
echo 'prepared=true' >> "$GITHUB_OUTPUT"
