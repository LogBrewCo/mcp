#!/usr/bin/env bash
# Copy the LogBrew agent skills from https://github.com/LogBrewCo/observability
# at one commit into plugins/logbrew/skills, and write that commit and the
# SHA-256 of each file to plugins/logbrew/skills.lock. The server compiles
# these files in and serves them through the MCP Skills extension.
# Usage: scripts/sync-skills.sh COMMIT (the full 40-character commit ID)
set -euo pipefail

cd "$(dirname "$0")/.."

repository="https://github.com/LogBrewCo/observability"
commit="${1:?Usage: scripts/sync-skills.sh COMMIT}"
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "Give the full 40-character commit ID." >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git init --quiet --bare "$work/source"
git -C "$work/source" fetch --quiet --depth 1 "$repository.git" "$commit"
mkdir "$work/tree"
git -C "$work/source" archive "$commit" plugins/logbrew/skills | tar -x -C "$work/tree"

rm -rf plugins/logbrew/skills
mkdir -p plugins/logbrew
mv "$work/tree/plugins/logbrew/skills" plugins/logbrew/skills
{
  printf 'repository %s\ncommit %s\n' "$repository" "$commit"
  git -C "$work/source" ls-tree -r --name-only "$commit" plugins/logbrew/skills |
    while IFS= read -r path; do
      digest="$(sha256sum "$path")"
      printf 'sha256:%s %s\n' "${digest%% *}" "${path#plugins/logbrew/skills/}"
    done
} >plugins/logbrew/skills.lock
