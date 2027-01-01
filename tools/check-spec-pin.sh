#!/usr/bin/env bash
# Run before publishing. Fail when the public specification's rules differ from the commit that
# conformance/ names. Needs the network, so it is not part of the gate.
# To publish behind the specification on purpose, write conformance/spec-behind.txt: the public
# head's full commit ID on the first line, then the reason. It covers that head only.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SPEC=https://github.com/douglaz/btc-policy-spec
BEHIND="$ROOT/conformance/spec-behind.txt"

for record in "$ROOT"/conformance/*.yml; do
  if ! grep -Eq '^(spec|specification)_commit: ' "$record"; then
    echo "${record#"$ROOT"/} names no specification commit" >&2
    exit 1
  fi
done
mapfile -t pins < <(sed -nE 's/^[[:space:]]*(spec|specification)_commit:[[:space:]]*//p' "$ROOT"/conformance/*.yml | sort -u)
if [[ ${#pins[@]} -ne 1 || ! "${pins[0]}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "conformance/ must name one specification commit, found: ${pins[*]:-none}" >&2
  exit 1
fi

git_dir=$(mktemp -d)
trap 'rm -rf "$git_dir"' EXIT
git init --quiet --bare "$git_dir"
git -C "$git_dir" fetch --quiet --depth=1 "$SPEC" refs/heads/main:refs/head "${pins[0]}:refs/pin"
head=$(git -C "$git_dir" rev-parse refs/head)
changed=$(git -C "$git_dir" diff-tree -r --no-renames --name-only refs/pin refs/head -- ':(top,glob)[0-9][0-9]-*.md')

if [[ -z "$changed" ]]; then
  if [[ -e "$BEHIND" ]]; then
    echo "The rules are equal: remove conformance/spec-behind.txt" >&2
    exit 1
  fi
  echo "PASS: the rules at ${pins[0]} are those of the public head $head"
elif [[ -f "$BEHIND" && "$(sed -n 1p "$BEHIND")" == "$head" && -n "$(sed 1d "$BEHIND" | tr -d '[:space:]')" ]]; then
  echo "PASS: behind the public head $head for a recorded reason:"
  sed 1d "$BEHIND"
else
  echo "The records name ${pins[0]}, but the public head $head changed:" >&2
  echo "$changed" >&2
  exit 1
fi
