#!/bin/sh
set -eu

if [ "$#" -gt 1 ]; then
  echo "usage: $0 [output-dir]" >&2
  exit 2
fi

version=$(git describe --tags --exact-match HEAD 2>/dev/null) || {
  echo "release: HEAD must have an exact tag vX.Y.Z" >&2
  exit 1
}
if ! printf '%s\n' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "release: tag '$version' is not vX.Y.Z" >&2
  exit 1
fi
if [ "$(git cat-file -t "refs/tags/$version")" != "tag" ]; then
  echo "release: tag '$version' must be annotated" >&2
  exit 1
fi
if [ "$(cat VERSION)" != "${version#v}" ]; then
  echo "release: VERSION ($(cat VERSION)) does not match tag $version" >&2
  exit 1
fi
status=$(git status --porcelain=v1 --untracked-files=all)
if [ -n "$status" ]; then
  echo "release: working tree is not clean:" >&2
  printf '%s\n' "$status" >&2
  exit 1
fi

out=${1:-dist}
mkdir -p "$out"
dest="$out/libaws-${version#v}.tar.gz"
git archive --format=tar --prefix= "$version" | gzip -n > "$dest"
chmod 0644 "$dest"
sha256sum "$dest"
