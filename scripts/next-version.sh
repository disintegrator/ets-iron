#!/bin/sh
# Prints the next release's tag as "tag=vX.Y.Z", raising the part given (patch, minor or major) of the
# newest vX.Y.Z tag. With no release yet, the base is v0.0.0.
set -eu
bump=${1:?usage: next-version.sh patch|minor|major}
latest=$(git tag --list 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -n 1 || true)
latest=${latest:-v0.0.0}
IFS=. read -r major minor patch <<VERSION
${latest#v}
VERSION
case "$bump" in
  major) major=$((major + 1)); minor=0; patch=0 ;;
  minor) minor=$((minor + 1)); patch=0 ;;
  patch) patch=$((patch + 1)) ;;
  *) echo "unknown bump \"$bump\": patch, minor or major" >&2; exit 2 ;;
esac
tag="v$major.$minor.$patch"
if git rev-parse --quiet --verify "refs/tags/$tag" > /dev/null; then
  echo "$tag already exists" >&2
  exit 1
fi
echo "after $latest" >&2
echo "tag=$tag"
