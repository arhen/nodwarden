#!/bin/sh
set -eu
here=$(dirname "$0")
export NODWARDEN_VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$here/../core/Cargo.toml" | head -1)
test -n "$NODWARDEN_VERSION"
exec xcodegen generate --spec "$here/project.yml"
