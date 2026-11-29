#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
target="$(uname -m)-apple-macos14.0"
swiftc -target "$target" -swift-version 5 -parse-as-library -enable-testing -emit-module -emit-library -module-name NodWardenMac \
    "$root"/Sources/*.swift "$root"/Shared/*.swift "$root"/mobile/{Inbox,DeviceIdentity}.swift -emit-module-path "$tmp/NodWardenMac.swiftmodule" \
    -Xlinker -install_name -Xlinker @rpath/libNodWardenMac.dylib -o "$tmp/libNodWardenMac.dylib"
swiftc -target "$target" -parse-as-library -I "$tmp" -L "$tmp" -lNodWardenMac -Xlinker -rpath -Xlinker "$tmp" \
    "$root/tests/ApproverCheck.swift" "$root/tests/MacPrivacyCheck.swift" -o "$tmp/check"
"$tmp/check"
go test -race "$root/relay/main.go" "$root/relay/main_test.go"
