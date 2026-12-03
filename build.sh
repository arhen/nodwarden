#!/usr/bin/env bash
# Builds NodWarden.app into ~/Applications. Run from anywhere.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
destination="${NODWARDEN_APP_DIR:-$HOME/Applications}"
mkdir -p "$destination"
stage=$(mktemp -d "$destination/.nodwarden-build.XXXXXX")
app="$stage/NodWarden.app"
trap 'if [[ -e "$stage/previous.app" ]]; then echo "Previous app retained in $stage" >&2; else rm -rf "$stage"; fi' EXIT
identity="${NODWARDEN_MAC_SIGN_IDENTITY:--}"
profile="${NODWARDEN_MAC_PROFILE:-}"
entitlements=()
if [[ -n "$profile" || "$identity" != "-" ]]; then
  [[ -f "$profile" && "$identity" != "-" ]] || { echo "Supply both a macOS provisioning profile and a signing identity." >&2; exit 1; }
  security cms -D -i "$profile" -o "$stage/profile.plist"
  platforms=$(/usr/libexec/PlistBuddy -c 'Print :Platform' "$stage/profile.plist")
  grep -Eq '^[[:space:]]*OSX[[:space:]]*$' <<<"$platforms" || { echo "Expected a macOS provisioning profile." >&2; exit 1; }
  prefix=$(/usr/libexec/PlistBuddy -c 'Print :ApplicationIdentifierPrefix:0' "$stage/profile.plist")
  [[ "$prefix" =~ ^[A-Za-z0-9]+$ ]] || exit 1
  appid="$prefix.io.github.nodwarden"
  allowed=$(/usr/libexec/PlistBuddy -c 'Print :Entitlements:com.apple.application-identifier' "$stage/profile.plist")
  [[ "$allowed" == "$appid" || "$allowed" == "$prefix.*" ]] || { echo "Profile does not authorize NodWarden." >&2; exit 1; }
  groups=$(/usr/libexec/PlistBuddy -c 'Print :Entitlements:keychain-access-groups' "$stage/profile.plist")
  if ! awk -v exact="$appid" -v wildcard="$prefix.*" '$1 == exact || $1 == wildcard {ok=1} END {exit !ok}' <<<"$groups"; then
    echo "Profile does not authorize the private Keychain group." >&2; exit 1
  fi
  plutil -create xml1 "$stage/keys.plist"
  /usr/libexec/PlistBuddy -c "Add :com.apple.application-identifier string $appid" -c 'Add :keychain-access-groups array' -c "Add :keychain-access-groups:0 string $appid" "$stage/keys.plist"
  team=$(/usr/libexec/PlistBuddy -c 'Print :TeamIdentifier:0' "$stage/profile.plist")
  /usr/libexec/PlistBuddy -c "Add :com.apple.developer.team-identifier string $team" "$stage/keys.plist"
  entitlements=(--entitlements "$stage/keys.plist")
fi
if [[ -d "$destination/NodWarden.app" ]]; then
  codesign -d --entitlements - --xml "$destination/NodWarden.app" > "$stage/previous.plist" 2>/dev/null || { echo "Cannot inspect installed app signature; refusing to replace it." >&2; exit 1; }
  previous=$(/usr/libexec/PlistBuddy -c 'Print :com.apple.application-identifier' "$stage/previous.plist" 2>/dev/null) || previous=""
  if [[ -n "$previous" && "$previous" != "${appid:-}" ]]; then
    echo "Refusing to replace a Keychain-enabled app with a different identity. Stage in NODWARDEN_APP_DIR instead." >&2
    exit 1
  fi
fi
version="$(sed -n 's/^version = "\(.*\)"/\1/p' "$here/core/Cargo.toml" | head -1)"

cargo build --release --locked --manifest-path "$here/core/Cargo.toml"
mkdir -p "$here/build"
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$here/build/mobile-relay" "$here/relay/main.go"
# Remove the old binary first so a failed compile can't install a stale one (#12).
rm -f "$here/build/nodwarden"
swiftc -O -swift-version 5 -parse-as-library -target arm64-apple-macos14.0 \
  -o "$here/build/nodwarden" "$here"/Sources/*.swift "$here"/Shared/*.swift

mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$app/Contents/Library/LaunchAgents"
cp "$here/build/mobile-relay" "$app/Contents/MacOS/mobile-relay"
cp "$here/relay/io.github.nodwarden.mobile-relay.plist" "$app/Contents/Library/LaunchAgents/"
cp "$here/build/nodwarden" "$app/Contents/MacOS/nodwarden"
cp "$here/core/target/release/aac-core" "$app/Contents/MacOS/aac-core"
cp "$here/assets/mark-512.png" "$app/Contents/Resources/mark.png"
cp "$here/assets/NodWarden.icns" "$app/Contents/Resources/NodWarden.icns"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key><string>io.github.nodwarden</string>
    <key>CFBundleName</key><string>NodWarden</string>
    <key>CFBundleExecutable</key><string>nodwarden</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>${version}</string>
    <key>LSUIElement</key><true/>
    <key>CFBundleIconFile</key><string>NodWarden</string>
    <key>LSMinimumSystemVersion</key><string>14.0</string>
</dict>
</plist>
PLIST
# Hardened runtime: no DYLD_INSERT_LIBRARIES, no unsigned code loaded into either binary (#4).
if [[ -n "$profile" ]]; then cp "$profile" "$app/Contents/embedded.provisionprofile"; fi
codesign --force --options runtime --sign "$identity" "$app/Contents/MacOS/mobile-relay"
codesign --force --options runtime --sign "$identity" "$app/Contents/MacOS/aac-core"
codesign --force --options runtime --sign "$identity" ${entitlements[@]+"${entitlements[@]}"} "$app"
codesign --verify --strict "$app"
if [[ -e "$destination/NodWarden.app" ]]; then mv "$destination/NodWarden.app" "$stage/previous.app"; fi
if ! mv "$app" "$destination/NodWarden.app"; then
  if [[ -e "$stage/previous.app" ]]; then mv "$stage/previous.app" "$destination/NodWarden.app"; fi
  exit 1
fi
rm -rf "$stage/previous.app"
echo "built: $destination/NodWarden.app ($version)"
