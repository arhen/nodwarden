#!/usr/bin/env bash
# Renders the animated overview (assets/overview-{dark,light}.webp).
# Needs: swift, imagemagick, img2webp (brew install webp). Run from anywhere.
set -euo pipefail
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
swiftc -O -o "$work/diagrams" docs/diagrams.swift
for theme in dark light; do
  dir="$work/$theme"
  mkdir "$dir"
  if [[ ${1:-} == architecture ]]; then
    "$work/diagrams" --architecture "$theme" "$dir/architecture"
    cwebp -quiet -q 88 "$dir/architecture.png" -o "assets/architecture-$theme.webp"
    continue
  fi
  if [[ ${1:-} == mobile ]]; then
    "$work/diagrams" --mobile-frames "$theme" "$dir"
    img2webp -loop 0 -lossy -q 85 -d 1800 "$dir"/f{0,1,2,3}.png -d 2600 "$dir/f4.png" -o "assets/mobile-overview-$theme.webp"
    cwebp -quiet -q 85 "$dir/f2.png" -o "assets/mobile-overview-$theme-still.webp"
    continue
  fi
  "$work/diagrams" --frames "$theme" "$dir"
  magick mogrify -resize 1460x "$dir"/f*.png
  # 24 fps = 42 ms per frame; hold the last frame so the loop has a pause.
  frames=("$dir"/f*.png)
  last="${frames[${#frames[@]}-1]}"
  img2webp -loop 0 -lossy -q 80 -m 6 -mixed -d 42 "${frames[@]:0:${#frames[@]}-1}" -d 1400 "$last" \
    -o "assets/overview-$theme.webp" >/dev/null
  rm -rf "$dir"
  echo "assets/overview-$theme.webp $(du -h "assets/overview-$theme.webp" | cut -f1)"
done
