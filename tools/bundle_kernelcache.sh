#!/bin/sh
# Copy the exact iPhone14,5 / 24B156 kernelcache into the app bundle.
# The on-device appledb download fails; KASLR accepts this bundled resource.
set -eu
dest="${TARGET_BUILD_DIR}/${UNLOCALIZED_RESOURCES_FOLDER_PATH}/kernelcache.iphone14,5-24B156"
root="$(CDPATH= cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$(dirname "$dest")"
if [ ! -s "$dest" ]; then
  python3 "$root/tools/fetch_kernelcache.py" --output "$dest"
fi
bytes=$(wc -c < "$dest" | tr -d ' ')
if [ "$bytes" -lt 1048576 ]; then
  echo "bundled kernelcache is too small: $bytes" >&2
  exit 1
fi
echo "bundled kernelcache $bytes bytes -> $dest"
