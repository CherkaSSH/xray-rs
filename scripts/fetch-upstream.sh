#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
version=26.12.22
commit=cb0b20ee851d7fd68a903756b0c6ae3cd6486349
sha=70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e
repo=https://github.com/XTLS/Xray-core
src=.cache/xray-core-src
out=$PWD/.cache/xray-upstream
mkdir -p "$out"
if [[ ! -d $src/.git ]]; then
    git clone --quiet --depth 1 --branch "v$version" "$repo.git" "$src"
fi
[[ $(git -C "$src" rev-parse HEAD) == "$commit" ]] || { echo "Wrong source revision in $src" >&2; exit 1; }
archive=$out/Xray-linux-64.zip
if [[ -f $archive ]] || curl --fail --location --show-error --silent --retry 2 -o "$archive.part" "$repo/releases/download/v$version/Xray-linux-64.zip"; then
    if [[ ! -f $archive ]]; then mv "$archive.part" "$archive"; fi
    echo "$sha  $archive" | sha256sum --check
    unzip -oq "$archive" xray geoip.dat geosite.dat -d "$out"
    chmod +x "$out/xray"
    echo 'Using official Linux amd64 release'
else
    echo 'Release unavailable, building the pinned Go reference locally' >&2
    (cd "$src" && CGO_ENABLED=0 go build -o "$out/xray" ./main)
    for asset in geoip.dat geosite.dat; do
        curl -fsSL "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/$asset" -o "$out/$asset"
    done
fi
banner=$("$out/xray" version)
[[ $banner == "Xray $version "* ]] || { echo "Unexpected version: $banner" >&2; exit 1; }
echo "$banner"
