#!/bin/bash
# Build Guardian: the static binary, the Slackware package (.txz) and the plugin manifest (.plg).
# Needs Docker (everything runs in a pinned golang container). Output: dist/<version>/
#
# usage: scripts/package.sh <version> "<one-line change note>" [--local]
#   --local  manifest without pluginURL and download URL: installs only from a package already on the flash
#            (no update checks against GitHub). Default: the public manifest that downloads from GitHub releases.
set -euo pipefail
V=${1:?usage: scripts/package.sh <version> "<change note>" [--local]}; NOTE=${2:-"build $V"}; MODE=${3:-public}
# the version goes into file names, both go into the manifest (XML) and shell code: allow only harmless characters
# no dash in the version: Slackware's package tools split the file name at the dashes, so "1.0.0-rc1" would count as another
# package and stay installed next to the next version
[[ $V =~ ^[0-9]+\.[0-9]+\.[0-9]+([a-z][a-z0-9]*)?$ ]] || { echo "version must be X.Y.Z or X.Y.Zrc1 (no dash)"; exit 1; }
[[ $NOTE =~ ^[A-Za-z0-9\ .,:()_-]+$ ]] || { echo "change note: letters, digits, space and .,:()_- only"; exit 1; }
case $MODE in public|--local) ;; *) echo "third argument: --local or nothing"; exit 1;; esac
cd "$(dirname "$0")/.."
# pinned by digest: the same source always builds with the same compiler
GO_IMAGE=golang:1.27-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e
REPO=https://github.com/H0m3Lab/guardian
OUT=dist/$V; rm -rf "$OUT"; mkdir -p "$OUT"

# In the container: build the static binary, lay out the package tree, set fixed modes, pack it (owner root, fixed order
# and times, so the same input and the same xz give the same archive), then fill the manifest template with version and checksums.
# HOST_UID/HOST_GID hand the result back to the user who ran this.
docker run --rm -v "$PWD:/src" -w /src -e CGO_ENABLED=0 -e V="$V" -e NOTE="$NOTE" -e MODE="$MODE" -e REPO="$REPO" \
  -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" "$GO_IMAGE" bash -ec '
  command -v xz >/dev/null || { apt-get update -qq && apt-get install -y -qq xz-utils >/dev/null; }
  out=dist/$V
  go build -buildvcs=false -trimpath -ldflags "-s -w -X main.version=$V" -o $out/guardian ./cmd/guardian
  st=$(mktemp -d); cp -a plugin/src/. $st/
  mkdir -p $st/usr/local/sbin && cp $out/guardian $st/usr/local/sbin/guardian
  cp plugin/config.example.json $st/usr/local/emhttp/plugins/guardian/config.example.json
  find $st -type d -exec chmod 755 {} +; find $st -type f -exec chmod 644 {} +
  chmod 755 $st/etc/rc.d/rc.guardian $st/usr/local/sbin/guardian $st/usr/local/emhttp/plugins/guardian/event/*
  pkg=guardian-$V-x86_64-1.txz
  tar -C $st --owner=0 --group=0 --sort=name --mtime=@0 -cJf $out/$pkg .
  md5=$(md5sum $out/$pkg | cut -d" " -f1); sha=$(sha256sum $out/$pkg | cut -d" " -f1)
  if [ "$MODE" = public ]; then
    purl=" pluginURL=\"$REPO/releases/latest/download/guardian.plg\""
    url="
<URL>$REPO/releases/download/v&version;/&pkg;</URL>"
  else purl=""; url=""; fi
  V="$V" NOTE="$NOTE" MD5="$md5" SHA="$sha" PURL="$purl" URL="$url" perl -pe "
    s/\@VERSION\@/\$ENV{V}/g; s/\@CHANGES\@/\$ENV{NOTE}/g; s/\@MD5\@/\$ENV{MD5}/g; s/\@SHA256\@/\$ENV{SHA}/g;
    s/\@PLUGINURL\@/\$ENV{PURL}/g; s/\@URL\@/\$ENV{URL}/g" plugin/guardian.plg.in > $out/guardian.plg
  rm -f $out/guardian; chown -R $HOST_UID:$HOST_GID dist
  ls -l $out; echo "sha256 $sha"'
echo "package ready in $OUT ($MODE)"
