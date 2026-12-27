#!/usr/bin/env bash
# Rakit aset rilis ke release/. Pemakaian: scripts/build-release.sh /path/ke/xray
set -euo pipefail
cd "$(dirname "$0")/.."
V=$(cat VERSION); X=${1:?path binary xray}; N=deemxrayku-$V
echo "$(cut -d' ' -f1 xray.sha256)  $X" | sha256sum -c --quiet
rm -rf release; mkdir -p "release/$N/bin"
cp -R panel templates scripts front VERSION README.md LICENSE NOTICE.md install.sh "release/$N/"
find "release/$N" -name __pycache__ -prune -exec rm -rf {} +
install -m 755 "$X" "release/$N/bin/xray"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='2026-01-01' -C release -cf - "$N" | gzip -9n > "release/$N.tar.gz"
rm -rf "release/${N:?}"
H=$(sha256sum "release/$N.tar.gz" | cut -d' ' -f1)
sed "s/@VERSION@/$V/;s/@BUNDLE_SHA256@/$H/" install.sh > release/install.sh
(cd release && sha256sum "$N.tar.gz" install.sh > SHA256SUMS)
ls -l release
