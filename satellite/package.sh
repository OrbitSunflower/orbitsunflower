#!/bin/sh
# Builds satellite/orbitsunflower-satellite.tar.gz for 32-bit ARM. Needs Go. It
# creates a ground key in the project folder if there is none.
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
CGO_ENABLED=0 go build -trimpath -o "$work/host" ./cmd/orbitsunflower
[ -f ground.key ] || "$work/host" keygen -out ground
"$work/host" lab -key ground.key -dir "$work/lab"
mkdir "$work/pkg"
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags="-s -w" -o "$work/pkg/orbitsunflower" ./cmd/orbitsunflower
cp satellite/run "$work/lab/bundle.orbit" "$work/lab/anchor.ds" ground.pub "$work/pkg/"
chmod 755 "$work/pkg/run" "$work/pkg/orbitsunflower"
cp "$work/lab/bundle.orbit" "$work/lab/anchor.ds" satellite/
tar --owner=exp --group=exp -C "$work/pkg" -czf satellite/orbitsunflower-satellite.tar.gz run orbitsunflower bundle.orbit anchor.ds ground.pub
ls -l satellite/orbitsunflower-satellite.tar.gz
