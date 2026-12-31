#!/bin/sh
# Twenty days without the Earth, in a few seconds. Works in the demo/ folder.
set -eu
cd "$(dirname "$0")"
go build -o orbitsunflower ./cmd/orbitsunflower
rm -rf demo && mkdir demo && cd demo
../orbitsunflower keygen
../orbitsunflower lab
echo; echo "--- twenty days without contact ---"
../orbitsunflower experiment -anchor lab/anchor.ds
echo; echo "--- check on the ground ---"
../orbitsunflower check -anchor lab/anchor.ds
echo; echo "--- delivery with 30% of the chunks lost ---"
../orbitsunflower link
