#!/bin/bash
# SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
# SPDX-License-Identifier: LGPL-3.0-only
#
# Regenerates naxsi_rules/crs from the OWASP CRS repository by
# converting its rules with tools/crs2naxsi.py.
#
# usage: .scripts/crs-update.sh [-p <max paranoia level>] [<crs tag>]
#   <crs tag>  CRS git tag to convert (default: latest vX.Y.Z release)
#   -p <n>     convert rules up to this paranoia level (1-4, default: 1)
set -e

CRS_REPO="https://github.com/coreruleset/coreruleset"
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)
NAXSI_DIR=$(dirname "$SCRIPT_DIR")
CONVERTER="$NAXSI_DIR/tools/crs2naxsi.py"
OUT_DIR="$NAXSI_DIR/naxsi_rules/crs"
MAX_PARANOIA=1

usage() {
	echo "usage: $0 [-p <max paranoia level>] [<crs tag>]"
	echo "example: $0 -p 1 v4.31.0"
	exit 1
}

while getopts "p:h" opt; do
	case "$opt" in
		p) MAX_PARANOIA="$OPTARG" ;;
		*) usage ;;
	esac
done
shift $((OPTIND - 1))
[ $# -le 1 ] || usage
CRS_TAG="$1"

if [ -z "$CRS_TAG" ]; then
	CRS_TAG=$(git ls-remote --tags --refs "$CRS_REPO" 'v*' \
		| sed 's|.*refs/tags/||' \
		| grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' \
		| sort -V | tail -n 1)
	if [ -z "$CRS_TAG" ]; then
		echo "error: cannot find the latest CRS release tag" >&2
		exit 1
	fi
fi

WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT

echo "Fetching CRS $CRS_TAG"
git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$CRS_TAG" "$CRS_REPO" "$WORK_DIR/coreruleset"
CRS_COMMIT=$(git -C "$WORK_DIR/coreruleset" rev-parse HEAD)

echo "Converting CRS $CRS_TAG ($CRS_COMMIT), max paranoia level $MAX_PARANOIA"
python3 -I "$CONVERTER" --self-test
python3 -I "$CONVERTER" --max-paranoia "$MAX_PARANOIA" "$WORK_DIR/coreruleset/rules" "$WORK_DIR/out"

# *.log files are gitignored, keep the list of unconverted rules reviewable
mv "$WORK_DIR/out/skipped.log" "$WORK_DIR/out/skipped.txt"

cat > "$WORK_DIR/out/VERSION" << EOF
crs_repository: $CRS_REPO
crs_tag: $CRS_TAG
crs_commit: $CRS_COMMIT
max_paranoia: $MAX_PARANOIA
EOF

rm -rf "$OUT_DIR"
mv "$WORK_DIR/out" "$OUT_DIR"
echo "Rules updated in $OUT_DIR"
