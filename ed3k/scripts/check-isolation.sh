#!/bin/sh
# Proves that ed3k stays out of the classic MyMule build (CONTRACT.md, Rule 2).
# Run from anywhere inside the repository. Exit status 0 only if:
#   1. the root module (mymule) imports no package of mymule/ed3k, with every
#      build tag combination go list knows about (-tags ed3k included), and
#   2. its go.mod and go.sum are identical to the base revision (default master,
#      or the first argument), and
#   3. `go mod tidy` on the root module changes nothing, and
#   4. the mymule binary built from the root has no symbol of mymule/ed3k.
set -eu
base=${1:-master}
root=$(git rev-parse --show-toplevel)
cd "$root"
fail=0

for tags in "" "ed3k"; do
	if go list -deps -tags "$tags" ./... 2>/dev/null | grep -q '^mymule/ed3k'; then
		echo "FAIL: root module imports mymule/ed3k (tags: '$tags')"
		fail=1
	fi
done

for f in go.mod go.sum; do
	if [ -e "$f" ] && ! git diff --quiet "$base" -- "$f"; then
		echo "FAIL: $f differs from $base"
		fail=1
	fi
done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp go.mod "$tmp/go.mod"
[ -e go.sum ] && cp go.sum "$tmp/go.sum"
go mod tidy
if ! cmp -s go.mod "$tmp/go.mod" || { [ -e go.sum ] && ! cmp -s go.sum "$tmp/go.sum"; }; then
	echo "FAIL: go mod tidy changes the root module"
	fail=1
fi
cp "$tmp/go.mod" go.mod
[ -e "$tmp/go.sum" ] && cp "$tmp/go.sum" go.sum

CGO_ENABLED=0 go build -o "$tmp/mymule" ./cmd/mymule
if go tool nm "$tmp/mymule" | grep -q 'mymule/ed3k'; then
	echo "FAIL: the mymule binary contains mymule/ed3k symbols"
	fail=1
fi

if [ "$fail" = 0 ]; then
	echo "OK: ed3k is isolated from the root module and the mymule binary"
fi
exit "$fail"
