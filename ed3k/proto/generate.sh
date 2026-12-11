#!/bin/sh
# Regenerate in place with protoc 37.0 and protoc-gen-go v1.36.12 on PATH.
# Pass -check to compare against a temporary regeneration instead.
set -eu
cd "$(dirname "$0")/.."
test "$(protoc --version)" = 'libprotoc 37.0'
test "$(protoc-gen-go --version)" = 'protoc-gen-go v1.36.12'
case "${1:-}" in
    -check)
        out=$(mktemp -d)
        trap 'rm -rf "$out"' EXIT
        ;;
    '') out=. ;;
    *) echo "usage: $0 [-check]" >&2; exit 2 ;;
esac
protoc --go_out="$out" --go_opt=paths=source_relative \
    --go_opt=Mproto/ed3k.proto=mymule/ed3k/proto proto/ed3k.proto
if [ "$out" != . ]; then
    cmp proto/ed3k.pb.go "$out/proto/ed3k.pb.go"
fi
