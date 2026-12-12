#!/bin/sh
# Local-only integration test. The disposable workspace imports both modules.
set -eu
root=$(git rev-parse --show-toplevel)
dir=$(mktemp -d)
trap 'rm -r "$dir"' EXIT
cp "$root/ed3k/review/testdata/classic_test.go" "$dir/"
cd "$dir"
export CGO_ENABLED=0 GOWORK="$dir/go.work"
GOWORK=off go mod init mymule/localtest
go work init . "$root" "$root/ed3k"
go test -count=1 -timeout 60s .
