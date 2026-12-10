#!/usr/bin/env bash
# Runs one ed3k interoperability case and asserts the JSON reports of both sides.
#
#   GO_PEER=/path/to/ed3k-peer ed3k/interop/run-case.sh CASE
#
# Needs: bash, jq, docker (images ed3k-openssl and ed3k-quinn already built), the Go peer.
# Reports and logs go to $W (default ./interop-out/CASE).
#
# CASE is  SERVER-CLIENT[-NEG]  with SERVER, CLIENT in {go, openssl, quinn}, exactly one of them
# is go, and NEG one of: wrongkey x509 nokey extrasigalgs (see README.md).
#   positive:  go-openssl  openssl-go  go-quinn  quinn-go
#   negative:  go-openssl-wrongkey  go-openssl-x509  go-openssl-nokey ... (same for quinn),
#              openssl-go-wrongkey  quinn-go-wrongkey  openssl-go-x509 (server offers x509)
#   observed only: go-openssl-extrasigalgs  go-quinn-extrasigalgs
set -euo pipefail

CASE=${1:?usage: run-case.sh CASE}
GO_PEER=${GO_PEER:-}
W=${W:-$PWD/interop-out/$CASE}
mkdir -p "$W"
chmod 777 "$W"

# RFC 8032 test keys (public, from ed3k/testdata/vectors-v1-excerpt.md): the Go side is test 1,
# the other peer is test 2. Node IDs are the spec vectors.
GO_SEED=9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60
GO_PUB=d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
GO_NODE=cf617f4479e97358c9d31741900a90ae
PEER_SEED=4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb
PEER_PUB=3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c
PEER_NODE=017da93e9fc9e3079a462d8b461dfc9b
echo "$GO_SEED" > "$W/go.seed"
echo "$PEER_SEED" > "$W/peer.seed"
chmod 644 "$W"/*.seed

IFS=- read -r SERVER CLIENT NEG <<<"$CASE"
NEG=${NEG:-}
case "$SERVER-$CLIENT" in
  go-openssl|go-quinn|openssl-go|quinn-go) ;;
  *) echo "bad case $CASE" >&2; exit 2 ;;
esac

# port per case, derived from the case name
PORT=$((20000 + $(printf '%s' "$CASE" | cksum | cut -d' ' -f1) % 20000))
ADDR=127.0.0.1:$PORT

fail() { echo "FAIL [$CASE]: $*" >&2; exit 1; }

if [ "$SERVER" = go ] || [ "$CLIENT" = go ]; then
  [ -n "$GO_PEER" ] && [ -x "$GO_PEER" ] || fail "ed3k-peer not built yet (GO_PEER='$GO_PEER')"
fi

# transport name for the non-Go peer
OTHER=$CLIENT; [ "$SERVER" != go ] && OTHER=$SERVER
case "$OTHER" in openssl) T=tls ;; quinn) T=quic ;; esac

# cmd KIND ROLE SEEDNAME EXPECT REPORTNAME [NEGFLAG]  -> prints the command line, one word per line
cmd() {
  local kind=$1 role=$2 seed=$3 expect=$4 report=$5 neg=${6:-}
  case "$kind" in
    go)
      printf '%s\n' timeout 90 "$GO_PEER" -mode "$T-$role" -addr "$ADDR" -key "$W/$seed" \
        -expect-pub "$expect" -report "$W/$report" ;;
    openssl|quinn)
      printf '%s\n' timeout 90 docker run --rm --network host -v "$W:/w" "ed3k-$kind" \
        -mode "$T-$role" -addr "$ADDR" -key "/w/$seed" -expect-pub "$expect" -report "/w/$report"
      [ -n "$neg" ] && printf '%s\n' -neg "$neg" ;;
  esac
}
run_cmd() { local a=(); mapfile -t a < <(cmd "$@"); "${a[@]}"; }

# keys: each side expects the other's key; for wrongkey the client (dialler) expects its OWN key,
# which is certainly not the server's
if [ "$SERVER" = go ]; then
  S_SEED=go.seed; S_EXPECT=$PEER_PUB; C_SEED=peer.seed; C_EXPECT=$GO_PUB; C_WRONG=$PEER_PUB
else
  S_SEED=peer.seed; S_EXPECT=$GO_PUB; C_SEED=go.seed; C_EXPECT=$PEER_PUB; C_WRONG=$GO_PUB
fi
[ "$NEG" = wrongkey ] && C_EXPECT=$C_WRONG

PEER_NEG=""; case "$NEG" in x509|nokey|extrasigalgs) PEER_NEG=$NEG ;; esac
[ "$PEER_NEG" = nokey ] && PEER_NEG=no-client-key
[ "$PEER_NEG" = extrasigalgs ] && PEER_NEG=extra-sigalgs
# the negative flag belongs to the non-Go peer; it only supports being the client for nokey,
# and being the server or the client for x509
NEG_ON_SERVER=""; NEG_ON_CLIENT=""
if [ -n "$PEER_NEG" ]; then
  if [ "$SERVER" = go ]; then NEG_ON_CLIENT=$PEER_NEG; else NEG_ON_SERVER=$PEER_NEG; fi
fi

rm -f "$W"/server.json "$W"/client.json
echo "== $CASE: server=$SERVER client=$CLIENT neg=${NEG:-none} addr=$ADDR"

run_cmd "$SERVER" server "$S_SEED" "$S_EXPECT" server.json "$NEG_ON_SERVER" >"$W/server.log" 2>&1 &
SPID=$!
trap 'kill $SPID 2>/dev/null || true' EXIT

for _ in $(seq 120); do
  grep -q '^listening' "$W/server.log" 2>/dev/null && break
  kill -0 $SPID 2>/dev/null || break
  sleep 0.5
done
grep -q '^listening' "$W/server.log" || { cat "$W/server.log"; fail "server never printed 'listening ...'"; }

CSTATUS=0
run_cmd "$CLIENT" client "$C_SEED" "$C_EXPECT" client.json "$NEG_ON_CLIENT" >"$W/client.log" 2>&1 || CSTATUS=$?

for _ in $(seq 40); do kill -0 $SPID 2>/dev/null || break; sleep 0.5; done
if kill -0 $SPID 2>/dev/null; then cat "$W/server.log"; fail "server still running 20 s after the client ended"; fi
SSTATUS=0; wait $SPID || SSTATUS=$?
trap - EXIT

echo "--- server log"; cat "$W/server.log"
echo "--- client log"; cat "$W/client.log"
for f in server client; do
  [ -s "$W/$f.json" ] || fail "no $f report"
  echo "--- $f report"; cat "$W/$f.json"
done

j() { jq -r "$2" "$W/$1.json"; }
lower() { tr '[:upper:]' '[:lower:]'; }

positive() {
  local f
  for f in server client; do
    [ "$(j $f .ok)" = true ] || fail "$f report: ok is not true: $(j $f .error)"
    [ "$(j $f .alpn)" = "ed3k/1" ] || fail "$f alpn is $(j $f .alpn)"
    [ "$(j $f .curve | lower)" = x25519 ] || fail "$f curve is $(j $f .curve)"
    case "$(j $f .cert_type_server | lower)" in rpk|rawpublickey) ;; *) fail "$f cert_type_server is $(j $f .cert_type_server)" ;; esac
    case "$(j $f .cert_type_client | lower)" in rpk|rawpublickey) ;; *) fail "$f cert_type_client is $(j $f .cert_type_client)" ;; esac
    j $f .version | grep -q '1\.3' || fail "$f version is $(j $f .version)"
  done
  if [ "$SERVER" = go ]; then
    [ "$(j server .peer_pub)" = "$PEER_PUB" ] && [ "$(j server .peer_node_id)" = "$PEER_NODE" ] || fail "Go server saw the wrong client identity"
    [ "$(j client .peer_pub)" = "$GO_PUB" ] && [ "$(j client .peer_node_id)" = "$GO_NODE" ] || fail "peer client saw the wrong server identity"
  else
    [ "$(j server .peer_pub)" = "$GO_PUB" ] && [ "$(j server .peer_node_id)" = "$GO_NODE" ] || fail "peer server saw the wrong client identity"
    [ "$(j client .peer_pub)" = "$PEER_PUB" ] && [ "$(j client .peer_node_id)" = "$PEER_NODE" ] || fail "Go client saw the wrong server identity"
  fi
  echo "PASS [$CASE]"
}

# Both sides must report failure with a reason, and neither side's report may claim success.
negative() {
  local f
  for f in server client; do
    [ "$(j $f .ok)" = false ] || fail "$f report says ok although the handshake must be rejected"
    [ -n "$(j $f .error)" ] || fail "$f report has no error text"
  done
}

case "$NEG" in
  "") positive ;;
  wrongkey)
    negative
    # the dialler must abort during the handshake, before it sends its own key (Rule 4)
    [ -z "$(j server .peer_pub)" ] || fail "server received the client's key although the client had to reject the server first"
    echo "PASS [$CASE]" ;;
  x509|nokey)
    negative
    echo "PASS [$CASE]" ;;
  extrasigalgs)
    echo "OBSERVED [$CASE]: server ok=$(j server .ok) client ok=$(j client .ok) (not asserted: see README, open question)" ;;
  *) fail "unknown NEG $NEG" ;;
esac
