#!/bin/bash
# interop: NextBox-core's juicity outbound against juicity's own server, on the loopback
# usage: bash run.sh [filter]   only the cases whose name contains the filter
cd "$(dirname "$0")"
FILTER="$1"
UUID=11111111-2222-3333-4444-555555555555
wait_port() { for i in $(seq 1 80); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }
# a certificate with the name in it, so that it can be checked and not only pinned
[ -f cert.pem ] || MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 3650 -subj "/CN=interop.test" -addext "subjectAltName=DNS:interop.test" 2>/dev/null
[ -f udpcheck.exe ] || go build -o udpcheck.exe udpcheck.go || exit 1
node server.mjs & NODE=$!
wait_port 20813; wait_port 20814
fetch() { curl -s -m 30 --noproxy '' -x socks5h://127.0.0.1:20812 "$@"; }
want=$(curl -s --noproxy '*' http://127.0.0.1:20813/ | sha256sum | cut -d' ' -f1)
wantbig=$(curl -s --noproxy '*' "http://127.0.0.1:20813/?big" | sha256sum | cut -d' ' -f1)
head -c 500000 /dev/urandom > up.bin; upsum=$(sha256sum up.bin | cut -d' ' -f1)
head -c 3500000 /dev/urandom > upbig.bin; upbigsum=$(sha256sum upbig.bin | cut -d' ' -f1)
pass=0; fail=0

# the server, on UDP 20831: congestion control
server() {
  cat > js.json <<J
{ "listen": "127.0.0.1:20831", "users": { "$UUID": "nbpass" }, "certificate": "cert.pem", "private_key": "key.pem",
  "congestion_control": "$1", "log_level": "info" }
J
  ./juicity-server.exe run -c js.json > js.log 2>&1 & M=$!
  sleep 1.5
}
stop_server() { kill $M 2>/dev/null; wait $M 2>/dev/null; }
# the client: the fields of the outbound after "type" and "tag"
client() {
  cat > sb.json <<J
{ "log": {"level": "warn"},
  "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": 20812 }],
  "outbounds": [{ "type": "juicity", "tag": "out", $1 }],
  "route": { "final": "out" } }
J
  ./sing-box.exe run -c sb.json > sb.log 2>&1 & S=$!
  wait_port 20812; sleep 0.2
}
stop_client() { kill $S 2>/dev/null; wait $S 2>/dev/null; }

# a case that must work: name, the outbound's fields
case_() {
  [ -n "$FILTER" ] && [[ "$1" != *"$FILTER"* ]] && return
  client "$2"
  local ok=1 why=""
  for i in 1 2 3; do
    [ "$(fetch http://127.0.0.1:20813/ | sha256sum | cut -d' ' -f1)" = "$want" ] || { ok=0; why="$why get$i"; }
  done
  [ "$(fetch "http://127.0.0.1:20813/?big" | sha256sum | cut -d' ' -f1)" = "$wantbig" ] || { ok=0; why="$why big"; }
  [ "$(fetch --data-binary @up.bin http://127.0.0.1:20813/)" = "500000 $upsum" ] || { ok=0; why="$why post"; }
  [ "$(fetch --data-binary @upbig.bin http://127.0.0.1:20813/)" = "3500000 $upbigsum" ] || { ok=0; why="$why bigpost"; }
  # by name: the server resolves it
  [ "$(fetch http://localhost:20813/ | sha256sum | cut -d' ' -f1)" = "$want" ] || { ok=0; why="$why name"; }
  # several connections at once, both directions
  for i in 1 2 3 4 5 6 7 8; do fetch "http://127.0.0.1:20813/?big" | sha256sum | cut -d' ' -f1 > par$i.out & done
  fetch --data-binary @upbig.bin http://127.0.0.1:20813/ > par9.out &
  wait $(jobs -p | grep -v -e "^$NODE$" -e "^$S$" -e "^$M$") 2>/dev/null
  for i in 1 2 3 4 5 6 7 8; do [ "$(cat par$i.out)" = "$wantbig" ] || { ok=0; why="$why par$i"; }; done
  [ "$(cat par9.out)" = "3500000 $upbigsum" ] || { ok=0; why="$why parpost"; }
  [ "$(fetch -k https://127.0.0.1:20814/ | sha256sum | cut -d' ' -f1)" = "$want" ] || { ok=0; why="$why https"; }
  # UDP through the node, to an address and to a name. juicity's server carries at most 2048 bytes of a packet
  # and cuts off the rest, so the two longest packets of the check are left out.
  u=$(./udpcheck.exe 127.0.0.1:20812 127.0.0.1:20815 2000); [ "$u" = "ok 14" ] || { ok=0; why="$why udp($u)"; }
  u=$(./udpcheck.exe 127.0.0.1:20812 localhost:20815 2000); [ "$u" = "ok 14" ] || { ok=0; why="$why udpname($u)"; }
  stop_client
  if [ $ok = 1 ]; then pass=$((pass+1)); echo "ok    $1"
  else fail=$((fail+1)); echo "FAIL  $1 :$why"; tail -4 sb.log | cut -c1-220; tail -3 js.log | cut -c1-220; fi
}
# a case that must give nothing: name, the outbound's fields
refused() {
  [ -n "$FILTER" ] && [[ "$1" != *"$FILTER"* ]] && return
  client "$2"
  local n=$(curl -s -m 6 --noproxy '' -x socks5h://127.0.0.1:20812 http://127.0.0.1:20813/ | wc -c)
  local u=$(./udpcheck.exe 127.0.0.1:20812 127.0.0.1:20815 2000 | cut -c1-2)
  stop_client
  if [ "$n" = 0 ] && [ "$u" != ok ]; then pass=$((pass+1)); echo "ok    $1 (nothing came through)"
  else fail=$((fail+1)); echo "FAIL  $1: $n bytes came through, UDP: $u"; fi
}
# a configuration the core must turn down: name, the outbound's fields
rejected() {
  [ -n "$FILTER" ] && [[ "$1" != *"$FILTER"* ]] && return
  echo "{ \"outbounds\": [{ \"type\": \"juicity\", \"tag\": \"out\", $2 }] }" > bad.json
  if ./sing-box.exe check -c bad.json > bad.log 2>&1; then fail=$((fail+1)); echo "FAIL  $1: accepted"
  else pass=$((pass+1)); echo "ok    $1 (turned down: $(tail -1 bad.log | sed 's/.*outbound\[[^]]*\]: //' | cut -c1-70))"; fi
}

A="\"server\": \"127.0.0.1\", \"server_port\": 20831, \"uuid\": \"$UUID\""
USER="$A, \"password\": \"nbpass\""
INSECURE='"tls": { "enabled": true, "server_name": "interop.test", "insecure": true }'
TRUSTED='"tls": { "enabled": true, "server_name": "interop.test", "certificate_path": "cert.pem" }'
PLAIN='"tls": { "enabled": true, "server_name": "interop.test" }'
PIN=$(./juicity-server.exe generate-certchain-hash cert.pem 2>/dev/null | tail -1)
# the same pin in hex (the server prints it in base64 of the URL alphabet)
PINHEX=$(printf %s "$PIN" | tr '_-' '/+' | base64 -d 2>/dev/null | od -An -tx1 | tr -d ' \n')

server bbr
case_ "certificate not checked" "$USER, $INSECURE"
case_ "certificate checked" "$USER, $TRUSTED"
case_ "certificate chain pinned" "$USER, $PLAIN, \"pinned_certchain_sha256\": \"$PIN\""
case_ "certificate chain pinned, hex" "$USER, $PLAIN, \"pinned_certchain_sha256\": \"$PINHEX\""
case_ "cubic" "$USER, $TRUSTED, \"congestion_control\": \"cubic\""
case_ "new_reno" "$USER, $TRUSTED, \"congestion_control\": \"new_reno\""
case_ "another ALPN in the options" "$USER, \"tls\": { \"enabled\": true, \"server_name\": \"interop.test\", \"certificate_path\": \"cert.pem\", \"alpn\": [\"h2\"] }"
case_ "QUIC options" "$USER, $TRUSTED, \"idle_timeout\": \"20s\", \"keep_alive_period\": \"3s\", \"initial_packet_size\": 1200, \"disable_path_mtu_discovery\": true"
# what must not work
refused "wrong password" "$A, \"password\": \"other\", $TRUSTED"
refused "wrong user" "\"server\": \"127.0.0.1\", \"server_port\": 20831, \"uuid\": \"99999999-2222-3333-4444-555555555555\", \"password\": \"nbpass\", $TRUSTED"
refused "certificate not trusted" "$USER, $PLAIN"
refused "another certificate chain pinned" "$USER, $PLAIN, \"pinned_certchain_sha256\": \"$(printf '%064d' 7)\""
refused "another server name" "$USER, \"tls\": { \"enabled\": true, \"server_name\": \"other.test\", \"certificate_path\": \"cert.pem\" }"
stop_server
refused "server stopped" "$USER, $TRUSTED"
# the server with another congestion control
server cubic
case_ "server with cubic" "$USER, $TRUSTED"
stop_server
# what the core must not take
rejected "no TLS" "$USER"
rejected "no password" "$A, $TRUSTED"
rejected "bad uuid" "\"server\": \"127.0.0.1\", \"server_port\": 20831, \"uuid\": \"not-a-uuid\", \"password\": \"nbpass\", $TRUSTED"
rejected "unknown congestion control" "$USER, $TRUSTED, \"congestion_control\": \"reno2\""
rejected "bad pin" "$USER, $TRUSTED, \"pinned_certchain_sha256\": \"abc\""
kill $NODE 2>/dev/null
rm -f par*.out
echo "passed $pass, failed $fail"
