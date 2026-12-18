#!/bin/bash
# end to end: NextBox-core's trusttunnel outbound, in the built core, against the stand-in endpoint of this folder
# (endpoint.go). The real TrustTunnel endpoint runs on Linux and macOS only; see the README.
# usage: bash run.sh [filter]   only the cases whose name contains the filter
cd "$(dirname "$0")"
FILTER="$1"
wait_port() { for i in $(seq 1 80); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }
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

# the endpoint, HTTP/2 on TCP 20841 and HTTP/3 on UDP 20841. "page.interop.test" is a name only it knows.
endpoint() {
  ./ttendpoint.exe -listen 127.0.0.1:20841 -cert cert.pem -key key.pem -user nbuser -password nbpass -name page.interop.test=127.0.0.1 > endpoint.log 2>&1 & M=$!
  wait_port 20841
}
# the client: the fields of the outbound after "type" and "tag". "echo.interop.test" is a name only the client's
# DNS knows: UDP packets carry addresses, so the client looks names up.
client() {
  cat > sb.json <<J
{ "log": {"level": "warn"},
  "dns": { "servers": [{ "type": "hosts", "tag": "names", "predefined": { "echo.interop.test": "127.0.0.1", "endpoint.interop.test": "127.0.0.1" } }] },
  "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": 20812 }],
  "outbounds": [{ "type": "trusttunnel", "tag": "out", $1 }],
  "route": { "final": "out" } }
J
  ./sing-box.exe run -c sb.json > sb.log 2>&1 & S=$!
  wait_port 20812; sleep 0.2
}
stop_client() { kill $S 2>/dev/null; wait $S 2>/dev/null; }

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
  # by name: the endpoint resolves it
  [ "$(fetch http://page.interop.test:20813/ | sha256sum | cut -d' ' -f1)" = "$want" ] || { ok=0; why="$why name"; }
  for i in 1 2 3 4 5 6 7 8; do fetch "http://127.0.0.1:20813/?big" | sha256sum | cut -d' ' -f1 > par$i.out & done
  fetch --data-binary @upbig.bin http://127.0.0.1:20813/ > par9.out &
  wait $(jobs -p | grep -v -e "^$NODE$" -e "^$S$" -e "^$M$") 2>/dev/null
  for i in 1 2 3 4 5 6 7 8; do [ "$(cat par$i.out)" = "$wantbig" ] || { ok=0; why="$why par$i"; }; done
  [ "$(cat par9.out)" = "3500000 $upbigsum" ] || { ok=0; why="$why parpost"; }
  [ "$(fetch -k https://127.0.0.1:20814/ | sha256sum | cut -d' ' -f1)" = "$want" ] || { ok=0; why="$why https"; }
  # UDP through the node, to an address and to a name
  u=$(./udpcheck.exe 127.0.0.1:20812 127.0.0.1:20815); [ "$u" = "ok 16" ] || { ok=0; why="$why udp($u)"; }
  u=$(./udpcheck.exe 127.0.0.1:20812 echo.interop.test:20815); [ "$u" = "ok 16" ] || { ok=0; why="$why udpname($u)"; }
  # two UDP connections at once share the one stream
  ./udpcheck.exe 127.0.0.1:20812 127.0.0.1:20815 > par1.out & ./udpcheck.exe 127.0.0.1:20812 127.0.0.1:20815 > par2.out &
  wait $(jobs -p | grep -v -e "^$NODE$" -e "^$S$" -e "^$M$") 2>/dev/null
  [ "$(cat par1.out)$(cat par2.out)" = "ok 16ok 16" ] || { ok=0; why="$why udppair($(cat par1.out)/$(cat par2.out))"; }
  stop_client
  if [ $ok = 1 ]; then pass=$((pass+1)); echo "ok    $1"
  else fail=$((fail+1)); echo "FAIL  $1 :$why"; tail -4 sb.log | cut -c1-220; tail -3 endpoint.log | cut -c1-220; fi
}
refused() {
  [ -n "$FILTER" ] && [[ "$1" != *"$FILTER"* ]] && return
  client "$2"
  local n=$(curl -s -m 6 --noproxy '' -x socks5h://127.0.0.1:20812 http://127.0.0.1:20813/ | wc -c)
  local u=$(./udpcheck.exe 127.0.0.1:20812 127.0.0.1:20815 | cut -c1-2)
  stop_client
  if [ "$n" = 0 ] && [ "$u" != ok ]; then pass=$((pass+1)); echo "ok    $1 (nothing came through)"
  else fail=$((fail+1)); echo "FAIL  $1: $n bytes came through, UDP: $u"; fi
}
rejected() {
  [ -n "$FILTER" ] && [[ "$1" != *"$FILTER"* ]] && return
  echo "{ \"outbounds\": [{ \"type\": \"trusttunnel\", \"tag\": \"out\", $2 }] }" > bad.json
  if ./sing-box.exe check -c bad.json > bad.log 2>&1; then fail=$((fail+1)); echo "FAIL  $1: accepted"
  else pass=$((pass+1)); echo "ok    $1 (turned down: $(tail -1 bad.log | sed 's/.*outbound\[[^]]*\]: //' | cut -c1-70))"; fi
}

A='"server": "127.0.0.1", "server_port": 20841'
USER="$A, \"username\": \"nbuser\", \"password\": \"nbpass\""
TRUSTED='"tls": { "enabled": true, "server_name": "interop.test", "certificate_path": "cert.pem" }'
PLAIN='"tls": { "enabled": true, "server_name": "interop.test" }'

endpoint
for protocol in http2 http3; do
  case_ "$protocol" "$USER, $TRUSTED, \"upstream_protocol\": \"$protocol\""
  case_ "$protocol, certificate not checked" "$USER, \"tls\": { \"enabled\": true, \"server_name\": \"interop.test\", \"insecure\": true }, \"upstream_protocol\": \"$protocol\""
  case_ "$protocol, endpoint by name" "\"server\": \"endpoint.interop.test\", \"server_port\": 20841, \"username\": \"nbuser\", \"password\": \"nbpass\", $TRUSTED, \"upstream_protocol\": \"$protocol\", \"domain_resolver\": \"names\""
  refused "$protocol, wrong password" "$A, \"username\": \"nbuser\", \"password\": \"other\", $TRUSTED, \"upstream_protocol\": \"$protocol\""
  refused "$protocol, wrong user" "$A, \"username\": \"someone\", \"password\": \"nbpass\", $TRUSTED, \"upstream_protocol\": \"$protocol\""
  refused "$protocol, certificate not trusted" "$USER, $PLAIN, \"upstream_protocol\": \"$protocol\""
  refused "$protocol, another server name" "$USER, \"tls\": { \"enabled\": true, \"server_name\": \"other.test\", \"certificate_path\": \"cert.pem\" }, \"upstream_protocol\": \"$protocol\""
done
case_ "default protocol" "$USER, $TRUSTED"
case_ "http2 with a browser's TLS fingerprint" "$USER, \"tls\": { \"enabled\": true, \"server_name\": \"interop.test\", \"certificate_path\": \"cert.pem\", \"utls\": { \"enabled\": true, \"fingerprint\": \"chrome\" } }"
case_ "http3 with QUIC options" "$USER, $TRUSTED, \"upstream_protocol\": \"http3\", \"idle_timeout\": \"30s\", \"keep_alive_period\": \"5s\", \"initial_packet_size\": 1200"
kill $M 2>/dev/null; wait $M 2>/dev/null
refused "http2, endpoint stopped" "$USER, $TRUSTED"
refused "http3, endpoint stopped" "$USER, $TRUSTED, \"upstream_protocol\": \"http3\""
rejected "no TLS" "$USER"
rejected "no password" "$A, \"username\": \"nbuser\", $TRUSTED"
rejected "no user" "$A, \"password\": \"nbpass\", $TRUSTED"
rejected "unknown protocol" "$USER, $TRUSTED, \"upstream_protocol\": \"http1\""
rejected "http3 with a browser's TLS fingerprint" "$USER, \"upstream_protocol\": \"http3\", \"tls\": { \"enabled\": true, \"server_name\": \"interop.test\", \"utls\": { \"enabled\": true, \"fingerprint\": \"chrome\" } }"
kill $NODE 2>/dev/null
rm -f par*.out
echo "passed $pass, failed $fail"
