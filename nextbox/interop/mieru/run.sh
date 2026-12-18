#!/bin/bash
# interop: NextBox-core's mieru outbound against mieru's own server (mita), on the loopback
# usage: bash run.sh [filter]   only the cases whose name contains the filter
cd "$(dirname "$0")"
FILTER="$1"
wait_port() { for i in $(seq 1 80); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }
[ -f cert.pem ] || MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 3650 -subj "/CN=interop.test" 2>/dev/null
[ -f udpcheck.exe ] || go build -o udpcheck.exe udpcheck.go || exit 1
node server.mjs & NODE=$!
wait_port 20813; wait_port 20814
fetch() { curl -s -m 30 --noproxy '' -x socks5h://127.0.0.1:20812 "$@"; }
want=$(curl -s --noproxy '*' http://127.0.0.1:20813/ | sha256sum | cut -d' ' -f1)
wantbig=$(curl -s --noproxy '*' "http://127.0.0.1:20813/?big" | sha256sum | cut -d' ' -f1)
head -c 500000 /dev/urandom > up.bin; upsum=$(sha256sum up.bin | cut -d' ' -f1)
head -c 3500000 /dev/urandom > upbig.bin; upbigsum=$(sha256sum upbig.bin | cut -d' ' -f1)
pass=0; fail=0

# the server: TCP on 20821 and 20822-20824, UDP on 20825 and 20826-20827. The user may reach the loopback, which
# mita refuses by default. "page.interop.test" is a name only the server knows.
server() {
  cat > mita.json <<J
{ "portBindings": [ {"port": 20821, "protocol": "TCP"}, {"portRange": "20822-20824", "protocol": "TCP"},
                    {"port": 20825, "protocol": "UDP"}, {"portRange": "20826-20827", "protocol": "UDP"} ],
  "users": [ {"name": "nbuser", "password": "nbpass", "allowLoopbackIP": true, "allowPrivateIP": true} ],
  "dns": { "hosts": { "page.interop.test": "127.0.0.1" } },
  "loggingLevel": "INFO", "mtu": 1400 $1 }
J
  MITA_CONFIG_JSON_FILE=mita.json MITA_UDS_PATH="$(pwd -W)/mita.sock" MITA_INSECURE_UDS=1 ./mita.exe run > mita.log 2>&1 & M=$!
  wait_port 20821
}
# the client: the fields of the outbound after "type" and "tag"
client() {
  cat > sb.json <<J
{ "log": {"level": "warn"},
  "dns": { "servers": [{ "type": "hosts", "tag": "names", "predefined": { "mita.interop.test": "127.0.0.1" } }] },
  "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": 20812 }],
  "outbounds": [{ "type": "mieru", "tag": "out", $1 }],
  "route": { "final": "out" } }
J
  ./sing-box.exe run -c sb.json > sb.log 2>&1 & S=$!
  wait_port 20812; sleep 0.2
}
stop_client() { kill $S 2>/dev/null; wait $S 2>/dev/null; }
USER='"username": "nbuser", "password": "nbpass"'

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
  [ "$(fetch http://page.interop.test:20813/ | sha256sum | cut -d' ' -f1)" = "$want" ] || { ok=0; why="$why name"; }
  # several connections at once, both directions
  for i in 1 2 3 4; do fetch "http://127.0.0.1:20813/?big" | sha256sum | cut -d' ' -f1 > par$i.out & done
  fetch --data-binary @upbig.bin http://127.0.0.1:20813/ > par5.out &
  wait $(jobs -p | grep -v -e "^$NODE$" -e "^$S$" -e "^$M$") 2>/dev/null
  for i in 1 2 3 4; do [ "$(cat par$i.out)" = "$wantbig" ] || { ok=0; why="$why par$i"; }; done
  [ "$(cat par5.out)" = "3500000 $upbigsum" ] || { ok=0; why="$why parpost"; }
  [ "$(fetch -k https://127.0.0.1:20814/ | sha256sum | cut -d' ' -f1)" = "$want" ] || { ok=0; why="$why https"; }
  # UDP through the node, to an address and to a name
  u=$(./udpcheck.exe 127.0.0.1:20812 127.0.0.1:20815); [ "$u" = "ok 16" ] || { ok=0; why="$why udp($u)"; }
  u=$(./udpcheck.exe 127.0.0.1:20812 page.interop.test:20815); [ "$u" = "ok 16" ] || { ok=0; why="$why udpname($u)"; }
  stop_client
  if [ $ok = 1 ]; then pass=$((pass+1)); echo "ok    $1"
  else fail=$((fail+1)); echo "FAIL  $1 :$why"; tail -4 sb.log | cut -c1-220; tail -3 mita.log | cut -c1-220; fi
}
# a case that must give nothing: name, the outbound's fields
refused() {
  [ -n "$FILTER" ] && [[ "$1" != *"$FILTER"* ]] && return
  client "$2"
  local n=$(curl -s -m 6 --noproxy '' -x socks5h://127.0.0.1:20812 http://127.0.0.1:20813/ | wc -c)
  local u=$(./udpcheck.exe 127.0.0.1:20812 127.0.0.1:20815 | cut -c1-2)
  stop_client
  if [ "$n" = 0 ] && [ "$u" != ok ]; then pass=$((pass+1)); echo "ok    $1 (nothing came through)"
  else fail=$((fail+1)); echo "FAIL  $1: $n bytes came through, UDP: $u"; fi
}
# a configuration the core must turn down: name, the outbound's fields
rejected() {
  [ -n "$FILTER" ] && [[ "$1" != *"$FILTER"* ]] && return
  echo "{ \"outbounds\": [{ \"type\": \"mieru\", \"tag\": \"out\", $2 }] }" > bad.json
  if ./sing-box.exe check -c bad.json > bad.log 2>&1; then fail=$((fail+1)); echo "FAIL  $1: accepted"
  else pass=$((pass+1)); echo "ok    $1 (turned down: $(tail -1 bad.log | sed 's/.*outbound\[[^]]*\]: //' | cut -c1-70))"; fi
}

server ""
T='"server": "127.0.0.1", "server_port": 20821'
U='"server": "127.0.0.1", "server_port": 20825, "transport": "udp"'
case_ "tcp" "$T, $USER"
case_ "udp" "$U, $USER"
for level in off low middle high; do
  case_ "tcp multiplexing $level" "$T, $USER, \"multiplexing\": \"$level\""
  case_ "udp multiplexing $level" "$U, $USER, \"multiplexing\": \"$level\""
done
case_ "tcp no_wait" "$T, $USER, \"handshake_mode\": \"no_wait\""
case_ "udp no_wait" "$U, $USER, \"handshake_mode\": \"no_wait\", \"multiplexing\": \"high\""
case_ "tcp standard, mihomo's names" "$T, $USER, \"handshake_mode\": \"HANDSHAKE_STANDARD\", \"multiplexing\": \"MULTIPLEXING_HIGH\", \"transport\": \"TCP\""
case_ "tcp port range" "\"server\": \"127.0.0.1\", $USER, \"port_bindings\": [{ \"port_range\": \"20822-20824\" }]"
case_ "udp port range, mtu" "\"server\": \"127.0.0.1\", $USER, \"mtu\": 1300, \"port_bindings\": [{ \"port_range\": \"20826:20827\", \"transport\": \"udp\" }]"
case_ "tcp and udp ports together" "\"server\": \"127.0.0.1\", $USER, \"multiplexing\": \"off\", \"port_bindings\": [{ \"port\": 20821 }, { \"port_range\": \"20822-20824\", \"transport\": \"tcp\" }, { \"port\": 20825, \"transport\": \"udp\" }, { \"port_range\": \"20826-20827\", \"transport\": \"udp\" }]"
# the server by name: over TCP sing-box's dialer resolves it, over UDP mieru asks the outbound
case_ "server by name, tcp" "\"server\": \"mita.interop.test\", \"server_port\": 20821, $USER, \"domain_resolver\": \"names\""
case_ "server by name, udp" "\"server\": \"mita.interop.test\", \"server_port\": 20825, \"transport\": \"udp\", $USER, \"domain_resolver\": \"names\""
refused "server by a name nobody knows" "\"server\": \"nowhere.interop.test\", \"server_port\": 20825, \"transport\": \"udp\", $USER, \"domain_resolver\": \"names\""
PATTERN=$(cd ../../.. 2>/dev/null && go run nextbox/interop/mieru/pattern.go 2>/dev/null)
[ -n "$PATTERN" ] || PATTERN=$(cat pattern.txt 2>/dev/null)
if [ -n "$PATTERN" ]; then
  case_ "tcp traffic pattern" "$T, $USER, \"traffic_pattern\": \"$PATTERN\""
  case_ "udp traffic pattern" "$U, $USER, \"traffic_pattern\": \"$PATTERN\""
else echo "skip  traffic pattern (no encoded pattern: run pattern.go in the repository, or put its output in pattern.txt)"; fi
# what must not work
refused "wrong password" "$T, \"username\": \"nbuser\", \"password\": \"other\""
refused "wrong user" "$T, \"username\": \"someone\", \"password\": \"nbpass\""
refused "wrong password over udp" "$U, \"username\": \"nbuser\", \"password\": \"other\""
refused "udp transport to a tcp port" "\"server\": \"127.0.0.1\", \"server_port\": 20821, \"transport\": \"udp\", $USER"
refused "tcp transport to a udp port" "\"server\": \"127.0.0.1\", \"server_port\": 20825, $USER"
kill $M 2>/dev/null; wait $M 2>/dev/null
refused "server stopped" "$T, $USER"
# what the core must not take
rejected "no password" "$T, \"username\": \"nbuser\""
rejected "no port" "\"server\": \"127.0.0.1\", $USER"
rejected "unknown transport" "$T, $USER, \"transport\": \"quic\""
rejected "unknown multiplexing" "$T, $USER, \"multiplexing\": \"max\""
rejected "mtu out of range" "$T, $USER, \"mtu\": 9000"
rejected "bad port range" "\"server\": \"127.0.0.1\", $USER, \"port_bindings\": [{ \"port_range\": \"20824-20822\" }]"
rejected "bad traffic pattern" "$T, $USER, \"traffic_pattern\": \"not base64!\""
kill $NODE 2>/dev/null
rm -f par*.out
echo "passed $pass, failed $fail"
