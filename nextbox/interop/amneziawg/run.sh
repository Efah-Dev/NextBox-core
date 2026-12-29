#!/bin/bash
# interop: NextBox-core's WireGuard endpoint with `amnezia` against AmneziaWG's own Go implementation
# (amneziawg-go v3.1, built from source in server/), on the loopback.
# usage: bash run.sh [filter]   only the cases whose name contains the filter
# The core is taken from ./NextBoxCore.exe (or $CORE). The keys below are test keys made for this script.
cd "$(dirname "$0")"
FILTER="$1"
CORE="${CORE:-./NextBoxCore.exe}"
SERVER_PRIVATE_HEX=88f5e6c5d1606b0530ea59338c1149cf7a0e03ed63b26247d6865e9669bee570
SERVER_PUBLIC=jNPJVoKHxNhqyc1lPDVzUvU2uMdPFd7KuSf70d8MZ20=
CLIENT_PRIVATE=6El6NkrVc4jyM0LJWtK5fZR4fscIcng7MVje+b6dUnM=
CLIENT_PUBLIC_HEX=9f53df6956706ff82bc28d79878d6f453086715f744674dd97332384ce433853
wait_port() { for i in $(seq 1 80); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }
[ -f server.exe ] || (cd server && go build -o ../server.exe .) || exit 1
[ -f udpcheck.exe ] || go build -o udpcheck.exe udpcheck.go || exit 1
fetch() { curl -s -m 30 --noproxy '' -x socks5h://127.0.0.1:20842 "$@"; }
head -c 500000 /dev/urandom > up.bin; upsum=$(sha256sum up.bin | cut -d' ' -f1)
# what the server answers to "?big": 3 MiB of byte(i*7)
wantbig=$(node -e "const b=Buffer.alloc(3<<20);for(let i=0;i<b.length;i++)b[i]=(i*7)&255;process.stdout.write(require('crypto').createHash('sha256').update(b).digest('hex'))")
pass=0; fail=0

# the server, on UDP 20841: its AmneziaWG settings as uapi lines separated by ';' ("" for plain WireGuard)
server() {
  ./server.exe 20841 "private_key=$SERVER_PRIVATE_HEX;$1;public_key=$CLIENT_PUBLIC_HEX;allowed_ip=10.9.0.2/32" > server.log 2>&1 & M=$!
  for i in $(seq 1 80); do grep -q ready server.log 2>/dev/null && break; sleep 0.1; done
}
stop_server() { kill $M 2>/dev/null; wait $M 2>/dev/null; }
# the client's configuration: the endpoint's `amnezia` object ("" for none)
config() {
  local amnezia=""
  [ -n "$1" ] && amnezia="\"amnezia\": { $1 },"
  cat > sb.json <<J
{ "log": {"level": "debug"},
  "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": 20842 }],
  "endpoints": [{ "type": "wireguard", "tag": "wg", "address": ["10.9.0.2/32"], "mtu": 1408,
    "private_key": "$CLIENT_PRIVATE", $amnezia $LISTEN
    "peers": [{ "address": "127.0.0.1", "port": 20841, "public_key": "$SERVER_PUBLIC" }] }],
  "route": { "final": "wg" } }
J
}
client() {
  config "$1"
  "$CORE" run -c sb.json > sb.log 2>&1 & S=$!
  wait_port 20842; sleep 0.2
}
stop_client() { kill $S 2>/dev/null; wait $S 2>/dev/null; }

# a case that must work: name, the server's settings, the client's
case_() {
  [ -n "$FILTER" ] && [[ "$1" != *"$FILTER"* ]] && return
  server "$2"; client "$3"
  local ok=1 why=""
  for i in 1 2 3; do
    [ "$(fetch http://10.9.0.1/)" = "hello from inside the tunnel" ] || { ok=0; why="$why get$i"; }
  done
  [ "$(fetch "http://10.9.0.1/?big" | sha256sum | cut -d' ' -f1)" = "$wantbig" ] || { ok=0; why="$why big"; }
  [ "$(fetch --data-binary @up.bin http://10.9.0.1/)" = "500000 $upsum" ] || { ok=0; why="$why post"; }
  # several connections at once, both directions
  for i in 1 2 3 4 5 6; do fetch "http://10.9.0.1/?big" | sha256sum | cut -d' ' -f1 > par$i.out & done
  fetch --data-binary @up.bin http://10.9.0.1/ > par7.out &
  wait $(jobs -p | grep -v -e "^$S$" -e "^$M$") 2>/dev/null
  for i in 1 2 3 4 5 6; do [ "$(cat par$i.out)" = "$wantbig" ] || { ok=0; why="$why par$i"; }; done
  [ "$(cat par7.out)" = "500000 $upsum" ] || { ok=0; why="$why parpost"; }
  # UDP through the tunnel, packets up to what one tunnel packet carries
  u=$(./udpcheck.exe 127.0.0.1:20842 10.9.0.1:7 1300); [[ "$u" == ok* ]] || { ok=0; why="$why udp($u)"; }
  stop_client; stop_server
  if [ $ok = 1 ]; then pass=$((pass+1)); echo "ok    $1"
  else fail=$((fail+1)); echo "FAIL  $1 :$why"; grep -v "DEBUG\|TRACE" sb.log | tail -4 | cut -c1-220; tail -3 server.log | cut -c1-220; fi
}
# a case that must give nothing: the two sides do not agree
dead_() {
  [ -n "$FILTER" ] && [[ "$1" != *"$FILTER"* ]] && return
  server "$2"; client "$3"
  local got; got=$(curl -s -m 8 --noproxy '' -x socks5h://127.0.0.1:20842 http://10.9.0.1/)
  stop_client; stop_server
  if [ -z "$got" ]; then pass=$((pass+1)); echo "ok    $1 (nothing, as it must)"
  else fail=$((fail+1)); echo "FAIL  $1 : got an answer"; fi
}
# a configuration the core must turn down: name, the client's settings, a word of the message
refuse_() {
  [ -n "$FILTER" ] && [[ "$1" != *"$FILTER"* ]] && return
  LISTEN=""; [ -n "$4" ] && LISTEN='"listen_port": 20899,'
  config "$2"; LISTEN=""
  # (it ends by itself with the reason; one that is still running after a while has started)
  timeout 6 "$CORE" run -c sb.json > sb.log 2>&1
  if [ $? = 124 ]; then fail=$((fail+1)); echo "FAIL  $1 : the core started"
  elif grep -q "$3" sb.log; then pass=$((pass+1)); echo "ok    $1 (turned down)"
  else fail=$((fail+1)); echo "FAIL  $1 : $(tail -1 sb.log | cut -c1-200)"; fi
}

V1='jc=4;jmin=40;jmax=70;s1=15;s2=68;h1=1020325451;h2=3288052141;h3=1766607858;h4=2528465083'
C1='"jc": 4, "jmin": 40, "jmax": 70, "s1": 15, "s2": 68, "h1": "1020325451", "h2": "3288052141", "h3": "1766607858", "h4": "2528465083"'
V2='jc=3;jmin=10;jmax=50;s1=33;s2=77;s3=21;s4=9;h1=100000-200000;h2=300000-400000;h3=500000-600000;h4=700000-800000'
C2='"jc": 6, "jmin": 64, "jmax": 900, "s1": 33, "s2": 77, "s3": 21, "s4": 9, "h1": "100000-200000", "h2": "300000-400000", "h3": "500000-600000", "h4": "700000-800000", "i1": "<b 0x0d0a0d0a><r 32><t>", "i2": "<rc 12><rd 6>", "i5": "<r 600>"'

case_   "plain WireGuard"                          ""    ""
case_   "AmneziaWG 1: junk, s1 s2, h1-h4"          "$V1" "$C1"
case_   "AmneziaWG 2: s3 s4, ranges, i1 i2 i5"     "$V2" "$C2"
case_   "junk and signatures on the client only"   ""    '"jc": 8, "jmin": 1, "jmax": 1280, "i1": "<r 100>", "i3": "<b 0xdeadbeef><c>"'
case_   "numbers only"                             'h1=11;h2=22;h3=33;h4=44' '"h1": "11", "h2": "22", "h3": "33", "h4": "44"'
case_   "padding only, the same before all"        's1=40;s2=40;s3=40;s4=40' '"s1": 40, "s2": 40, "s3": 40, "s4": 40'
dead_   "another h1"                               "$V1" "${C1/1020325451/1020325452}"
dead_   "another h4"                               "$V1" "${C1/2528465083/2528465084}"
dead_   "another s1"                               "$V1" "${C1/\"s1\": 15/\"s1\": 16}"
dead_   "plain client, AmneziaWG server"           "$V1" ""
dead_   "AmneziaWG client, plain server"           ""    "$C1"
refuse_ "overlapping numbers"                      '"h1": "5-10", "h2": "10-20"' "overlap"
refuse_ "jmin above jmax"                          '"jc": 1, "jmin": 9, "jmax": 8' "jmin"
refuse_ "unknown tag"                              '"i1": "<x 1>"' "unknown tag"
refuse_ "a port to listen on"                      '"jc": 1, "jmin": 8, "jmax": 9' "listen_port" listen

rm -f par*.out up.bin sb.json
echo "passed $pass, failed $fail"
[ $fail = 0 ]
