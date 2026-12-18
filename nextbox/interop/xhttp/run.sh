#!/bin/bash
# interop: NextBox-core's XHTTP transport (VLESS outbound) against Xray's XHTTP inbound, on the loopback
# usage: bash run.sh [filter]   only the cases whose name contains the filter
cd "$(dirname "$0")"
FILTER="$1"
UUID=11111111-2222-3333-4444-555555555555
wait_port() { for i in $(seq 1 80); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }
[ -f cert.pem ] || MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 3650 -subj "/CN=interop.test" 2>/dev/null
node server.mjs & NODE=$!
wait_port 20813; wait_port 20814
PX="--noproxy '' -x socks5h://127.0.0.1:20812"
fetch() { curl -s -m 30 --noproxy '' -x socks5h://127.0.0.1:20812 "$@"; }
want=$(curl -s --noproxy '*' http://127.0.0.1:20813/ | sha256sum | cut -d' ' -f1)
wantbig=$(curl -s --noproxy '*' "http://127.0.0.1:20813/?big" | sha256sum | cut -d' ' -f1)
head -c 500000 /dev/urandom > up.bin; upsum=$(sha256sum up.bin | cut -d' ' -f1)
head -c 3500000 /dev/urandom > upbig.bin; upbigsum=$(sha256sum upbig.bin | cut -d' ' -f1)
keys=$(./xray.exe x25519 2>&1)
PRIV=$(echo "$keys" | sed -n 's/^PrivateKey: *//p'); PUB=$(echo "$keys" | sed -n 's/^Password[^:]*: *//p')
pass=0; fail=0

# what each side puts around the transport
server_security() { case $1 in
  none)    echo '"security": "none"' ;;
  tls)     echo '"security": "tls", "tlsSettings": { "alpn": ["h2", "http/1.1"], "certificates": [{ "certificateFile": "cert.pem", "keyFile": "key.pem" }] }' ;;
  tls-h1)  echo '"security": "tls", "tlsSettings": { "alpn": ["http/1.1"], "certificates": [{ "certificateFile": "cert.pem", "keyFile": "key.pem" }] }' ;;
  tls-h3)  echo '"security": "tls", "tlsSettings": { "alpn": ["h3"], "certificates": [{ "certificateFile": "cert.pem", "keyFile": "key.pem" }] }' ;;
  reality) echo "\"security\": \"reality\", \"realitySettings\": { \"target\": \"127.0.0.1:20814\", \"serverNames\": [\"interop.test\"], \"privateKey\": \"$PRIV\", \"shortIds\": [\"0123abcd\"] }" ;;
esac; }
client_security() { case $1 in
  none)    echo '' ;;
  tls)     echo '"tls": { "enabled": true, "server_name": "interop.test", "insecure": true },' ;;
  tls-h1)  echo '"tls": { "enabled": true, "server_name": "interop.test", "insecure": true, "alpn": ["http/1.1"] },' ;;
  tls-h3)  echo '"tls": { "enabled": true, "server_name": "interop.test", "insecure": true, "alpn": ["h3"] },' ;;
  reality) echo "\"tls\": { \"enabled\": true, \"server_name\": \"interop.test\", \"utls\": { \"enabled\": true, \"fingerprint\": \"chrome\" }, \"reality\": { \"enabled\": true, \"public_key\": \"$PUB\", \"short_id\": \"0123abcd\" } }," ;;
esac; }

# start both sides: security, the server's xhttpSettings, the client's transport, more outbound fields
start() {
  cat > xray.json <<J
{ "log": {"loglevel": "warning"},
  "inbounds": [{ "listen": "127.0.0.1", "port": 20811, "protocol": "vless",
    "settings": { "clients": [{"id": "$UUID"}], "decryption": "${DEC:-none}" },
    "streamSettings": { "network": "xhttp", "xhttpSettings": $2, $(server_security $1) } }],
  "outbounds": [{ "protocol": "freedom", "settings": { "finalRules": [{ "action": "allow", "ip": ["127.0.0.1"] }] } }] }
J
  cat > sb.json <<J
{ "log": {"level": "warn"},
  "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": 20812 }],
  "outbounds": [{ "type": "vless", "tag": "out", "server": "127.0.0.1", "server_port": 20811, "uuid": "$UUID", $4
    $(client_security $1)
    "transport": $3 }],
  "route": { "final": "out" } }
J
  ./xray.exe run -c xray.json > xray.log 2>&1 & X=$!
  ./sing-box.exe run -c sb.json > sb.log 2>&1 & S=$!
  wait_port 20812
  # with HTTP/3 the server listens on UDP, which cannot be probed this way
  if [ "$1" = tls-h3 ]; then sleep 1; else wait_port 20811; fi
  sleep 0.3
}
stop() { kill $S $X 2>/dev/null; wait $S $X 2>/dev/null; }

# a case that must work: name, then as start
case_() {
  [ -n "$FILTER" ] && [[ "$1" != *"$FILTER"* ]] && return
  local name="$1"; shift
  start "$@"
  local ok=1 why=""
  for i in 1 2 3; do
    [ "$(fetch http://127.0.0.1:20813/ | sha256sum | cut -d' ' -f1)" = "$want" ] || { ok=0; why="$why get$i"; }
  done
  [ "$(fetch "http://127.0.0.1:20813/?big" | sha256sum | cut -d' ' -f1)" = "$wantbig" ] || { ok=0; why="$why big"; }
  [ "$(fetch --data-binary @up.bin http://127.0.0.1:20813/)" = "500000 $upsum" ] || { ok=0; why="$why post"; }
  [ "$(fetch --data-binary @upbig.bin http://127.0.0.1:20813/)" = "3500000 $upbigsum" ] || { ok=0; why="$why bigpost"; }
  # several connections at once, both directions
  for i in 1 2 3 4; do fetch "http://127.0.0.1:20813/?big" | sha256sum | cut -d' ' -f1 > par$i.out & done
  fetch --data-binary @upbig.bin http://127.0.0.1:20813/ > par5.out &
  wait $(jobs -p | grep -v -e "^$NODE$" -e "^$S$" -e "^$X$") 2>/dev/null
  for i in 1 2 3 4; do [ "$(cat par$i.out)" = "$wantbig" ] || { ok=0; why="$why par$i"; }; done
  [ "$(cat par5.out)" = "3500000 $upbigsum" ] || { ok=0; why="$why parpost"; }
  # HTTPS through the tunnel
  [ "$(fetch -k https://127.0.0.1:20814/ | sha256sum | cut -d' ' -f1)" = "$want" ] || { ok=0; why="$why https"; }
  stop
  if [ $ok = 1 ]; then pass=$((pass+1)); echo "ok    $name"
  else fail=$((fail+1)); echo "FAIL  $name :$why"; tail -4 sb.log | cut -c1-220; tail -4 xray.log | cut -c1-220; fi
}

# a case that must give nothing: name, then as start
refused() {
  [ -n "$FILTER" ] && [[ "$1" != *"$FILTER"* ]] && return
  local name="$1"; shift
  start "$@"
  local n=$(curl -s -m 6 --noproxy '' -x socks5h://127.0.0.1:20812 http://127.0.0.1:20813/ | wc -c)
  stop
  if [ "$n" = 0 ]; then pass=$((pass+1)); echo "ok    $name (nothing came through)"
  else fail=$((fail+1)); echo "FAIL  $name: $n bytes came through"; fi
}

SRV='{ "path": "/xh" }'
for sec in none tls tls-h1 tls-h3 reality; do
  for mode in auto packet-up stream-up stream-one; do
    case_ "$sec $mode" $sec "$SRV" "{ \"type\": \"xhttp\", \"path\": \"/xh\", \"mode\": \"$mode\" }"
  done
done
# the options
case_ "tls packet-up small posts" tls "$SRV" '{ "type": "xhttp", "path": "/xh", "mode": "packet-up", "sc_max_each_post_bytes": "20000-40000", "sc_min_posts_interval_ms": 5 }'
case_ "none packet-up small posts" none "$SRV" '{ "type": "xhttp", "path": "/xh", "mode": "packet-up", "sc_max_each_post_bytes": 30000, "sc_min_posts_interval_ms": "1-10" }'
case_ "tls packet-up padding" tls '{ "path": "/xh", "xPaddingBytes": "300-500" }' '{ "type": "xhttp", "path": "/xh", "mode": "packet-up", "x_padding_bytes": "300-500" }'
case_ "tls stream-up no grpc header" tls "$SRV" '{ "type": "xhttp", "path": "/xh", "mode": "stream-up", "no_grpc_header": true }'
case_ "tls host and query" tls '{ "path": "/deep/xh", "host": "cdn.interop.test" }' '{ "type": "xhttp", "path": "deep/xh?ed=2560", "host": "cdn.interop.test", "headers": { "X-Test": "1" } }'
case_ "tls own user agent" tls "$SRV" '{ "type": "xhttp", "path": "/xh", "headers": { "User-Agent": "interop/1.0" } }'
case_ "tls-h3 packet-up small posts" tls-h3 "$SRV" '{ "type": "xhttp", "path": "/xh", "mode": "packet-up", "sc_max_each_post_bytes": "20000-40000", "sc_min_posts_interval_ms": 5 }'
case_ "tls connection limits" tls "$SRV" '{ "type": "xhttp", "path": "/xh", "mode": "packet-up", "sc_max_each_post_bytes": 50000, "sc_min_posts_interval_ms": 2, "xmux": { "max_connections": 2, "h_max_request_times": "20-30" } }'
case_ "reality two at a time" reality "$SRV" '{ "type": "xhttp", "path": "/xh", "xmux": { "max_concurrency": 2, "c_max_reuse_times": 3 } }'
# with VLESS encryption on top
enc=$(./xray.exe vlessenc 2>&1)
DEC=$(echo "$enc" | grep '"decryption"' | sed -n 1p | sed 's/.*: "\(.*\)"/\1/'); ENC=$(echo "$enc" | grep '"encryption"' | sed -n 1p | sed 's/.*: "\(.*\)"/\1/')
case_ "tls packet-up with VLESS encryption" tls "$SRV" '{ "type": "xhttp", "path": "/xh", "mode": "packet-up" }' "\"encryption\": \"$ENC\","
case_ "reality stream-one with VLESS encryption" reality "$SRV" '{ "type": "xhttp", "path": "/xh" }' "\"encryption\": \"$ENC\","
DEC=
# what must not work
refused "wrong path" tls "$SRV" '{ "type": "xhttp", "path": "/other" }'
refused "wrong host" tls '{ "path": "/xh", "host": "cdn.interop.test" }' '{ "type": "xhttp", "path": "/xh", "host": "else.interop.test" }'
refused "server takes stream-one only" tls '{ "path": "/xh", "mode": "stream-one" }' '{ "type": "xhttp", "path": "/xh", "mode": "packet-up" }'
refused "padding too short for the server" tls '{ "path": "/xh", "xPaddingBytes": "300-500" }' '{ "type": "xhttp", "path": "/xh", "x_padding_bytes": 20 }'
refused "TLS connection to a plain server" none '{ "path": "/xh" }' '{ "type": "xhttp", "path": "/xh" }' '"tls": { "enabled": true, "server_name": "interop.test", "insecure": true },'
kill $NODE 2>/dev/null
rm -f par*.out
echo "passed $pass, failed $fail"
