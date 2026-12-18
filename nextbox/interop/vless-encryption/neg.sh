#!/bin/bash
cd "$(dirname "$0")"
UUID=11111111-2222-3333-4444-555555555555
# wait until something listens on a port (a fixed pause was now and then too short for a first start)
wait_port() { for i in $(seq 1 80); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }
k1=$(./xray.exe vlessenc 2>&1); k2=$(./xray.exe vlessenc 2>&1)
d=$(echo "$k1" | grep '"decryption"' | sed -n 1p | sed 's/.*: "\(.*\)"/\1/')
good=$(echo "$k1" | grep '"encryption"' | sed -n 1p | sed 's/.*: "\(.*\)"/\1/')
bad=$(echo "$k2" | grep '"encryption"' | sed -n 1p | sed 's/.*: "\(.*\)"/\1/')
[ -f cert.pem ] || MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 3650 -subj "/CN=interop.test" 2>/dev/null
node server.mjs & NODE=$!
sleep 1
try() { # name encryption-json-fragment xray-on
  cat > xray.json <<J
{ "log": {"loglevel": "warning"}, "inbounds": [{ "listen": "127.0.0.1", "port": 20811, "protocol": "vless", "settings": { "clients": [{"id": "$UUID"}], "decryption": "$d" } }], "outbounds": [{ "protocol": "freedom", "settings": { "finalRules": [{ "action": "allow", "ip": ["127.0.0.1"] }] } }] }
J
  cat > sb.json <<J
{ "log": {"level": "warn"}, "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": 20812 }], "outbounds": [{ "type": "vless", "tag": "out", "server": "127.0.0.1", "server_port": 20811, "uuid": "$UUID"$2 }], "route": { "final": "out" } }
J
  X=""; [ "$3" = 1 ] && { ./xray.exe run -c xray.json > xray.log 2>&1 & X=$!; }
  ./sing-box.exe run -c sb.json > sb.log 2>&1 & S=$!
  wait_port 20812; [ -z "$X" ] || wait_port 20811; sleep 0.3
  n=$(curl -s -m 6 --noproxy '' -x socks5h://127.0.0.1:20812 http://127.0.0.1:20813/ | wc -c)
  echo "$1: $n bytes"
  kill $S $X 2>/dev/null; wait $S $X 2>/dev/null
}
try "right key, Xray running      (307200 expected)" ", \"encryption\": \"$good\"" 1
try "wrong key, Xray running      (0 expected)     " ", \"encryption\": \"$bad\"" 1
try "no encryption, Xray running  (0 expected)     " "" 1
try "right key, Xray not running  (0 expected)     " ", \"encryption\": \"$good\"" 0
kill $NODE 2>/dev/null
