#!/bin/bash
# interop: VLESS encryption together with the Vision flow, against Xray. HTTPS through the tunnel
# is what makes Vision switch to writing past the encryption, so both HTTP and HTTPS are fetched.
cd "$(dirname "$0")"
UUID=11111111-2222-3333-4444-555555555555
# wait until something listens on a port (a fixed pause was now and then too short for a first start)
wait_port() { for i in $(seq 1 80); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }
# a certificate for the local HTTPS server, made once
[ -f cert.pem ] || MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 3650 -subj "/CN=interop.test" 2>/dev/null
node server.mjs & NODE=$!
sleep 1
C="curl -s -m 20 --noproxy '' -k"
want=$(eval $C http://127.0.0.1:20813/ | sha256sum | cut -d' ' -f1)
wantbig=$(eval $C https://127.0.0.1:20814/?big | sha256sum | cut -d' ' -f1)
head -c 3000000 /dev/urandom > up.bin; upsum=$(sha256sum up.bin | cut -d' ' -f1)
pass=0; fail=0
case_() { # name decryption encryption
  cat > xray.json <<J
{ "log": {"loglevel": "warning"},
  "inbounds": [{ "listen": "127.0.0.1", "port": 20811, "protocol": "vless",
    "settings": { "clients": [{"id": "$UUID", "flow": "xtls-rprx-vision"}], "decryption": "$2" } }],
  "outbounds": [{ "protocol": "freedom", "settings": { "finalRules": [{ "action": "allow", "ip": ["127.0.0.1"] }] } }] }
J
  cat > sb.json <<J
{ "log": {"level": "warn"},
  "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": 20812 }],
  "outbounds": [{ "type": "vless", "tag": "out", "server": "127.0.0.1", "server_port": 20811, "uuid": "$UUID", "flow": "xtls-rprx-vision", "encryption": "$3" }],
  "route": { "final": "out" } }
J
  ./xray.exe run -c xray.json > xray.log 2>&1 & X=$!
  ./sing-box.exe run -c sb.json > sb.log 2>&1 & S=$!
  wait_port 20812; [ -z "$X" ] || wait_port 20811; sleep 0.3
  ok=1; P="-x socks5h://127.0.0.1:20812"
  for i in 1 2; do
    [ "$(eval $C $P http://127.0.0.1:20813/ | sha256sum | cut -d' ' -f1)" = "$want" ] || ok=0
    [ "$(eval $C $P https://127.0.0.1:20814/?big | sha256sum | cut -d' ' -f1)" = "$wantbig" ] || ok=0
  done
  [ "$(eval $C $P --data-binary @up.bin https://127.0.0.1:20814/)" = "3000000 $upsum" ] || ok=0
  kill $S $X 2>/dev/null; wait $S $X 2>/dev/null
  if [ $ok = 1 ]; then pass=$((pass+1)); echo "ok    $1"; else fail=$((fail+1)); echo "FAIL  $1"; sed 's/\x1b\[[0-9;]*m//g' sb.log | tail -3 | cut -c1-200; tail -3 xray.log | cut -c1-200; fi
}
keys=$(./xray.exe vlessenc 2>&1)
xd=$(echo "$keys" | grep '"decryption"' | sed -n 1p | sed 's/.*: "\(.*\)"/\1/'); xe=$(echo "$keys" | grep '"encryption"' | sed -n 1p | sed 's/.*: "\(.*\)"/\1/')
md=$(echo "$keys" | grep '"decryption"' | sed -n 2p | sed 's/.*: "\(.*\)"/\1/'); me=$(echo "$keys" | grep '"encryption"' | sed -n 2p | sed 's/.*: "\(.*\)"/\1/')
for auth in x25519 mlkem768; do
  [ $auth = x25519 ] && { d=$xd; e=$xe; } || { d=$md; e=$me; }
  for mode in native xorpub random; do
    dd=${d/.native./.$mode.}; ee=${e/.native./.$mode.}
    case_ "vision $auth $mode 0rtt" "$dd" "$ee"
    case_ "vision $auth $mode 1rtt" "$dd" "${ee/.0rtt./.1rtt.}"
  done
done
# control: the same client against a server that expects no flow must not get through
cat > xray.json <<J
{ "log": {"loglevel": "warning"}, "inbounds": [{ "listen": "127.0.0.1", "port": 20811, "protocol": "vless", "settings": { "clients": [{"id": "$UUID"}], "decryption": "$xd" } }],
  "outbounds": [{ "protocol": "freedom", "settings": { "finalRules": [{ "action": "allow", "ip": ["127.0.0.1"] }] } }] }
J
cat > sb.json <<J
{ "log": {"level": "warn"}, "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": 20812 }],
  "outbounds": [{ "type": "vless", "tag": "out", "server": "127.0.0.1", "server_port": 20811, "uuid": "$UUID", "flow": "xtls-rprx-vision", "encryption": "$xe" }], "route": { "final": "out" } }
J
./xray.exe run -c xray.json > xray.log 2>&1 & X=$!; ./sing-box.exe run -c sb.json > sb.log 2>&1 & S=$!; wait_port 20812; wait_port 20811; sleep 0.3
n=$(eval $C -m 6 -x socks5h://127.0.0.1:20812 http://127.0.0.1:20813/ | wc -c)
echo "control, server without the flow: $n bytes (0 expected)"
kill $S $X $NODE 2>/dev/null; wait $S $X 2>/dev/null
echo "passed $pass, failed $fail"
