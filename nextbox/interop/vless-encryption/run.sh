#!/bin/bash
# interop: NextBox-core's sing-box (VLESS outbound with encryption) against Xray's VLESS inbound, on the loopback
cd "$(dirname "$0")"
UUID=11111111-2222-3333-4444-555555555555
# wait until something listens on a port (a fixed pause was now and then too short for a first start)
wait_port() { for i in $(seq 1 80); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }
[ -f cert.pem ] || MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 3650 -subj "/CN=interop.test" 2>/dev/null
node server.mjs & NODE=$!
sleep 1
want=$(curl -s http://127.0.0.1:20813/ | sha256sum | cut -d' ' -f1)
head -c 500000 /dev/urandom > up.bin; upsum=$(sha256sum up.bin | cut -d' ' -f1)
pass=0; fail=0
case_() { # name decryption encryption
  cat > xray.json <<J
{ "log": {"loglevel": "warning"},
  "inbounds": [{ "listen": "127.0.0.1", "port": 20811, "protocol": "vless",
    "settings": { "clients": [{"id": "$UUID"}], "decryption": "$2" } }],
  "outbounds": [{ "protocol": "freedom", "settings": { "finalRules": [{ "action": "allow", "ip": ["127.0.0.1"] }] } }] }
J
  cat > sb.json <<J
{ "log": {"level": "warn"},
  "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": 20812 }],
  "outbounds": [{ "type": "vless", "tag": "out", "server": "127.0.0.1", "server_port": 20811, "uuid": "$UUID", "encryption": "$3" }],
  "route": { "final": "out" } }
J
  ./xray.exe run -c xray.json > xray.log 2>&1 & X=$!
  ./sing-box.exe run -c sb.json > sb.log 2>&1 & S=$!
  wait_port 20812; [ -z "$X" ] || wait_port 20811; sleep 0.3
  ok=1
  for i in 1 2 3; do
    got=$(curl -s -m 10 --noproxy '' -x socks5h://127.0.0.1:20812 http://127.0.0.1:20813/ | sha256sum | cut -d' ' -f1)
    [ "$got" = "$want" ] || ok=0
  done
  up=$(curl -s -m 10 --noproxy '' -x socks5h://127.0.0.1:20812 --data-binary @up.bin http://127.0.0.1:20813/)
  [ "$up" = "500000 $upsum" ] || ok=0
  kill $S $X 2>/dev/null; wait $S $X 2>/dev/null
  if [ $ok = 1 ]; then pass=$((pass+1)); echo "ok    $1"; else fail=$((fail+1)); echo "FAIL  $1"; tail -3 sb.log | cut -c1-200; tail -3 xray.log | cut -c1-200; fi
}
keys=$(./xray.exe vlessenc 2>&1)
xd=$(echo "$keys" | grep '"decryption"' | sed -n 1p | sed 's/.*: "\(.*\)"/\1/'); xe=$(echo "$keys" | grep '"encryption"' | sed -n 1p | sed 's/.*: "\(.*\)"/\1/')
md=$(echo "$keys" | grep '"decryption"' | sed -n 2p | sed 's/.*: "\(.*\)"/\1/'); me=$(echo "$keys" | grep '"encryption"' | sed -n 2p | sed 's/.*: "\(.*\)"/\1/')
PAD="100-111-1111.75-0-111.50-0-3333"
for auth in x25519 mlkem768; do
  [ $auth = x25519 ] && { d=$xd; e=$xe; } || { d=$md; e=$me; }
  for mode in native xorpub random; do
    dd=${d/.native./.$mode.}; ee=${e/.native./.$mode.}
    case_ "$auth $mode 0rtt" "$dd" "$ee"
    case_ "$auth $mode 1rtt" "$dd" "${ee/.0rtt./.1rtt.}"
  done
  case_ "$auth native 0rtt padding" "${d/.600s./.600s.$PAD.}" "${e/.0rtt./.0rtt.$PAD.}"
done
# what must be refused
cat > sb.json <<J
{ "outbounds": [{ "type": "vless", "tag": "out", "server": "127.0.0.1", "server_port": 20811, "uuid": "$UUID", "encryption": "$xe", "flow": "xtls-rprx-vision" }] }
J
./sing-box.exe check -c sb.json 2>&1 | tail -1 | cut -c1-160
kill $NODE 2>/dev/null
echo "passed $pass, failed $fail"
