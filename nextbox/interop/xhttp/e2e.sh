#!/bin/bash
# NextBox end to end: an Xray XHTTP server per security, the share link of it given to NextBox's own importer and
# config builder (internal/config TestXHTTPEndToEnd), and a page fetched through the core that runs the result.
# usage: bash e2e.sh <path of the NextBox repository>
#
# The page is asked for by a name that only the Xray side knows (its DNS hosts): NextBox sends private addresses
# straight out, so asking for 127.0.0.1 would never use the node. The last case has a wrong path and must fail,
# which shows that the others went through the node.
cd "$(dirname "$0")"
REPO="$1"
UUID=11111111-2222-3333-4444-555555555555
wait_port() { for i in $(seq 1 80); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }
[ -f cert.pem ] || MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 3650 -subj "/CN=interop.test" 2>/dev/null
node server.mjs & NODE=$!
wait_port 20813
sum=$(curl -s --noproxy '*' "http://127.0.0.1:20813/?big" | sha256sum | cut -d' ' -f1)
keys=$(./xray.exe x25519 2>&1)
PRIV=$(echo "$keys" | sed -n 's/^PrivateKey: *//p'); PUB=$(echo "$keys" | sed -n 's/^Password[^:]*: *//p')
pass=0; fail=0
run() { # what must happen (ok / FAIL), name, the server's security, the links
  cat > xs.json <<J
{ "log": {"loglevel": "warning"},
  "dns": { "hosts": { "page.interop.test": "127.0.0.1" } },
  "inbounds": [{ "listen": "127.0.0.1", "port": 20811, "protocol": "vless", "settings": { "clients": [{"id": "$UUID"}], "decryption": "none" },
    "streamSettings": { "network": "xhttp", "xhttpSettings": { "path": "/xh" }, $3 } }],
  "outbounds": [{ "protocol": "freedom", "settings": { "domainStrategy": "UseIP", "finalRules": [{ "action": "allow", "ip": ["127.0.0.1"] }] } }] }
J
  ./xray.exe run -c xs.json > xs.log 2>&1 & X=$!
  sleep 1.5
  out=$(cd "$REPO" && NEXTBOX_E2E_LINKS="$4" NEXTBOX_E2E_URL="http://page.interop.test:20813/?big" NEXTBOX_E2E_SHA256="$sum" go test ./internal/config/ -run TestXHTTPEndToEnd -count=1 -v 2>&1)
  kill $X 2>/dev/null; wait $X 2>/dev/null
  got=$(echo "$out" | grep -E "^(ok|FAIL)\s" | cut -c1-4 | tr -d ' \t')
  if [ "$got" = "$1" ]; then pass=$((pass+1)); echo "as expected ($1): $2"; echo "$out" | grep -E "^\s+--- " | cut -c1-120
  else fail=$((fail+1)); echo "UNEXPECTED ($got, wanted $1): $2"; echo "$out" | tail -25 | cut -c1-240; fi
}
CERT='"certificates": [{ "certificateFile": "cert.pem", "keyFile": "key.pem" }]'
TLS="\"security\": \"tls\", \"tlsSettings\": { \"alpn\": [\"h2\", \"http/1.1\"], $CERT }"
L="vless://$UUID@127.0.0.1:20811"
run ok plain '"security": "none"' "$L?security=none&type=xhttp&path=%2Fxh#plain-auto $L?security=none&type=xhttp&path=%2Fxh&mode=stream-up#plain-stream-up"
run ok tls "$TLS" "$L?security=tls&sni=interop.test&allowInsecure=1&fp=chrome&type=xhttp&path=%2Fxh#tls-auto $L?security=tls&sni=interop.test&allowInsecure=1&type=xhttp&path=%2Fxh&mode=stream-one&extra=%7B%22xmux%22%3A%7B%22maxConcurrency%22%3A%2216-32%22%7D%7D#tls-stream-one"
run ok h3 "\"security\": \"tls\", \"tlsSettings\": { \"alpn\": [\"h3\"], $CERT }" "$L?security=tls&sni=interop.test&allowInsecure=1&alpn=h3&fp=chrome&type=xhttp&path=%2Fxh#h3-auto"
run ok reality "\"security\": \"reality\", \"realitySettings\": { \"target\": \"127.0.0.1:20814\", \"serverNames\": [\"interop.test\"], \"privateKey\": \"$PRIV\", \"shortIds\": [\"0123abcd\"] }" "$L?security=reality&sni=interop.test&fp=chrome&pbk=$PUB&sid=0123abcd&type=xhttp&path=%2Fxh#reality-auto"
run FAIL "wrong path" "$TLS" "$L?security=tls&sni=interop.test&allowInsecure=1&type=xhttp&path=%2Fwrong#tls-wrong-path"
kill $NODE 2>/dev/null
echo "as expected $pass, unexpected $fail"
