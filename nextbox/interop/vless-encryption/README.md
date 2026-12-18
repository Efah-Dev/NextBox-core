# VLESS encryption: interop with Xray-core

Checks NextBox-core's VLESS outbound with `encryption` against Xray-core's
VLESS inbound, on the loopback. Nothing here touches the system proxy.

Put next to the scripts:

- `sing-box.exe`: built from this repository
- `xray.exe`: built from Xray-core's source (`go build -o xray.exe ./main`)

Then:

    bash run.sh    # both key types × native / xorpub / random × 0-RTT / 1-RTT, and padding
    bash neg.sh    # a wrong key, no encryption and a stopped server must all give nothing
    bash run-vision.sh   # the same matrix with the Vision flow, HTTP and HTTPS through the tunnel

The scripts need bash, curl, node and openssl (for the local HTTPS server's certificate).

Two things that made an earlier version of these tests pass without testing
anything, and are handled in the scripts:

- curl skips the proxy for 127.0.0.1 when `NO_PROXY` lists it: `--noproxy ''`
- Xray's `freedom` outbound refuses loopback targets unless a `finalRules`
  entry allows them
