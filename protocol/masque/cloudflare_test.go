//go:build with_quic

package masque

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

func warpKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, base64.StdEncoding.EncodeToString(der)
}

func warpPublic(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

type warpRequest struct {
	method, protocol, host, path string
	userAgent                    []string
	capsule                      string
}

// warpStandIn answers as a WARP endpoint does as far as the client can tell:
// HTTP/3 with a certificate nobody signed, only for the device whose key was
// enrolled, and packets sent back as they came.
func warpStandIn(t *testing.T, endpointKey *ecdsa.PrivateKey, enrolled *ecdsa.PublicKey) (netip.AddrPort, chan warpRequest) {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &endpointKey.PublicKey, endpointKey)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan warpRequest, 4)
	server := &http3.Server{
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: endpointKey}},
			NextProtos:   []string{"h3"},
			ClientAuth:   tls.RequireAnyClientCert,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				certificate, err := x509.ParseCertificate(rawCerts[0])
				if err != nil {
					return err
				}
				if now := time.Now(); now.Before(certificate.NotBefore) || now.After(certificate.NotAfter) {
					return errors.New("device certificate out of date")
				}
				if key, isECDSA := certificate.PublicKey.(*ecdsa.PublicKey); !isECDSA || !key.Equal(enrolled) {
					return errors.New("access denied")
				}
				return nil
			},
		},
		Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			seen <- warpRequest{request.Method, request.Proto, request.Host, request.URL.Path, request.Header["User-Agent"], request.Header.Get("Capsule-Protocol")}
			writer.WriteHeader(http.StatusOK)
			writer.(http.Flusher).Flush()
			stream := writer.(http3.HTTPStreamer).HTTPStream()
			for {
				datagram, err := stream.ReceiveDatagram(request.Context())
				if err != nil {
					return
				}
				if stream.SendDatagram(datagram) != nil {
					return
				}
			}
		}),
	}
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve(listener)
	t.Cleanup(func() {
		server.Close()
		listener.Close()
	})
	return listener.LocalAddr().(*net.UDPAddr).AddrPort(), seen
}

// warpTunnel opens the tunnel as the endpoint does, without the IP stack on top.
func warpTunnel(t *testing.T, ctx context.Context, options option.MASQUEClientEndpointOptions) (transportHTTP.DatagramStream, error) {
	t.Helper()
	var dialer N.Dialer = N.SystemDialer
	if proxy := os.Getenv("NEXTBOX_WARP_PROBE_SOCKS"); proxy != "" {
		dialer = socks.NewClient(N.SystemDialer, M.ParseSocksaddr(proxy), socks.Version5, "", "")
	}
	profile, err := applyCloudflare(&options)
	if err != nil {
		return nil, err
	}
	headers := options.Headers.Build()
	authority := headers.Get("Host")
	headers.Del("Host")
	client, err := transportHTTP.NewClientWithTLS(ctx, log.NewNOPFactory().NewLogger("test"), dialer, options.ServerOptions, common.PtrValueOrDefault(options.TLS), nil,
		profile.clientOptions(transportHTTP.ClientOptions{
			Authority:              authority,
			Headers:                headers,
			Version:                options.Version,
			DisableVersionFallback: options.DisableVersionFallback,
			HTTP3Options:           options.HTTP3Options,
		}))
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { client.Close() })
	request, err := transportHTTP.NewClientTunnelRequest(options.Protocol, options.Path, options.HTTP2ConnectMode)
	if err != nil {
		return nil, err
	}
	stream, err := client.OpenTunnel(ctx, request)
	if err != nil {
		return nil, err
	}
	return stream.(transportHTTP.DatagramStream), nil
}

func warpOptions(server netip.AddrPort, privateKey string, publicKey string) option.MASQUEClientEndpointOptions {
	return option.MASQUEClientEndpointOptions{
		ServerOptions: option.ServerOptions{Server: server.Addr().String(), ServerPort: server.Port()},
		Address:       []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		Cloudflare:    &option.MASQUECloudflareOptions{PrivateKey: privateKey, PublicKey: publicKey},
	}
}

func TestCloudflareTunnel(t *testing.T) {
	endpointKey, _ := warpKey(t)
	deviceKey, devicePrivate := warpKey(t)
	server, seen := warpStandIn(t, endpointKey, &deviceKey.PublicKey)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	stream, err := warpTunnel(t, ctx, warpOptions(server, devicePrivate, warpPublic(t, endpointKey)))
	if err != nil {
		t.Fatal(err)
	}
	request := <-seen
	if request.method != http.MethodConnect || request.protocol != "cf-connect-ip" || request.host != "cloudflareaccess.com" || request.path != "/" || request.capsule != "?1" {
		t.Errorf("request = %+v", request)
	}
	if len(request.userAgent) != 0 {
		t.Errorf("User-Agent sent: %q", request.userAgent)
	}
	packet := bytes.Repeat([]byte{0x45, 1, 2, 3}, 300)
	if err = stream.SendDatagram(packet); err != nil {
		t.Fatal(err)
	}
	back, err := stream.ReceiveDatagram(ctx)
	if err != nil || !bytes.Equal(back, packet) {
		t.Fatalf("packet back: %d bytes, %v", len(back), err)
	}
	stream.Close()

	// a device that was not enrolled
	_, otherPrivate := warpKey(t)
	if _, err = warpTunnel(t, ctx, warpOptions(server, otherPrivate, warpPublic(t, endpointKey))); err == nil {
		t.Error("a key that was not enrolled got a tunnel")
	}
	// an endpoint that is not the one the registration named
	strangerKey, _ := warpKey(t)
	_, err = warpTunnel(t, ctx, warpOptions(server, devicePrivate, warpPublic(t, strangerKey)))
	if err == nil || !strings.Contains(err.Error(), "neither the key of the registration") {
		t.Errorf("an endpoint with another key: %v", err)
	}
}

func TestCloudflareDefaults(t *testing.T) {
	endpointKey, _ := warpKey(t)
	deviceKey, devicePrivate := warpKey(t)
	server := netip.MustParseAddrPort("162.159.198.2:443")

	// HTTP/3: the request, the server name, the pin; no falling back to HTTP/2
	options := warpOptions(server, devicePrivate, warpPublic(t, endpointKey))
	profile, err := applyCloudflare(&options)
	if err != nil {
		t.Fatal(err)
	}
	if !profile.http3 || options.Version != 3 || !options.DisableVersionFallback || options.Protocol != "cf-connect-ip" || options.Path != "/" ||
		options.TLS.ServerName != "consumer-masque.cloudflareclient.com" || len(profile.endpointKey) != 32 || len(options.TLS.CertificatePublicKeySHA256) != 0 || options.TLS.Insecure ||
		options.HTTP2ConnectMode != "" || options.CapsuleIncludeContextID != nil || len(options.Headers) != 1 {
		t.Errorf("HTTP/3: %+v, TLS %+v", options, *options.TLS)
	}
	made := profile.clientOptions(transportHTTP.ClientOptions{})
	if !made.HTTP3LaxExtendedConnect || made.QUICConnectionIDLength != 20 || made.HTTP3AdditionalSettings[0x276] != 1 || made.TLSSetup == nil {
		t.Errorf("HTTP/3 client options: %+v", made)
	}

	// HTTP/2: an ordinary CONNECT, the protocol in a header, capsules without a context ID
	options = warpOptions(server, devicePrivate, warpPublic(t, endpointKey))
	options.Version = 2
	profile, err = applyCloudflare(&options)
	if err != nil {
		t.Fatal(err)
	}
	headers := options.Headers.Build()
	if profile.http3 || options.DisableVersionFallback || options.HTTP2ConnectMode != "plain" || options.CapsuleIncludeContextID == nil || *options.CapsuleIncludeContextID ||
		headers.Get("Cf-Connect-Proto") != "cf-connect-ip" || headers.Get("Pq-Enabled") != "false" || headers.Get("Host") != "cloudflareaccess.com" ||
		len(options.TLS.ALPN) != 1 || options.TLS.ALPN[0] != "h2" {
		t.Errorf("HTTP/2: %+v, TLS %+v", options, *options.TLS)
	}
	made = profile.clientOptions(transportHTTP.ClientOptions{})
	if made.HTTP3LaxExtendedConnect || made.QUICConnectionIDLength != 0 || made.TLSSetup == nil {
		t.Errorf("HTTP/2 client options: %+v", made)
	}

	// what the configuration says is kept
	options = warpOptions(server, devicePrivate, warpPublic(t, endpointKey))
	options.TLS = &option.OutboundTLSOptions{ServerName: "masque.example.com", Insecure: true}
	options.Protocol, options.Path = "connect-ip", "/ip"
	options.Headers = badoption.HTTPHeader{"host": {"other.example.com"}}
	if profile, err = applyCloudflare(&options); err != nil {
		t.Fatal(err)
	}
	if options.TLS.ServerName != "masque.example.com" || profile.endpointKey != nil || options.Protocol != "connect-ip" || options.Path != "/ip" ||
		len(options.Headers) != 1 || options.Headers.Build().Get("Host") != "other.example.com" {
		t.Errorf("own values: %+v, TLS %+v", options, *options.TLS)
	}

	// the keys in the forms they come in
	sec1, _ := x509.MarshalECPrivateKey(deviceKey)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(deviceKey)
	public, _ := x509.MarshalPKIXPublicKey(&endpointKey.PublicKey)
	for name, keys := range map[string][2]string{
		"PEM":             {string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})), string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public}))},
		"PKCS #8":         {base64.StdEncoding.EncodeToString(pkcs8), base64.StdEncoding.EncodeToString(public)},
		"without padding": {strings.TrimRight(devicePrivate, "="), strings.TrimRight(base64.StdEncoding.EncodeToString(public), "=")},
	} {
		options = warpOptions(server, keys[0], keys[1])
		if _, err = applyCloudflare(&options); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	rsaLike := base64.StdEncoding.EncodeToString([]byte("not a key"))
	for name, change := range map[string]func(*option.MASQUEClientEndpointOptions){
		"no private key":  func(o *option.MASQUEClientEndpointOptions) { o.Cloudflare.PrivateKey = "" },
		"bad private key": func(o *option.MASQUEClientEndpointOptions) { o.Cloudflare.PrivateKey = rsaLike },
		"bad public key":  func(o *option.MASQUEClientEndpointOptions) { o.Cloudflare.PublicKey = rsaLike },
		"no address":      func(o *option.MASQUEClientEndpointOptions) { o.Address = nil },
	} {
		options = warpOptions(server, devicePrivate, warpPublic(t, endpointKey))
		change(&options)
		if _, err = applyCloudflare(&options); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The endpoint is taken for the registration's key, or for a certificate that
// is good for the server name: Cloudflare's servers show one or the other.
func TestCloudflareVerifyEndpoint(t *testing.T) {
	endpointKey, _ := warpKey(t)
	endpointDER, _ := x509.MarshalPKIXPublicKey(&endpointKey.PublicKey)
	pin := sha256.Sum256(endpointDER)
	profile := &cloudflareProfile{endpointKey: pin[:]}
	now := time.Now()
	make := func(template *x509.Certificate, key *ecdsa.PrivateKey, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) *x509.Certificate {
		template.SerialNumber = big.NewInt(now.UnixNano())
		template.NotBefore, template.NotAfter = now.Add(-time.Hour), now.Add(time.Hour)
		if parent == nil {
			parent, parentKey = template, key
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		certificate, _ := x509.ParseCertificate(der)
		return certificate
	}
	rootKey, _ := warpKey(t)
	root := make(&x509.Certificate{Subject: pkix.Name{CommonName: "Test Root"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, rootKey, nil, nil)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	otherKey, _ := warpKey(t)
	const name = "consumer-masque.cloudflareclient.com"
	leaf := func(names ...string) *x509.Certificate {
		return make(&x509.Certificate{Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, otherKey, root, rootKey)
	}
	for what, c := range map[string]struct {
		certificate *x509.Certificate
		good        bool
	}{
		"the registration's key, signed by nobody known": {make(&x509.Certificate{Subject: pkix.Name{CommonName: "masque.cloudflareclient.com"}}, endpointKey, nil, nil), true},
		"another key, a certificate for the name":        {leaf("*.cloudflareclient.com", "cloudflareclient.com"), true},
		"another key, a certificate for another name":    {leaf("*.example.com"), false},
		"another key, signed by nobody known":            {make(&x509.Certificate{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}}, otherKey, nil, nil), false},
	} {
		err := profile.verifyEndpoint(tls.ConnectionState{ServerName: name, PeerCertificates: []*x509.Certificate{c.certificate}}, roots, time.Now)
		if (err == nil) != c.good {
			t.Errorf("%s: %v", what, err)
		}
	}
	if profile.verifyEndpoint(tls.ConnectionState{ServerName: name}, roots, time.Now) == nil {
		t.Error("no certificate: accepted")
	}
}

// The certificate is made for each handshake, so it is in date whenever asked for.
func TestCloudflareCertificate(t *testing.T) {
	deviceKey, _ := warpKey(t)
	profile := &cloudflareProfile{privateKey: deviceKey}
	made, err := profile.clientCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(made.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if !certificate.PublicKey.(*ecdsa.PublicKey).Equal(&deviceKey.PublicKey) || now.Before(certificate.NotBefore) || certificate.NotAfter.Sub(now) < 23*time.Hour {
		t.Errorf("certificate from %s to %s", certificate.NotBefore, certificate.NotAfter)
	}
	if err = certificate.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature); err != nil {
		t.Errorf("not signed by itself: %v", err)
	}
}

// Against Cloudflare itself, as far as that goes without a registered device
// (NEXTBOX_WARP_PROBE=1): the endpoint must be reached and show the key every
// registration names, and must turn away a key it has never seen.
// NEXTBOX_WARP_PROBE_PUBLIC_KEY is that key; NEXTBOX_WARP_PROBE_SERVER gives
// another endpoint, NEXTBOX_WARP_PROBE_VERSION the HTTP version (2 goes with
// the endpoint for HTTP/2), NEXTBOX_WARP_PROBE_SOCKS a SOCKS5 proxy to go
// through where the endpoints cannot be reached directly.
func TestCloudflareProbe(t *testing.T) {
	if os.Getenv("NEXTBOX_WARP_PROBE") == "" {
		t.Skip("NEXTBOX_WARP_PROBE not set")
	}
	server := "162.159.198.1:443"
	if s := os.Getenv("NEXTBOX_WARP_PROBE_SERVER"); s != "" {
		server = s
	}
	publicKey := os.Getenv("NEXTBOX_WARP_PROBE_PUBLIC_KEY")
	if publicKey == "" {
		t.Skip("NEXTBOX_WARP_PROBE_PUBLIC_KEY not set")
	}
	_, devicePrivate := warpKey(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	options := warpOptions(netip.MustParseAddrPort(server), devicePrivate, publicKey)
	if version, _ := strconv.Atoi(os.Getenv("NEXTBOX_WARP_PROBE_VERSION")); version != 0 {
		options.Version = version
	}
	_, err := warpTunnel(t, ctx, options)
	t.Logf("a key never enrolled: %v", err)
	if err == nil {
		t.Fatal("a key never enrolled got a tunnel")
	}
	// turned away for the key, after the endpoint's own certificate was found to carry the
	// expected key: the TLS alert "access denied" over HTTP/3, "unknown certificate" over HTTP/2
	if !strings.Contains(err.Error(), "access denied") && !strings.Contains(err.Error(), "unknown certificate") {
		t.Fatal("the endpoint was not reached, is not the one expected, or answered otherwise")
	}
}
