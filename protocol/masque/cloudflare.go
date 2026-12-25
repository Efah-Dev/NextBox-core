package masque

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/sagernet/sing-box/option"
	transportHTTP "github.com/sagernet/sing-box/transport/http"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	aTLS "github.com/sagernet/sing/common/tls"
)

// Cloudflare WARP over MASQUE (NextBox-core).
//
// WARP's MASQUE is CONNECT-IP with a few things of its own, known from the
// open clients written against it (usque, and mihomo after it):
//
//   - the device is told apart by a client certificate: any certificate, signed by itself,
//     made with the key that was enrolled when the device was registered;
//   - the endpoint's certificate is, on some of Cloudflare's servers, not one a browser would
//     take: it is signed by a root of Cloudflare's own and carries the key the registration
//     named. Other servers at the same address show an ordinary certificate for
//     *.cloudflareclient.com (seen from December 2026 on, about every other handshake). So the
//     endpoint is taken for the registration's key, or else for a certificate that is good
//     for the server name in the usual way;
//   - the request is for "cf-connect-ip" at cloudflareaccess.com, and over HTTP/3 the server
//     takes it without having announced Extended CONNECT;
//   - over HTTP/2 it is an ordinary CONNECT with the protocol in a header of its own, and
//     the packets travel in capsules without a context ID;
//   - the addresses are the ones of the registration; none are asked for.
//
// With "cloudflare" set, whatever the configuration leaves out is filled in
// accordingly; what it does say is kept.

const (
	cloudflareServerName = "consumer-masque.cloudflareclient.com"
	cloudflareAuthority  = "cloudflareaccess.com"
	cloudflareProtocol   = "cf-connect-ip"
	// SETTINGS_H3_DATAGRAM of draft-ietf-masque-h3-datagram-00, which Cloudflare's own
	// client still sends next to the final one
	settingsH3DatagramDraft00 = 0x276
	// with the empty connection IDs a QUIC client uses by default, the endpoints now
	// and then end the connection with PROTOCOL_VIOLATION
	cloudflareConnectionIDLength = 20
)

type cloudflareProfile struct {
	privateKey *ecdsa.PrivateKey
	http3      bool
	// endpointKey is the SHA-256 of the endpoint's public key, nil when the
	// configuration says itself how the server is to be verified
	endpointKey []byte
}

func decodeKeyMaterial(content string, what string) ([]byte, error) {
	content = strings.TrimSpace(content)
	if content == "" {
		return nil, E.New("cloudflare: missing ", what)
	}
	if strings.HasPrefix(content, "-----BEGIN") {
		block, _ := pem.Decode([]byte(content))
		if block == nil {
			return nil, E.New("cloudflare: invalid PEM in ", what)
		}
		return block.Bytes, nil
	}
	der, err := base64.StdEncoding.DecodeString(content)
	if err != nil {
		der, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(content, "="))
	}
	if err != nil {
		return nil, E.Cause(err, "cloudflare: decode ", what)
	}
	return der, nil
}

// applyCloudflare fills in what a WARP endpoint needs and returns what the
// connection has to be made with.
func applyCloudflare(options *option.MASQUEClientEndpointOptions) (*cloudflareProfile, error) {
	privateDER, err := decodeKeyMaterial(options.Cloudflare.PrivateKey, "private_key")
	if err != nil {
		return nil, err
	}
	privateKey, err := x509.ParseECPrivateKey(privateDER)
	if err != nil {
		anyKey, pkcs8Err := x509.ParsePKCS8PrivateKey(privateDER)
		if pkcs8Err != nil {
			return nil, E.Cause(err, "cloudflare: parse private_key")
		}
		var isECDSA bool
		privateKey, isECDSA = anyKey.(*ecdsa.PrivateKey)
		if !isECDSA {
			return nil, E.New("cloudflare: private_key is not an ECDSA key")
		}
	}
	if privateKey.Curve != elliptic.P256() {
		return nil, E.New("cloudflare: private_key is not a P-256 key")
	}
	publicDER, err := decodeKeyMaterial(options.Cloudflare.PublicKey, "public_key")
	if err != nil {
		return nil, err
	}
	publicKey, err := x509.ParsePKIXPublicKey(publicDER)
	if err != nil {
		return nil, E.Cause(err, "cloudflare: parse public_key")
	}
	// the hash is taken of the key as Go writes it, which is how the pin is compared
	publicDER, err = x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, E.Cause(err, "cloudflare: public_key")
	}
	if len(options.Address) == 0 {
		return nil, E.New("cloudflare: address is required: the addresses the registration gave")
	}

	if options.Version == 0 {
		options.Version = 3
	}
	profile := &cloudflareProfile{privateKey: privateKey, http3: options.Version == 3}
	if profile.http3 {
		// the HTTP/2 form is another request, and Cloudflare serves it at another address
		options.DisableVersionFallback = true
	}

	tlsOptions := options.TLS
	if tlsOptions == nil {
		tlsOptions = &option.OutboundTLSOptions{}
		options.TLS = tlsOptions
	}
	tlsOptions.Enabled = true
	if tlsOptions.ServerName == "" && !tlsOptions.DisableSNI {
		tlsOptions.ServerName = cloudflareServerName
	}
	if !tlsOptions.Insecure && len(tlsOptions.CertificateSHA256) == 0 && len(tlsOptions.CertificatePublicKeySHA256) == 0 &&
		len(tlsOptions.Certificate) == 0 && tlsOptions.CertificatePath == "" {
		pin := sha256.Sum256(publicDER)
		profile.endpointKey = pin[:]
	}
	if len(tlsOptions.ALPN) == 0 && !profile.http3 {
		tlsOptions.ALPN = []string{"h2"}
	}

	if options.Protocol == "" {
		options.Protocol = cloudflareProtocol
	}
	if options.Path == "" {
		options.Path = "/"
	}
	setHeader := func(name string, value string) {
		for existing := range options.Headers {
			if http.CanonicalHeaderKey(existing) == http.CanonicalHeaderKey(name) {
				return
			}
		}
		if options.Headers == nil {
			options.Headers = make(badoption.HTTPHeader)
		}
		options.Headers[name] = []string{value}
	}
	setHeader("Host", cloudflareAuthority)
	if !profile.http3 {
		if options.HTTP2ConnectMode == "" {
			options.HTTP2ConnectMode = "plain"
		}
		// (sing-box 1.15.0-beta.5 renamed capsule_include_context_id to
		// disable_capsule_context_id and turned its meaning round)
		options.DisableCapsuleContextID = true
		setHeader("Cf-Connect-Proto", options.Protocol)
		setHeader("Pq-Enabled", "false")
	}
	return profile, nil
}

// clientOptions adds what the HTTP client has to do differently. Nothing
// without a profile.
func (p *cloudflareProfile) clientOptions(options transportHTTP.ClientOptions) transportHTTP.ClientOptions {
	if p == nil {
		return options
	}
	options.TLSSetup = func(config aTLS.Config) error {
		stdConfig, err := config.STDConfig()
		if err != nil {
			return E.Cause(err, "cloudflare: the device certificate needs the Go TLS engine")
		}
		stdConfig.GetClientCertificate = p.clientCertificate
		if p.endpointKey != nil {
			roots, timeFunc := stdConfig.RootCAs, stdConfig.Time
			stdConfig.InsecureSkipVerify = true
			stdConfig.VerifyConnection = func(state tls.ConnectionState) error {
				return p.verifyEndpoint(state, roots, timeFunc)
			}
		}
		return nil
	}
	if p.http3 {
		options.HTTP3LaxExtendedConnect = true
		options.HTTP3AdditionalSettings = map[uint64]uint64{settingsH3DatagramDraft00: 1}
		options.QUICConnectionIDLength = cloudflareConnectionIDLength
	}
	return options
}

// At Cloudflare's addresses a good part of the connections (four in ten,
// December 2026) reach servers that show an ordinary certificate and answer
// the request with "400 Bad Request": they do not serve MASQUE. The next
// connection may well reach one that does, so after a failure the connection
// is dropped (asking again on the same one reaches the same server), a new
// one is tried soon, and what waits for the tunnel waits through a few such
// attempts.
func (p *cloudflareProfile) reconnectBackoff() time.Duration {
	if p == nil {
		return 0
	}
	return 100 * time.Millisecond
}

func (p *cloudflareProfile) retryWindow() time.Duration {
	if p == nil {
		return 0
	}
	return 6 * time.Second
}

// verifyEndpoint takes the endpoint for the key the registration named, or
// for a certificate that is good for the server name as any server's must be.
func (p *cloudflareProfile) verifyEndpoint(state tls.ConnectionState, roots *x509.CertPool, timeFunc func() time.Time) error {
	if len(state.PeerCertificates) == 0 {
		return E.New("cloudflare: missing peer certificate")
	}
	leaf := state.PeerCertificates[0]
	publicDER, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err == nil {
		if shown := sha256.Sum256(publicDER); bytes.Equal(shown[:], p.endpointKey) {
			return nil
		}
	}
	if state.ServerName == "" {
		return E.New("cloudflare: the endpoint does not show the key of the registration")
	}
	options := x509.VerifyOptions{Roots: roots, DNSName: state.ServerName, Intermediates: x509.NewCertPool()}
	if timeFunc != nil {
		options.CurrentTime = timeFunc()
	}
	for _, intermediate := range state.PeerCertificates[1:] {
		options.Intermediates.AddCert(intermediate)
	}
	_, err = leaf.Verify(options)
	if err != nil {
		return E.Cause(err, "cloudflare: the endpoint shows neither the key of the registration nor a certificate for ", state.ServerName)
	}
	return nil
}

// clientCertificate makes the certificate the device shows: its key, signed
// by itself, good for a day. A new one for each handshake, so that it is
// never out of date however long the endpoint runs.
func (p *cloudflareProfile) clientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(0),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &p.privateKey.PublicKey, p.privateKey)
	if err != nil {
		return nil, E.Cause(err, "cloudflare: make the device certificate")
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: p.privateKey}, nil
}
