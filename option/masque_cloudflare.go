package option

// MASQUECloudflareOptions makes a MASQUE client endpoint speak to Cloudflare
// WARP (NextBox-core). The device is known to Cloudflare by a key, enrolled
// when it was registered; the endpoint is known by its own.
type MASQUECloudflareOptions struct {
	// PrivateKey is the device's ECDSA P-256 key: the SEC 1 or PKCS #8 DER
	// in Base64, or PEM.
	PrivateKey string `json:"private_key"`
	// PublicKey is the key of Cloudflare's endpoint, as the registration
	// gives it: the PKIX DER in Base64, or PEM.
	PublicKey string `json:"public_key"`
}
