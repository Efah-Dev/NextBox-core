package option

// AmneziaWGOptions make a WireGuard endpoint speak AmneziaWG (NextBox-core,
// see transport/amneziawg). The names are AmneziaWG's own.
type AmneziaWGOptions struct {
	// Jc packets of Jmin to Jmax random bytes go out before every handshake.
	JunkPacketCount   int `json:"jc,omitempty"`
	JunkPacketMinSize int `json:"jmin,omitempty"`
	JunkPacketMaxSize int `json:"jmax,omitempty"`
	// Random bytes in front of a handshake initiation, a handshake response,
	// a cookie reply and a transport packet.
	InitiationPadding int `json:"s1,omitempty"`
	ResponsePadding   int `json:"s2,omitempty"`
	CookiePadding     int `json:"s3,omitempty"`
	TransportPadding  int `json:"s4,omitempty"`
	// The numbers that stand for the four message types, as text: one number
	// ("1234") or a range ("100-200"). Left out: WireGuard's own.
	InitiationHeader string `json:"h1,omitempty"`
	ResponseHeader   string `json:"h2,omitempty"`
	CookieHeader     string `json:"h3,omitempty"`
	TransportHeader  string `json:"h4,omitempty"`
	// Signature packets sent before the junk, as rows of tags ("<b 0x…><r 16>").
	SignaturePacket1 string `json:"i1,omitempty"`
	SignaturePacket2 string `json:"i2,omitempty"`
	SignaturePacket3 string `json:"i3,omitempty"`
	SignaturePacket4 string `json:"i4,omitempty"`
	SignaturePacket5 string `json:"i5,omitempty"`
	// AmneziaWG 3. The key that encrypts the header of every message: 32
	// bytes in hexadecimal or in base64; s1-s4 must be 12 at least with it.
	HeaderProtectionKey string `json:"header_protection_key,omitempty"`
	// Random bytes behind the handshake's messages (and taken off those that
	// arrive), zeros inside the transport packets up to a random length.
	RandomTrailers bool `json:"random_trailers,omitempty"`
	// Zeros inside every transport packet, as text: one number ("40") or a
	// range ("0-120").
	ContentPaddingAddition string `json:"content_padding_addition,omitempty"`
	// For a relay on the way: the path (up to 64 bytes in hexadecimal) goes
	// at the end of every handshake initiation, encrypted with the key (32
	// bytes in hexadecimal or in base64).
	RelayKey  string `json:"relay_key,omitempty"`
	RelayPath string `json:"relay_path,omitempty"`
}
