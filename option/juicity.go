package option

// NextBox-core: options of the juicity outbound. sing-box has no such
// outbound.

type JuicityOutboundOptions struct {
	DialerOptions
	ServerOptions
	UUID     string `json:"uuid,omitempty"`
	Password string `json:"password,omitempty"`
	// CongestionControl is bbr by default, which the protocol asks for.
	CongestionControl string `json:"congestion_control,omitempty" enum:"cubic,new_reno,bbr"`
	// PinnedCertChainSHA256 is juicity's pin of the server's certificate
	// chain (base64 or hex, as in its share links). With it the chain is
	// compared to the pin and not checked in any other way.
	PinnedCertChainSHA256 string      `json:"pinned_certchain_sha256,omitempty"`
	Network               NetworkList `json:"network,omitempty"`
	OutboundTLSOptionsContainer
	QUICOptions
}
