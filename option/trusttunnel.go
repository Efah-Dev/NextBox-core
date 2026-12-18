package option

// NextBox-core: options of the trusttunnel outbound. sing-box has no such
// outbound.

type TrustTunnelOutboundOptions struct {
	DialerOptions
	ServerOptions
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// UpstreamProtocol is what the session to the endpoint is, as
	// TrustTunnel's own configuration calls it: "http2" (the default) or
	// "http3".
	UpstreamProtocol string      `json:"upstream_protocol,omitempty" enum:"http2,http3"`
	Network          NetworkList `json:"network,omitempty"`
	OutboundTLSOptionsContainer
	QUICOptions
}
