package option

// NextBox-core: options of the mieru outbound. sing-box has no such outbound.

type MieruOutboundOptions struct {
	DialerOptions
	ServerOptions
	// Transport is what the server's port speaks: "tcp" (the default) or
	// "udp".
	Transport string `json:"transport,omitempty"`
	// PortBindings names the server's ports when there is more than
	// server_port with one transport: single ports or ranges, each with its
	// transport. When it is set, server_port and transport are not used; a
	// connection to the server goes to one of the ports picked at random.
	PortBindings []MieruPortBinding `json:"port_bindings,omitempty"`
	Username     string             `json:"username,omitempty"`
	Password     string             `json:"password,omitempty"`
	// Multiplexing is how many connections share one connection to the
	// server: "off", "low" (the default), "middle" or "high".
	Multiplexing string `json:"multiplexing,omitempty"`
	// HandshakeMode is "standard" (the default: the server's answer is
	// awaited when a connection is opened) or "no_wait" (the request goes
	// with the first data, which saves a round trip).
	HandshakeMode string `json:"handshake_mode,omitempty"`
	// MTU of the UDP transport, 1280 to 1500 (1400 by default).
	MTU int `json:"mtu,omitempty"`
	// TrafficPattern is mieru's traffic pattern as its share links carry it
	// (base64 of the encoded message).
	TrafficPattern string `json:"traffic_pattern,omitempty"`
}

type MieruPortBinding struct {
	Port      uint16 `json:"port,omitempty"`
	PortRange string `json:"port_range,omitempty"`
	Transport string `json:"transport,omitempty"`
}
