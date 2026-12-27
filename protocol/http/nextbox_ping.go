package http

import (
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// NextBox-core: over TLS every connection through this proxy is a stream of
// one shared HTTP/2 connection. When that connection dies without a word (a
// mobile network, a NAT that forgot it) every stream on it hangs until the
// system gives the connection up, which takes minutes. A ping finds out in
// seconds, so it is on unless the configuration sets its own.
const (
	DefaultKeepAlivePeriod = 15 * time.Second
	DefaultPingTimeout     = 10 * time.Second
)

// withDefaultPing fills in the ping of the shared HTTP/2 connection:
// keep_alive_period unset means DefaultKeepAlivePeriod (and idle_timeout,
// the wait for the answer, DefaultPingTimeout when unset); a negative
// keep_alive_period turns the ping off.
func withDefaultPing(options option.HTTP2Options) option.HTTP2Options {
	switch {
	case options.KeepAlivePeriod < 0:
		options.KeepAlivePeriod = 0
	case options.KeepAlivePeriod == 0:
		options.KeepAlivePeriod = badoption.Duration(DefaultKeepAlivePeriod)
		if options.IdleTimeout <= 0 {
			options.IdleTimeout = badoption.Duration(DefaultPingTimeout)
		}
	}
	return options
}
