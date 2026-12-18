package include

import (
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/protocol/juicity"
	"github.com/sagernet/sing-box/protocol/mieru"
	"github.com/sagernet/sing-box/protocol/trusttunnel"
)

// NextBox-core: the outbounds sing-box does not have.
func registerNextBoxOutbounds(registry *outbound.Registry) {
	mieru.RegisterOutbound(registry)
	juicity.RegisterOutbound(registry)
	trusttunnel.RegisterOutbound(registry)
}
