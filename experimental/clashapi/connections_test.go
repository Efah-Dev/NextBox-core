package clashapi

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
)

type resetTestOutbound struct {
	kind    string
	tag     string
	updated int
}

func (o *resetTestOutbound) Type() string           { return o.kind }
func (o *resetTestOutbound) Tag() string            { return o.tag }
func (o *resetTestOutbound) Network() []string      { return nil }
func (o *resetTestOutbound) Dependencies() []string { return nil }
func (o *resetTestOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, nil
}

func (o *resetTestOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, nil
}
func (o *resetTestOutbound) InterfaceUpdated(context.Context) { o.updated++ }

// the rest of the managers is not used by a reset
type resetTestOutbounds struct {
	adapter.OutboundManager
	outbounds []adapter.Outbound
}

func (m resetTestOutbounds) Outbounds() []adapter.Outbound { return m.outbounds }

type resetTestEndpoints struct {
	adapter.EndpointManager
}

func (m resetTestEndpoints) Endpoints() []adapter.Endpoint { return nil }

// DELETE /connections?scope=proxy, with and without outbound=<tag>, on
// connections tracked the way the router hands them over.
func TestResetConnectionsOfOneOutbound(t *testing.T) {
	const named = "节点 1&a=b" // a tag that has to be escaped in a query
	for _, test := range []struct {
		query   string
		answer  string
		left    []string // the outbounds of the connections that stay
		updated []string // the outbounds that were told
	}{
		{"scope=proxy&outbound=node-a", `{"closed":2}`, []string{"direct", "node-b", named}, []string{"node-a"}},
		{"scope=proxy&outbound=" + "%E8%8A%82%E7%82%B9%201%26a%3Db", `{"closed":1}`, []string{"direct", "node-a", "node-a", "node-b"}, []string{named}},
		{"outbound=node-b&scope=proxy", `{"closed":1}`, []string{"direct", "node-a", "node-a", named}, []string{"node-b"}},
		// a group: the connections that went through it
		{"scope=proxy&outbound=auto", `{"closed":1}`, []string{"direct", "node-a", "node-b", named}, []string{"auto"}},
		{"scope=proxy&outbound=nowhere", `{"closed":0}`, []string{"direct", "node-a", "node-a", "node-b", named}, nil},
		{"scope=proxy&outbound=", `{"closed":0}`, []string{"direct", "node-a", "node-a", "node-b", named}, nil},
		{"scope=proxy&outbound=direct", `{"closed":0}`, []string{"direct", "node-a", "node-a", "node-b", named}, nil},
		// without the parameter: every proxied connection, every proxy outbound
		{"scope=proxy", `{"closed":4}`, []string{"direct"}, []string{"auto", "node-a", "node-b", "proxy", named}},
	} {
		nodeA := &resetTestOutbound{kind: C.TypeHTTP, tag: "node-a"}
		nodeB := &resetTestOutbound{kind: C.TypeAnyTLS, tag: "node-b"}
		nodeNamed := &resetTestOutbound{kind: C.TypeHTTP, tag: named}
		auto := &resetTestOutbound{kind: C.TypeURLTest, tag: "auto"}
		proxy := &resetTestOutbound{kind: C.TypeSelector, tag: "proxy"}
		direct := &resetTestOutbound{kind: C.TypeDirect, tag: "direct"}
		outbounds := []*resetTestOutbound{nodeA, nodeB, nodeNamed, auto, proxy, direct}

		manager := trafficcontrol.NewManager()
		// as the router has them: the group chosen by the rule first, the
		// outbound the connection leaves through last
		for _, chain := range [][]adapter.Outbound{
			{proxy, nodeA},
			{proxy, auto, nodeA},
			{proxy, nodeB},
			{proxy, nodeNamed},
			{direct},
		} {
			near, far := net.Pipe()
			t.Cleanup(func() {
				near.Close()
				far.Close()
			})
			manager.RoutedConnection(context.Background(), near, adapter.InboundContext{OutboundChain: chain}, nil, chain[0])
		}
		server := &Server{
			outbound: resetTestOutbounds{outbounds: []adapter.Outbound{nodeA, nodeB, nodeNamed, auto, proxy, direct}},
			endpoint: resetTestEndpoints{},
		}

		recorder := httptest.NewRecorder()
		// no network manager: a reset of the proxied connections must not touch it
		closeAllConnections(context.Background(), nil, manager, server)(recorder, httptest.NewRequest(http.MethodDelete, "/connections?"+test.query, nil))
		if recorder.Code != http.StatusOK || strings.TrimSpace(recorder.Body.String()) != test.answer {
			t.Errorf("%s: answer %d %s, want 200 %s", test.query, recorder.Code, strings.TrimSpace(recorder.Body.String()), test.answer)
		}
		var left []string
		for _, metadata := range manager.Connections() {
			// "chains" of the API begins with the outbound
			left = append(left, metadata.Chain[0])
		}
		slices.Sort(left)
		if !slices.Equal(left, test.left) {
			t.Errorf("%s: the connections that stay leave through %q, want %q", test.query, left, test.left)
		}
		var updated []string
		for _, outbound := range outbounds {
			if outbound.updated > 1 {
				t.Errorf("%s: %s was told %d times", test.query, outbound.tag, outbound.updated)
			}
			if outbound.updated > 0 {
				updated = append(updated, outbound.tag)
			}
		}
		slices.Sort(updated)
		if !slices.Equal(updated, test.updated) {
			t.Errorf("%s: told %q, want %q", test.query, updated, test.updated)
		}
	}
}
