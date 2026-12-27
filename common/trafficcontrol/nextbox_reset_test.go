package trafficcontrol

import (
	"context"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/gofrs/uuid/v5"
)

type fakeTracker struct {
	metadata TrackerMetadata
	closed   bool
}

func (t *fakeTracker) Metadata() *TrackerMetadata { return &t.metadata }
func (t *fakeTracker) Close() error               { t.closed = true; return nil }

type fakeOutbound struct {
	kind    string
	updated int
}

func (o *fakeOutbound) Type() string           { return o.kind }
func (o *fakeOutbound) Tag() string            { return o.kind }
func (o *fakeOutbound) Network() []string      { return nil }
func (o *fakeOutbound) Dependencies() []string { return nil }
func (o *fakeOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, nil
}

func (o *fakeOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, nil
}
func (o *fakeOutbound) InterfaceUpdated(context.Context) { o.updated++ }

func TestResetProxied(t *testing.T) {
	manager := NewManager()
	kinds := []string{C.TypeHTTP, C.TypeDirect, C.TypeAnyTLS, C.TypeBlock, C.TypeDNS, ""}
	trackers := make([]*fakeTracker, len(kinds))
	for i, kind := range kinds {
		trackers[i] = &fakeTracker{metadata: TrackerMetadata{ID: uuid.Must(uuid.NewV4()), OutboundType: kind}}
		manager.join(trackers[i])
	}
	proxy := &fakeOutbound{kind: C.TypeHTTP}
	direct := &fakeOutbound{kind: C.TypeDirect}
	closed := manager.ResetProxied(context.Background(), []adapter.Outbound{proxy, direct}, nil)
	if closed != 2 {
		t.Fatalf("closed %d connections, want 2", closed)
	}
	for i, tracker := range trackers {
		if want := IsProxyType(kinds[i]); tracker.closed != want {
			t.Errorf("connection through %q: closed %v, want %v", kinds[i], tracker.closed, want)
		}
	}
	if proxy.updated != 1 {
		t.Errorf("the proxy outbound was told %d times, want 1", proxy.updated)
	}
	if direct.updated != 0 {
		t.Errorf("the direct outbound was told %d times, want 0", direct.updated)
	}
}
