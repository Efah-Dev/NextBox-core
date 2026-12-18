package v2rayxhttp

import (
	"context"
	"math/rand/v2"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// roundTripper sends the requests of all connections of one outbound.
type roundTripper interface {
	// Lane gives what the requests of one connection go through.
	Lane() lane
	Multiplex() bool
	SetKeepIdleConnections(keep bool)
	CloseIdleConnections()
	// Close drops the connections to the server; the next request opens new
	// ones.
	Close() error
}

type lane interface {
	// RoundTrip sends one request. done is called once the response body is
	// closed.
	RoundTrip(ctx context.Context, request *http.Request) (response *http.Response, done func(), err error)
	Close()
}

// reuse says how far HTTP/2 connections are shared, after Xray-core's XMUX.
// A zero range is no limit.
type reuse struct {
	// maxConcurrency is how many connections share one HTTP/2 connection at
	// a time before another one is opened.
	maxConcurrency option.XHTTPRange
	// maxConnections is how many HTTP/2 connections are opened before the
	// existing ones are shared.
	maxConnections option.XHTTPRange
	// maxReuseTimes is how many connections an HTTP/2 connection takes in
	// its life.
	maxReuseTimes option.XHTTPRange
	// maxRequestTimes is how many requests an HTTP/2 connection carries in
	// its life. Servers and CDNs end a connection after so many requests;
	// stopping before they do loses nothing.
	maxRequestTimes option.XHTTPRange
	// maxReusableSecs is the age after which an HTTP/2 connection takes
	// nothing new.
	maxReusableSecs option.XHTTPRange
}

func newReuse(options *option.V2RayXHTTPXmuxOptions) (reuse, error) {
	if options == nil || *options == (option.V2RayXHTTPXmuxOptions{}) {
		// Xray-core's defaults.
		return reuse{
			maxConnections:  option.XHTTPRange{From: 3, To: 3},
			maxRequestTimes: option.XHTTPRange{From: 600, To: 900},
			maxReusableSecs: option.XHTTPRange{From: 1800, To: 3000},
		}, nil
	}
	value := func(configured *option.XHTTPRange) option.XHTTPRange {
		if configured == nil {
			return option.XHTTPRange{}
		}
		return *configured
	}
	settings := reuse{
		maxConcurrency:  value(options.MaxConcurrency),
		maxConnections:  value(options.MaxConnections),
		maxReuseTimes:   value(options.CMaxReuseTimes),
		maxRequestTimes: value(options.HMaxRequestTimes),
		maxReusableSecs: value(options.HMaxReusableSecs),
	}
	if settings.maxConnections.To > 0 && settings.maxConcurrency.To > 0 {
		return reuse{}, E.New("xmux: max_connections cannot be set together with max_concurrency")
	}
	return settings, nil
}

// http2Transport sends everything over shared HTTP/2 connections, with TLS
// done by the dialer.
type http2Transport struct {
	transport      *http.Transport
	address        string
	reuse          reuse
	maxConcurrency int
	maxConnections int

	access    sync.Mutex
	conns     []*http2Conn
	closeIdle bool
}

type http2Conn struct {
	ready chan struct{} // closed when the dial is over
	conn  *http.ClientConn
	err   error

	// guarded by http2Transport.access
	lanes        int
	inFlight     int
	usesLeft     int // -1: no limit
	requestsLeft int // -1: no limit
	retireAt     time.Time
	retired      bool // takes nothing new, closed when nothing is in flight
}

func newHTTP2Transport(dialer N.Dialer, serverAddr M.Socksaddr, settings reuse, idleTimeout time.Duration, pingTimeout time.Duration) *http2Transport {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, N.NetworkTCP, serverAddr)
		},
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: idleTimeout,
			PingTimeout:     pingTimeout,
		},
	}
	// TLS is done by the dialer, so to net/http this is HTTP/2 without TLS.
	transport.Protocols = new(http.Protocols)
	transport.Protocols.SetUnencryptedHTTP2(true)
	return &http2Transport{
		transport:      transport,
		address:        serverAddr.String(),
		reuse:          settings,
		maxConcurrency: pick(settings.maxConcurrency),
		maxConnections: pick(settings.maxConnections),
	}
}

func (c *http2Conn) dialed() bool {
	select {
	case <-c.ready:
		return true
	default:
		return false
	}
}

// usable reports whether the connection takes new requests. Called with the
// transport locked.
func (c *http2Conn) usable(now time.Time) bool {
	if c.retired || c.requestsLeft == 0 || (!c.retireAt.IsZero() && now.After(c.retireAt)) {
		return false
	}
	if c.dialed() {
		return c.err == nil && c.conn.Err() == nil
	}
	return true
}

// retire stops the connection from taking anything new. Called with the
// transport locked.
func (t *http2Transport) retire(conn *http2Conn) {
	if conn.retired {
		return
	}
	conn.retired = true
	t.conns = slices.DeleteFunc(t.conns, func(it *http2Conn) bool { return it == conn })
	if conn.inFlight == 0 && conn.dialed() && conn.conn != nil {
		conn.conn.Close()
	}
}

// choose gives the connection a lane uses next, opening one where the limits
// ask for it. Called with the transport locked.
func (t *http2Transport) choose(ctx context.Context, forceNew bool) *http2Conn {
	now := time.Now()
	var open []*http2Conn
	for _, conn := range slices.Clone(t.conns) {
		if !conn.usable(now) {
			t.retire(conn)
		} else if conn.usesLeft != 0 {
			open = append(open, conn)
		}
	}
	if !forceNew && len(open) > 0 && (t.maxConnections <= 0 || len(open) >= t.maxConnections) {
		candidates := open
		if t.maxConcurrency > 0 {
			candidates = nil
			for _, conn := range open {
				if conn.lanes < t.maxConcurrency {
					candidates = append(candidates, conn)
				}
			}
		}
		if len(candidates) > 0 {
			conn := candidates[rand.IntN(len(candidates))]
			if conn.usesLeft > 0 {
				conn.usesLeft--
			}
			return conn
		}
	}
	conn := &http2Conn{
		ready:        make(chan struct{}),
		usesLeft:     -1,
		requestsLeft: -1,
	}
	if times := pick(t.reuse.maxReuseTimes); times > 0 {
		conn.usesLeft = times - 1
	}
	if times := pick(t.reuse.maxRequestTimes); times > 0 {
		conn.requestsLeft = times
	}
	if seconds := pick(t.reuse.maxReusableSecs); seconds > 0 {
		conn.retireAt = now.Add(time.Duration(seconds) * time.Second)
	}
	t.conns = append(t.conns, conn)
	go t.dial(ctx, conn)
	return conn
}

func (t *http2Transport) dial(ctx context.Context, conn *http2Conn) {
	// The connection is shared, so the dial does not end with the request
	// that asked for it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), C.TCPTimeout)
	defer cancel()
	clientConn, err := t.transport.NewClientConn(adapter.ContextForMultiplexSession(ctx), "http", t.address)
	t.access.Lock()
	conn.conn, conn.err = clientConn, err
	close(conn.ready)
	if err != nil {
		t.retire(conn)
	} else if conn.retired && conn.inFlight == 0 {
		clientConn.Close()
	}
	t.access.Unlock()
}

// release ends one request on the connection.
func (t *http2Transport) release(conn *http2Conn) {
	t.access.Lock()
	defer t.access.Unlock()
	conn.inFlight--
	t.settle(conn)
}

// settle closes a connection that has nothing left to do. Called with the
// transport locked, when a request or a lane left the connection.
func (t *http2Transport) settle(conn *http2Conn) {
	if conn.inFlight > 0 {
		return
	}
	if conn.retired {
		if conn.dialed() && conn.conn != nil {
			conn.conn.Close()
		}
		return
	}
	if conn.lanes == 0 && (t.closeIdle || conn.usesLeft == 0) {
		t.retire(conn)
	}
}

type http2Lane struct {
	transport *http2Transport
	current   *http2Conn // guarded by http2Transport.access
	closed    bool
}

func (t *http2Transport) Lane() lane {
	return &http2Lane{transport: t}
}

// take reserves a request on the lane's connection, moving the lane to
// another connection when its own takes no more.
func (l *http2Lane) take(ctx context.Context) (*http2Conn, error) {
	t := l.transport
	for attempt := 0; ; attempt++ {
		t.access.Lock()
		if l.closed {
			t.access.Unlock()
			return nil, net.ErrClosed
		}
		conn := l.current
		if conn == nil || !conn.usable(time.Now()) || attempt > 0 {
			if conn != nil {
				conn.lanes--
				t.settle(conn)
			}
			// After two connections that would not take the request, a new
			// one will.
			conn = t.choose(ctx, attempt > 1)
			conn.lanes++
			l.current = conn
		}
		conn.inFlight++
		if conn.requestsLeft > 0 {
			conn.requestsLeft--
		}
		t.access.Unlock()

		select {
		case <-conn.ready:
		case <-ctx.Done():
			t.release(conn)
			return nil, context.Cause(ctx)
		}
		err := conn.err
		if err == nil {
			// Fails when the connection is at its limit of streams or was
			// ended by the server.
			err = conn.conn.Reserve()
		}
		if err == nil {
			return conn, nil
		}
		t.release(conn)
		if conn.err != nil || attempt >= 3 {
			return nil, err
		}
	}
}

func (l *http2Lane) RoundTrip(ctx context.Context, request *http.Request) (*http.Response, func(), error) {
	conn, err := l.take(ctx)
	if err != nil {
		return nil, nil, err
	}
	response, err := conn.conn.RoundTrip(request)
	if err != nil {
		l.transport.release(conn)
		return nil, nil, err
	}
	return response, func() { l.transport.release(conn) }, nil
}

func (l *http2Lane) Close() {
	t := l.transport
	t.access.Lock()
	defer t.access.Unlock()
	if l.closed {
		return
	}
	l.closed = true
	if conn := l.current; conn != nil {
		l.current = nil
		conn.lanes--
		t.settle(conn)
	}
}

func (t *http2Transport) Multiplex() bool {
	return true
}

func (t *http2Transport) SetKeepIdleConnections(keep bool) {
	t.access.Lock()
	t.closeIdle = !keep
	t.access.Unlock()
	if !keep {
		t.CloseIdleConnections()
	}
}

func (t *http2Transport) CloseIdleConnections() {
	t.access.Lock()
	defer t.access.Unlock()
	for _, conn := range slices.Clone(t.conns) {
		if conn.lanes == 0 && conn.inFlight == 0 {
			t.retire(conn)
		}
	}
}

func (t *http2Transport) Close() error {
	t.access.Lock()
	defer t.access.Unlock()
	for _, conn := range slices.Clone(t.conns) {
		t.retire(conn)
		if conn.dialed() && conn.conn != nil {
			conn.conn.Close()
		}
	}
	return nil
}

// http1Transport uses one HTTP/1.1 connection per request in flight and keeps
// some open for the next uploads. TLS, when there is any, is done by the
// dialer, so the transport itself always speaks plain HTTP.
type http1Transport struct {
	transport *http.Transport
}

func newHTTP1Transport(dialer N.Dialer, serverAddr M.Socksaddr) *http1Transport {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http1Transport{
		transport: &http.Transport{
			DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
				return dialer.DialContext(ctx, N.NetworkTCP, serverAddr)
			},
			Protocols:           protocols,
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     60 * time.Second,
		},
	}
}

func (t *http1Transport) Lane() lane {
	return http1Lane{t}
}

// http1Lane keeps nothing per connection.
type http1Lane struct {
	transport *http1Transport
}

func (l http1Lane) RoundTrip(ctx context.Context, request *http.Request) (*http.Response, func(), error) {
	return l.transport.roundTrip(request)
}

func (l http1Lane) Close() {}

func (t *http1Transport) roundTrip(request *http.Request) (*http.Response, func(), error) {
	request.URL.Scheme = "http"
	if request.ContentLength <= 0 {
		// A streamed request gets a connection of its own that ends with it.
		// A Go server (Xray-core's is one) answers such a request before its
		// body is through only when the connection is not kept alive.
		request.Close = true
	}
	response, err := t.transport.RoundTrip(request)
	if err != nil {
		return nil, nil, err
	}
	return response, func() {}, nil
}

func (t *http1Transport) Close() error {
	t.transport.CloseIdleConnections()
	return nil
}

func (t *http1Transport) Multiplex() bool {
	return false
}

func (t *http1Transport) SetKeepIdleConnections(keep bool) {
	if !keep {
		t.transport.CloseIdleConnections()
	}
}

func (t *http1Transport) CloseIdleConnections() {
	t.transport.CloseIdleConnections()
}
