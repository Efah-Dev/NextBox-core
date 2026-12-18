// Package v2rayxhttp is the client side of XHTTP (SplitHTTP), the transport
// of Xray-core that carries a connection in ordinary HTTP requests.
//
// NextBox-core: sing-box has no such transport. This is written for sing-box
// after the protocol as Xray-core v26.11.9 speaks it
// (transport/internet/splithttp).
//
// A connection is one of:
//
//	stream-one  one POST; its body is the upload, the response the download
//	stream-up   a GET for the download and one POST with a streamed body
//	packet-up   a GET for the download and a numbered POST for each piece
//
// The last two belong together by a session id in the path.
package v2rayxhttp

import (
	"context"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/gofrs/uuid/v5"
)

const (
	ModeAuto      = "auto"
	ModePacketUp  = "packet-up"
	ModeStreamUp  = "stream-up"
	ModeStreamOne = "stream-one"
)

var _ adapter.V2RayMultiplexClientTransport = (*Client)(nil)

type Client struct {
	mode         string
	requestURL   url.URL
	headers      http.Header
	grpcHeader   bool
	padding      option.XHTTPRange
	postBytes    option.XHTTPRange
	postInterval option.XHTTPRange
	transport    roundTripper
}

func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayXHTTPOptions, tlsConfig tls.Config) (adapter.V2RayClientTransport, error) {
	reality := tlsConfig != nil && isReality(tlsConfig)

	mode := options.Mode
	switch mode {
	case "", ModeAuto:
		// As Xray-core chooses: REALITY has no CDN in between, so the single
		// request is fine there; everything else gets the form that passes
		// any HTTP middlebox.
		mode = ModePacketUp
		if reality {
			mode = ModeStreamOne
		}
	case ModePacketUp, ModeStreamUp, ModeStreamOne:
	default:
		return nil, E.New("unknown XHTTP mode: ", options.Mode)
	}

	// The HTTP version follows from TLS, as in Xray-core: none without TLS
	// means HTTP/1.1, and with TLS it is HTTP/2 unless ALPN names exactly one
	// other version.
	version := 2
	switch {
	case tlsConfig == nil:
		version = 1
	case reality:
	default:
		if nextProtos := tlsConfig.NextProtos(); len(nextProtos) == 1 {
			switch nextProtos[0] {
			case "http/1.1":
				version = 1
			case "h3":
				version = 3
			}
		}
	}

	settings, err := newReuse(options.Xmux)
	if err != nil {
		return nil, err
	}
	client := &Client{
		mode:         mode,
		headers:      requestHeaders(options.Headers.Build()),
		grpcHeader:   !options.NoGRPCHeader,
		padding:      rangeOr(options.XPaddingBytes, 100, 1000),
		postBytes:    rangeOr(options.ScMaxEachPostBytes, 1000000, 1000000),
		postInterval: rangeOr(options.ScMinPostsIntervalMs, 30, 30),
	}
	if client.postBytes.From <= 0 {
		return nil, E.New("sc_max_each_post_bytes must be more than 0")
	}

	if tlsConfig == nil {
		client.requestURL.Scheme = "http"
	} else {
		client.requestURL.Scheme = "https"
	}
	client.requestURL.Host = options.Host
	if client.requestURL.Host == "" && tlsConfig != nil {
		client.requestURL.Host = tlsConfig.ServerName()
	}
	if client.requestURL.Host == "" {
		if serverAddr.IsIPv6() {
			client.requestURL.Host = "[" + serverAddr.AddrString() + "]"
		} else {
			client.requestURL.Host = serverAddr.AddrString()
		}
	}
	// The session id and the packet number are appended to the path, so it
	// ends with a slash; a query in the path stays a query.
	path, query, _ := strings.Cut(options.Path, "?")
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	client.requestURL.Path = path
	client.requestURL.RawQuery = query

	switch version {
	case 1:
		if tlsConfig != nil {
			dialer = tls.NewDialer(dialer, tlsConfig)
		}
		client.transport = newHTTP1Transport(dialer, serverAddr)
	case 3:
		client.transport, err = newHTTP3Transport(dialer, serverAddr, tlsConfig)
		if err != nil {
			return nil, err
		}
	default:
		if nextProtos := tlsConfig.NextProtos(); len(nextProtos) != 1 || nextProtos[0] != "h2" {
			tlsConfig.SetNextProtos([]string{"h2"})
		}
		idleTimeout := time.Duration(options.IdleTimeout)
		if idleTimeout == 0 {
			// What Chrome does, and Xray-core after it.
			idleTimeout = 45 * time.Second
		}
		client.transport = newHTTP2Transport(tls.NewDialer(dialer, tlsConfig), serverAddr, settings, idleTimeout, time.Duration(options.PingTimeout))
	}
	return client, nil
}

func rangeOr(value *option.XHTTPRange, from int32, to int32) option.XHTTPRange {
	if value == nil || value.To == 0 {
		return option.XHTTPRange{From: from, To: to}
	}
	return *value
}

func pick(value option.XHTTPRange) int {
	if value.To <= value.From {
		return int(value.From)
	}
	return int(value.From) + rand.IntN(int(value.To-value.From)+1)
}

// newRequest builds one request of a connection. sessionID and sequence are
// appended to the path when they are not empty. A body of unknown length is
// streamed.
func (c *Client) newRequest(ctx context.Context, method string, sessionID string, sequence string, body io.Reader) (*http.Request, error) {
	requestURL := c.requestURL
	// The padding travels as the query of a Referer that is the address of
	// the request itself, which is what the server looks at by default.
	referer := c.requestURL
	referer.RawQuery = "x_padding=" + strings.Repeat("X", pick(c.padding))
	if sessionID != "" {
		requestURL.Path += sessionID
		if sequence != "" {
			requestURL.Path += "/" + sequence
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, requestURL.String(), body)
	if err != nil {
		return nil, err
	}
	request.Header = c.headers.Clone()
	request.Header.Set("Referer", referer.String())
	return request, nil
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	// The requests of the connection live longer than the dial, so they get
	// a context of their own that keeps the values of this one.
	connCtx, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	base := &baseConn{
		client:  c,
		lane:    c.transport.Lane(),
		ctx:     connCtx,
		cancel:  cancel,
		created: make(chan struct{}),
	}
	responseTimeout := 15 * time.Second
	if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
		responseTimeout = time.Until(deadline)
	}

	if c.mode == ModeStreamOne {
		reader, writer := io.Pipe()
		request, err := c.newRequest(connCtx, http.MethodPost, "", "", reader)
		if err != nil {
			base.close()
			return nil, err
		}
		if c.grpcHeader {
			request.Header.Set("Content-Type", "application/grpc")
		}
		conn := &streamConn{baseConn: base, writer: writer}
		base.onFail = func(err error) { writer.CloseWithError(err) }
		go base.download(request, responseTimeout)
		return conn, nil
	}

	sessionID, err := uuid.NewV4()
	if err != nil {
		base.close()
		return nil, err
	}
	download, err := c.newRequest(connCtx, http.MethodGet, sessionID.String(), "", nil)
	if err != nil {
		base.close()
		return nil, err
	}

	if c.mode == ModeStreamUp {
		reader, writer := io.Pipe()
		upload, err := c.newRequest(connCtx, http.MethodPost, sessionID.String(), "", reader)
		if err != nil {
			base.close()
			return nil, err
		}
		if c.grpcHeader {
			upload.Header.Set("Content-Type", "application/grpc")
		}
		conn := &streamConn{baseConn: base, writer: writer}
		base.onFail = func(err error) { writer.CloseWithError(err) }
		go base.download(download, responseTimeout)
		go base.streamUpload(upload)
		return conn, nil
	}

	conn := newPacketConn(base, sessionID.String(), pick(c.postBytes))
	go base.download(download, responseTimeout)
	go conn.uploadLoop()
	return conn, nil
}

func (c *Client) MultiplexEnabled() bool {
	return c.transport.Multiplex()
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	c.transport.SetKeepIdleConnections(keep)
}

func (c *Client) CloseIdleConnections() {
	c.transport.CloseIdleConnections()
}

func (c *Client) Close() error {
	return c.transport.Close()
}
