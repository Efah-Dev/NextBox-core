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
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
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

// endpoint is where requests go: the server, or the other server that a
// connection's download comes from.
type endpoint struct {
	requestURL url.URL
	transport  roundTripper
}

type Client struct {
	mode string
	// upload takes everything; download, when it is another endpoint, the
	// request whose response is the download.
	upload   *endpoint
	download *endpoint
	shape    requestShape

	grpcHeader   bool
	postBytes    option.XHTTPRange
	postInterval option.XHTTPRange
}

func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayXHTTPOptions, tlsConfig tls.Config) (adapter.V2RayClientTransport, error) {
	reality := tlsConfig != nil && isReality(tlsConfig)

	mode := options.Mode
	switch mode {
	case "", ModeAuto:
		// As Xray-core chooses: REALITY has no CDN in between, so the single
		// request is fine there (unless the download goes elsewhere, which
		// takes two); everything else gets the form that passes any HTTP
		// middlebox.
		mode = ModePacketUp
		if reality {
			mode = ModeStreamOne
			if options.Download != nil {
				mode = ModeStreamUp
			}
		}
	case ModePacketUp, ModeStreamUp, ModeStreamOne:
	default:
		return nil, E.New("unknown XHTTP mode: ", options.Mode)
	}
	if mode == ModeStreamOne && options.Download != nil {
		return nil, E.New("XHTTP: stream-one is a single request, its download cannot go to another server")
	}

	shape, err := newRequestShape(options, mode)
	if err != nil {
		return nil, err
	}
	settings, err := newReuse(options.Xmux)
	if err != nil {
		return nil, err
	}
	client := &Client{
		mode:         mode,
		shape:        shape,
		grpcHeader:   !options.NoGRPCHeader,
		postBytes:    rangeOr(options.ScMaxEachPostBytes, 1000000, 1000000),
		postInterval: rangeOr(options.ScMinPostsIntervalMs, 30, 30),
	}
	if client.postBytes.From <= 0 {
		return nil, E.New("sc_max_each_post_bytes must be more than 0")
	}

	client.upload, err = newEndpoint(dialer, serverAddr, tlsConfig, options.Host, options.Path, shape, settings, options)
	if err != nil {
		return nil, err
	}
	client.download = client.upload
	if options.Download != nil {
		download := options.Download
		if download.Server == "" || download.ServerPort == 0 {
			return nil, E.New("XHTTP: download needs server and server_port")
		}
		var downloadTLS tls.Config
		if download.TLS != nil && download.TLS.Enabled {
			downloadTLS, err = tls.NewClientWithOptions(tls.ClientOptions{
				Context:       ctx,
				Logger:        log.StdLogger(),
				ServerAddress: download.Server,
				Options:       common.PtrValueOrDefault(download.TLS),
			})
			if err != nil {
				return nil, E.Cause(err, "XHTTP download")
			}
		}
		downloadSettings := settings
		if download.Xmux != nil {
			downloadSettings, err = newReuse(download.Xmux)
			if err != nil {
				return nil, err
			}
		}
		// What is not said for the download is as for the upload: both end
		// at the same server, which knows one path.
		host, path := download.Host, download.Path
		if path == "" {
			path = options.Path
		}
		client.download, err = newEndpoint(dialer, download.ServerOptions.Build(), downloadTLS, host, path, shape, downloadSettings, options)
		if err != nil {
			return nil, E.Cause(err, "XHTTP download")
		}
	}
	return client, nil
}

// newEndpoint works out the address of the requests and how they travel.
func newEndpoint(dialer N.Dialer, serverAddr M.Socksaddr, tlsConfig tls.Config, host string, path string, shape requestShape, settings reuse, options option.V2RayXHTTPOptions) (*endpoint, error) {
	// The HTTP version follows from TLS, as in Xray-core: none without TLS
	// means HTTP/1.1, and with TLS it is HTTP/2 unless ALPN names exactly one
	// other version.
	version := 2
	switch {
	case tlsConfig == nil:
		version = 1
	case isReality(tlsConfig):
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

	e := new(endpoint)
	if tlsConfig == nil {
		e.requestURL.Scheme = "http"
	} else {
		e.requestURL.Scheme = "https"
	}
	e.requestURL.Host = host
	if e.requestURL.Host == "" && tlsConfig != nil {
		e.requestURL.Host = tlsConfig.ServerName()
	}
	if e.requestURL.Host == "" {
		if serverAddr.IsIPv6() {
			e.requestURL.Host = "[" + serverAddr.AddrString() + "]"
		} else {
			e.requestURL.Host = serverAddr.AddrString()
		}
	}
	// A query in the path stays a query. Where the session id or the packet
	// number is appended to the path, it ends with a slash.
	path, query, _ := strings.Cut(path, "?")
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if (shape.sessionPlacement == placementPath || shape.sequencePlacement == placementPath) && !strings.HasSuffix(path, "/") {
		path += "/"
	}
	e.requestURL.Path = path
	e.requestURL.RawQuery = query

	var err error
	switch version {
	case 1:
		if tlsConfig != nil {
			dialer = tls.NewDialer(dialer, tlsConfig)
		}
		e.transport = newHTTP1Transport(dialer, serverAddr)
	case 3:
		e.transport, err = newHTTP3Transport(dialer, serverAddr, tlsConfig)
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
		e.transport = newHTTP2Transport(tls.NewDialer(dialer, tlsConfig), serverAddr, settings, idleTimeout, time.Duration(options.PingTimeout))
	}
	return e, nil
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

// newRequest builds one request of a connection for an endpoint. The session
// id and the sequence number are left out when empty; payload is a piece of
// upload that travels in the headers or cookies where the options say so,
// and in the body otherwise. A body of unknown length is streamed.
func (c *Client) newRequest(ctx context.Context, target *endpoint, method string, sessionID string, sequence string, body io.Reader, payload []byte) (*http.Request, error) {
	if payload != nil && !c.shape.dataInBody() {
		body = nil
	}
	request, err := http.NewRequestWithContext(ctx, method, target.requestURL.String(), body)
	if err != nil {
		return nil, err
	}
	c.shape.apply(request, &target.requestURL, sessionID, sequence, payload)
	return request, nil
}

func (c *Client) newSessionID() (string, error) {
	if c.shape.sessionIDTable != "" {
		length := pick(c.shape.sessionIDLength)
		id := make([]byte, length)
		for index := range id {
			id[index] = c.shape.sessionIDTable[rand.IntN(len(c.shape.sessionIDTable))]
		}
		return string(id), nil
	}
	id, err := uuid.NewV4()
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	// The requests of the connection live longer than the dial, so they get
	// a context of their own that keeps the values of this one.
	connCtx, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	base := &baseConn{
		client:       c,
		lane:         c.upload.transport.Lane(),
		ctx:          connCtx,
		cancel:       cancel,
		created:      make(chan struct{}),
		downloadLane: nil,
	}
	base.downloadLane = base.lane
	if c.download != c.upload {
		base.downloadLane = c.download.transport.Lane()
	}
	responseTimeout := 15 * time.Second
	if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
		responseTimeout = time.Until(deadline)
	}

	if c.mode == ModeStreamOne {
		reader, writer := io.Pipe()
		request, err := c.newRequest(connCtx, c.upload, c.shape.uplinkMethod, "", "", reader, nil)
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

	sessionID, err := c.newSessionID()
	if err != nil {
		base.close()
		return nil, err
	}
	download, err := c.newRequest(connCtx, c.download, http.MethodGet, sessionID, "", nil, nil)
	if err != nil {
		base.close()
		return nil, err
	}

	if c.mode == ModeStreamUp {
		reader, writer := io.Pipe()
		upload, err := c.newRequest(connCtx, c.upload, c.shape.uplinkMethod, sessionID, "", reader, nil)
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

	conn := newPacketConn(base, sessionID, pick(c.postBytes))
	go base.download(download, responseTimeout)
	go conn.uploadLoop()
	return conn, nil
}

func (c *Client) endpoints() []*endpoint {
	if c.download != c.upload {
		return []*endpoint{c.upload, c.download}
	}
	return []*endpoint{c.upload}
}

func (c *Client) MultiplexEnabled() bool {
	return c.upload.transport.Multiplex()
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	for _, target := range c.endpoints() {
		target.transport.SetKeepIdleConnections(keep)
	}
}

func (c *Client) CloseIdleConnections() {
	for _, target := range c.endpoints() {
		target.transport.CloseIdleConnections()
	}
}

func (c *Client) Close() error {
	var err error
	for _, target := range c.endpoints() {
		err = E.Errors(err, target.transport.Close())
	}
	return err
}
