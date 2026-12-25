package trusttunnel

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/transport/http2client"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// quicSettings are the QUIC options of the outbound, for the HTTP/3 session.
type quicSettings struct {
	IdleTimeout             time.Duration
	KeepAlivePeriod         time.Duration
	StreamReceiveWindow     uint64
	ConnectionReceiveWindow uint64
	MaxConcurrentStreams    int
	InitialPacketSize       int
	DisablePathMTUDiscovery bool
}

// answerError is a status other than 200 from the endpoint.
type answerError struct {
	message string
}

func (e *answerError) Error() string {
	return e.message
}

// errAuthentication is the endpoint's 407.
var errAuthentication error = &answerError{"trusttunnel: the endpoint does not accept the user name and password"}

// session is the HTTP/2 or HTTP/3 connection to the endpoint.
type session interface {
	// open sends a CONNECT for the authority and gives the stream once the
	// endpoint answered 200.
	open(ctx context.Context, authority string, application string) (net.Conn, error)
	// connected says whether open can go ahead without first connecting to
	// the endpoint, as far as that is known.
	connected() bool
	setKeepIdleConnections(keep bool)
	closeIdleConnections()
	// reset drops the connections to the endpoint; the next open makes new
	// ones.
	reset()
}

func connectRequest(authority string, application string, authorization string) *http.Request {
	header := make(http.Header)
	header.Set("User-Agent", userAgent(application))
	header.Set("Proxy-Authorization", authorization)
	return &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: authority},
		Host:   authority,
		Header: header,
	}
}

func statusError(response *http.Response) error {
	if response.StatusCode == http.StatusProxyAuthRequired {
		return errAuthentication
	}
	return &answerError{"trusttunnel: the endpoint answered " + response.Status}
}

// statusCodeError is statusError for an answer of which only the code is known.
func statusCodeError(code int) error {
	if code == http.StatusProxyAuthRequired {
		return errAuthentication
	}
	return &answerError{"trusttunnel: the endpoint answered " + strconv.Itoa(code) + " " + http.StatusText(code)}
}

// http2Session sends the requests over HTTP/2 connections that sing-box's
// HTTP/2 client keeps.
type http2Session struct {
	client        *http2client.Client
	authorization string
}

func newHTTP2Session(dialer N.Dialer, serverAddr M.Socksaddr, tlsConfig tls.Config, authorization string, idleTimeout time.Duration, pingTimeout time.Duration) *http2Session {
	tlsConfig.SetNextProtos([]string{"h2"})
	if idleTimeout == 0 {
		// A connection that stopped answering is found out by a ping after
		// this long without anything read.
		idleTimeout = 30 * time.Second
	}
	if pingTimeout == 0 {
		// the health check's time limit in the specification
		pingTimeout = 7 * time.Second
	}
	return &http2Session{
		client: http2client.NewClient(http2client.Config{
			SendPingTimeout: idleTimeout,
			PingTimeout:     pingTimeout,
		}, http2client.NewDialFunc(tls.NewDialer(dialer, tlsConfig), serverAddr)),
		authorization: authorization,
	}
}

func (s *http2Session) open(ctx context.Context, authority string, application string) (net.Conn, error) {
	request := connectRequest(authority, application, s.authorization)
	header, err := http2client.NewHeader(request.Header)
	if err != nil {
		return nil, err
	}
	stream, _, err := s.client.Open(ctx, http2client.Request{
		Method:    http.MethodConnect,
		Authority: authority,
		Header:    header,
	})
	if err != nil {
		return nil, err
	}
	// the endpoint's answer: anything but 200 ends the stream
	err = stream.WaitResponse(ctx)
	if err != nil {
		stream.Close()
		if status, isStatus := err.(http2client.StatusError); isStatus {
			return nil, statusCodeError(int(status))
		}
		return nil, err
	}
	return stream, nil
}

// The HTTP/2 client keeps its connections to itself; a refused or reset TCP
// connection shows at once in any case.
func (s *http2Session) connected() bool {
	return true
}

func (s *http2Session) setKeepIdleConnections(keep bool) {
	s.client.SetKeepIdleConnections(keep)
}

func (s *http2Session) closeIdleConnections() {
	s.client.CloseIdleConnections()
}

func (s *http2Session) reset() {
	s.client.Close()
}
