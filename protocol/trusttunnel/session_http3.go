//go:build with_quic

package trusttunnel

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	qtls "github.com/sagernet/sing-quic"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// http3Session sends the requests over one QUIC connection, which is opened
// again when it is gone.
type http3Session struct {
	ctx           context.Context
	dialer        N.Dialer
	serverAddr    M.Socksaddr
	tlsConfig     tls.Config
	quicConfig    *quic.Config
	authorization string

	access    sync.Mutex
	conn      *http3Connection
	pending   *http3Offer
	closeIdle atomic.Bool
}

type http3Connection struct {
	quicConn   *quic.Conn
	clientConn *http3.ClientConn
	rawConn    io.Closer
	closeIdle  *atomic.Bool

	access  sync.Mutex
	streams int
	closed  bool
}

type http3Offer struct {
	done      chan struct{}
	cancel    context.CancelFunc
	conn      *http3Connection
	err       error
	discarded bool
}

func newHTTP3Session(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, tlsConfig tls.Config, authorization string, options quicSettings) (session, error) {
	tlsConfig.SetNextProtos([]string{http3.NextProtoH3})
	_, err := tlsConfig.STDConfig()
	if err != nil {
		return nil, E.Cause(err, "trusttunnel over HTTP/3 (uTLS and REALITY do not apply to QUIC)")
	}
	quicConfig := &quic.Config{
		// The specification: twice the connection time limit and the health
		// check's, which are 30 and 7 seconds.
		MaxIdleTimeout:  74 * time.Second,
		KeepAlivePeriod: 15 * time.Second,
	}
	qtls.ApplyQUICOptions(quicConfig, qtls.QUICOptions(options))
	if ctx == nil {
		ctx = context.Background()
	}
	return &http3Session{
		ctx:           ctx,
		dialer:        dialer,
		serverAddr:    serverAddr,
		tlsConfig:     tlsConfig,
		quicConfig:    quicConfig,
		authorization: authorization,
	}, nil
}

// connection gives the QUIC connection, opening one when there is none. One
// being opened is shared and belongs to the session, not to who asked first.
func (s *http3Session) connection(ctx context.Context) (*http3Connection, error) {
	s.access.Lock()
	conn := s.conn
	if conn != nil && conn.alive() {
		s.access.Unlock()
		return conn, nil
	}
	pending := s.pending
	if pending == nil {
		dialCtx, cancel := context.WithTimeout(s.ctx, C.TCPTimeout)
		pending = &http3Offer{done: make(chan struct{}), cancel: cancel}
		s.pending = pending
		go s.dial(pending, dialCtx)
	}
	s.access.Unlock()
	select {
	case <-pending.done:
		return pending.conn, pending.err
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

func (s *http3Session) dial(pending *http3Offer, ctx context.Context) {
	defer pending.cancel()
	var conn *http3Connection
	udpConn, err := s.dialer.DialContext(ctx, N.NetworkUDP, s.serverAddr)
	if err == nil {
		var quicConn *quic.Conn
		quicConn, err = qtls.Dial(ctx, udpConn, s.tlsConfig, s.quicConfig, nil)
		if err != nil {
			udpConn.Close()
			err = E.Cause(err, "open connection")
		} else {
			conn = &http3Connection{
				quicConn:   quicConn,
				clientConn: (&http3.Transport{}).NewClientConn(quicConn),
				rawConn:    udpConn,
				closeIdle:  &s.closeIdle,
			}
		}
	}
	s.access.Lock()
	discard := pending.discarded && conn != nil
	if pending.discarded {
		if err == nil {
			err = os.ErrClosed
		}
		pending.err = err
	} else {
		pending.conn, pending.err = conn, err
		if err == nil {
			s.conn = conn
		}
	}
	if s.pending == pending {
		s.pending = nil
	}
	close(pending.done)
	s.access.Unlock()
	if discard {
		conn.close()
	}
}

func (s *http3Session) open(ctx context.Context, authority string, application string) (net.Conn, error) {
	for attempt := 0; ; attempt++ {
		conn, err := s.connection(ctx)
		if err != nil {
			return nil, err
		}
		if !conn.acquire() {
			continue
		}
		stream, err := conn.clientConn.OpenRequestStream(ctx)
		if err != nil {
			conn.release(false)
			// A connection that takes no more streams, or is gone: once more
			// on a new one.
			s.drop(conn)
			if attempt == 0 && ctx.Err() == nil {
				continue
			}
			return nil, qtls.WrapError(err)
		}
		// The endpoint answers once it reached the destination; the caller's
		// time limit holds for that too.
		stop := context.AfterFunc(ctx, func() {
			stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
			stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		})
		var response *http.Response
		err = stream.SendRequestHeader(connectRequest(authority, application, s.authorization))
		if err == nil {
			response, err = stream.ReadResponse()
		}
		if !stop() && err == nil {
			err = context.Cause(ctx)
		}
		if err == nil && response.StatusCode != http.StatusOK {
			err = statusError(response)
		}
		if err != nil {
			stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
			stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
			conn.release(false)
			if ctx.Err() != nil {
				return nil, context.Cause(ctx)
			}
			return nil, qtls.WrapError(err)
		}
		return &http3Stream{
			RequestStream: stream,
			parent:        conn,
			keepSession:   qtls.KeepSessionFromContext(ctx),
		}, nil
	}
}

func (s *http3Session) connected() bool {
	s.access.Lock()
	conn := s.conn
	s.access.Unlock()
	return conn != nil && conn.alive()
}

// drop takes a connection out of use; it is closed when its streams ended.
func (s *http3Session) drop(conn *http3Connection) {
	s.access.Lock()
	if s.conn == conn {
		s.conn = nil
	}
	s.access.Unlock()
	conn.retire()
}

func (s *http3Session) setKeepIdleConnections(keep bool) {
	s.closeIdle.Store(!keep)
	if !keep {
		s.closeIdleConnections()
	}
}

func (s *http3Session) closeIdleConnections() {
	s.access.Lock()
	conn := s.conn
	s.access.Unlock()
	if conn != nil {
		conn.closeIfIdle()
	}
}

func (s *http3Session) reset() {
	s.access.Lock()
	conn := s.conn
	s.conn = nil
	pending := s.pending
	if pending != nil {
		pending.discarded = true
	}
	s.access.Unlock()
	if pending != nil {
		pending.cancel()
	}
	if conn != nil {
		conn.close()
	}
}

func (c *http3Connection) alive() bool {
	select {
	case <-c.quicConn.Context().Done():
		return false
	default:
	}
	c.access.Lock()
	defer c.access.Unlock()
	return !c.closed
}

func (c *http3Connection) acquire() bool {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return false
	}
	c.streams++
	return true
}

func (c *http3Connection) release(keepSession bool) {
	c.access.Lock()
	c.streams--
	closeNow := c.streams == 0 && (c.closed || (c.closeIdle.Load() && !keepSession))
	c.closed = c.closed || closeNow
	c.access.Unlock()
	if closeNow {
		c.closeTransport()
	}
}

// retire stops the connection from taking streams; it closes with the last.
func (c *http3Connection) retire() {
	c.access.Lock()
	c.closed = true
	closeNow := c.streams == 0
	c.access.Unlock()
	if closeNow {
		c.closeTransport()
	}
}

func (c *http3Connection) closeIfIdle() {
	c.access.Lock()
	closeNow := c.streams == 0 && !c.closed
	c.closed = c.closed || closeNow
	c.access.Unlock()
	if closeNow {
		c.closeTransport()
	}
}

func (c *http3Connection) close() {
	c.access.Lock()
	c.closed = true
	c.access.Unlock()
	c.closeTransport()
}

func (c *http3Connection) closeTransport() {
	_ = c.quicConn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
	_ = c.rawConn.Close()
}

// http3Stream is a request stream after the endpoint's 200: what is written
// goes to the destination and what is read comes from it.
type http3Stream struct {
	*http3.RequestStream
	parent      *http3Connection
	keepSession bool
	closeOnce   sync.Once
	// The stream must not be closed while it is written to.
	writeAccess sync.Mutex
}

var _ N.WriteCloser = (*http3Stream)(nil)

func (c *http3Stream) Read(b []byte) (n int, err error) {
	n, err = c.RequestStream.Read(b)
	return n, qtls.WrapError(err)
}

func (c *http3Stream) Write(b []byte) (n int, err error) {
	c.writeAccess.Lock()
	n, err = c.RequestStream.Write(b)
	c.writeAccess.Unlock()
	return n, qtls.WrapError(err)
}

// CloseWrite ends the sending side; the other end may go on sending.
func (c *http3Stream) CloseWrite() error {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	return c.RequestStream.Close()
}

func (c *http3Stream) Close() error {
	c.RequestStream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	// A Write that waits for flow control is ended by a write deadline in
	// the past; only then can the stream be closed.
	c.RequestStream.SetWriteDeadline(time.Now())
	c.writeAccess.Lock()
	err := c.RequestStream.Close()
	c.writeAccess.Unlock()
	c.closeOnce.Do(func() { c.parent.release(c.keepSession) })
	return err
}

func (c *http3Stream) LocalAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *http3Stream) RemoteAddr() net.Addr {
	return M.Socksaddr{}
}
