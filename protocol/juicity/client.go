//go:build with_quic

package juicity

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	C "github.com/sagernet/sing-box/constant"
	qtls "github.com/sagernet/sing-quic"
	congestion_meta1 "github.com/sagernet/sing-quic/congestion_meta1"
	congestion_meta2 "github.com/sagernet/sing-quic/congestion_meta2"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	aTLS "github.com/sagernet/sing/common/tls"
)

type clientOptions struct {
	Context           context.Context
	Dialer            N.Dialer
	ServerAddress     M.Socksaddr
	TLSConfig         aTLS.Config
	QUICOptions       qtls.QUICOptions
	UUID              [16]byte
	Password          string
	CongestionControl string
}

// client keeps the QUIC connection to the server and opens streams on it.
type client struct {
	ctx               context.Context
	dialer            N.Dialer
	serverAddr        M.Socksaddr
	tlsConfig         aTLS.Config
	quicConfig        *quic.Config
	uuid              [16]byte
	password          string
	congestionControl string

	access    sync.Mutex
	conn      *quicConnection
	pending   *offer
	closeIdle atomic.Bool
}

// offer is a QUIC connection being opened, shared by those who wait for it.
type offer struct {
	done      chan struct{}
	cancel    context.CancelCauseFunc
	conn      *quicConnection
	err       error
	discarded bool
}

func newClient(options clientOptions) (*client, error) {
	quicConfig := &quic.Config{
		DisablePathMTUDiscovery: !(runtime.GOOS == "windows" || runtime.GOOS == "linux" || runtime.GOOS == "android" || runtime.GOOS == "darwin"),
		// what juicity's own client asks for
		InitialStreamReceiveWindow:     2 * 1024 * 1024,
		MaxStreamReceiveWindow:         32 * 1024 * 1024,
		InitialConnectionReceiveWindow: 32 * 1024 * 1024,
		MaxConnectionReceiveWindow:     64 * 1024 * 1024,
		KeepAlivePeriod:                5 * time.Second,
		HandshakeIdleTimeout:           8 * time.Second,
	}
	qtls.ApplyQUICOptions(quicConfig, options.QUICOptions)
	switch options.CongestionControl {
	case "":
		options.CongestionControl = "bbr"
	case "cubic", "new_reno", "bbr":
	default:
		return nil, E.New("unknown congestion control algorithm: ", options.CongestionControl)
	}
	ctx := options.Context
	if ctx == nil {
		ctx = context.Background()
	}
	return &client{
		ctx:               ctx,
		dialer:            options.Dialer,
		serverAddr:        options.ServerAddress,
		tlsConfig:         options.TLSConfig,
		quicConfig:        quicConfig,
		uuid:              options.UUID,
		password:          options.Password,
		congestionControl: options.CongestionControl,
	}, nil
}

// connection gives the QUIC connection to open a stream on, opening one when
// there is none. A connection being opened is shared; it belongs to the
// client and not to whoever asked first, so one caller giving up does not
// end it for the others.
func (c *client) connection(ctx context.Context) (*quicConnection, error) {
	c.access.Lock()
	conn := c.conn
	if conn != nil && conn.active() {
		c.access.Unlock()
		return conn, nil
	}
	pending := c.pending
	if pending == nil {
		dialCtx, cancel := context.WithCancelCause(c.ctx)
		pending = &offer{done: make(chan struct{}), cancel: cancel}
		c.pending = pending
		go c.open(pending, dialCtx)
	}
	c.access.Unlock()
	select {
	case <-pending.done:
		return pending.conn, pending.err
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

func (c *client) open(pending *offer, ctx context.Context) {
	dialCtx, cancelTimeout := context.WithTimeout(ctx, C.TCPTimeout)
	conn, err := c.dial(dialCtx)
	cancelTimeout()
	pending.cancel(nil)
	c.access.Lock()
	if pending.discarded {
		if err == nil {
			err = os.ErrClosed
		}
		pending.err = err
	} else {
		pending.conn, pending.err = conn, err
		if err == nil {
			c.conn = conn
		}
	}
	if c.pending == pending {
		c.pending = nil
	}
	discard := pending.discarded && conn != nil
	close(pending.done)
	c.access.Unlock()
	if discard {
		conn.closeWithError(os.ErrClosed)
	}
}

func (c *client) dial(ctx context.Context) (*quicConnection, error) {
	udpConn, err := c.dialer.DialContext(ctx, N.NetworkUDP, c.serverAddr)
	if err != nil {
		return nil, err
	}
	quicConn, err := qtls.Dial(ctx, udpConn, c.tlsConfig, c.quicConfig, nil)
	if err != nil {
		udpConn.Close()
		return nil, E.Cause(err, "open connection")
	}
	c.setCongestion(quicConn)
	conn := &quicConnection{
		quicConn:  quicConn,
		rawConn:   udpConn,
		done:      make(chan struct{}),
		closeIdle: &c.closeIdle,
	}
	// The server answers nothing to this; streams may be opened at once. A
	// server that does not accept it closes the connection.
	go func() {
		authErr := c.authenticate(quicConn)
		if authErr != nil {
			conn.closeWithError(E.Cause(authErr, "authenticate"))
		}
	}()
	return conn, nil
}

func (c *client) setCongestion(conn *quic.Conn) {
	timeFunc := ntp.TimeFuncFromContext(c.ctx)
	if timeFunc == nil {
		timeFunc = time.Now
	}
	initialPacketSize := conn.InitialPacketSize()
	switch c.congestionControl {
	case "cubic":
		conn.SetCongestionControl(congestion_meta1.NewCubicSender(congestion_meta1.DefaultClock{TimeFunc: timeFunc}, initialPacketSize, false))
	case "new_reno":
		conn.SetCongestionControl(congestion_meta1.NewCubicSender(congestion_meta1.DefaultClock{TimeFunc: timeFunc}, initialPacketSize, true))
	case "bbr":
		conn.SetCongestionControl(congestion_meta2.NewBbrSenderWithProfile(initialPacketSize, congestion_meta2.ProfileStandard))
	}
}

func (c *client) authenticate(conn *quic.Conn) error {
	stream, err := conn.OpenUniStream()
	if err != nil {
		return E.Cause(err, "open stream")
	}
	state := conn.ConnectionState()
	token, err := state.TLS.ExportKeyingMaterial(string(c.uuid[:]), []byte(c.password), 32)
	if err != nil {
		return E.Cause(err, "export keying material")
	}
	request := buf.NewSize(authenticateLen)
	defer request.Release()
	request.WriteByte(protocolVersion)
	request.WriteByte(commandAuthenticate)
	request.Write(c.uuid[:])
	request.Write(token)
	// The stream stays open with the connection, as juicity's client leaves
	// it.
	_, err = stream.Write(request.Bytes())
	return err
}

// openStream opens a stream for one proxied connection. A server lets only
// so many streams be open on a connection; when that is reached the
// connection takes no new ones and the next is opened on a new connection.
func (c *client) openStream(ctx context.Context) (*quic.Stream, *quicConnection, error) {
	for {
		conn, err := c.connection(ctx)
		if err != nil {
			return nil, nil, err
		}
		if !conn.acquire() {
			continue
		}
		stream, err := conn.quicConn.OpenStream()
		if err == nil {
			return stream, conn, nil
		}
		var limitReached *quic.StreamLimitReachedError
		full := errors.As(err, &limitReached)
		if full {
			c.access.Lock()
			if c.conn == conn {
				c.conn = nil
			}
			c.access.Unlock()
			conn.retire()
		}
		conn.release(false)
		if !full {
			return nil, nil, qtls.WrapError(err)
		}
	}
}

func (c *client) dialConn(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	stream, conn, err := c.openStream(ctx)
	if err != nil {
		return nil, err
	}
	return &streamConn{
		Stream:      stream,
		parent:      conn,
		destination: destination,
		keepSession: qtls.KeepSessionFromContext(ctx),
	}, nil
}

func (c *client) listenPacket(ctx context.Context, destination M.Socksaddr) (*packetConn, error) {
	stream, conn, err := c.openStream(ctx)
	if err != nil {
		return nil, err
	}
	return &packetConn{
		Stream:      stream,
		parent:      conn,
		destination: destination,
		keepSession: qtls.KeepSessionFromContext(ctx),
	}, nil
}

func (c *client) closeWithError(err error) {
	c.access.Lock()
	conn := c.conn
	c.conn = nil
	pending := c.pending
	if pending != nil {
		pending.discarded = true
	}
	c.access.Unlock()
	if pending != nil {
		pending.cancel(err)
	}
	if conn != nil {
		conn.closeWithError(err)
	}
}

func (c *client) setKeepIdleConnections(keep bool) {
	c.closeIdle.Store(!keep)
	if !keep {
		c.closeIdleConnections()
	}
}

func (c *client) closeIdleConnections() {
	c.access.Lock()
	conn := c.conn
	c.access.Unlock()
	if conn != nil {
		conn.closeIfIdle()
	}
}

// quicConnection is one QUIC connection to the server with the count of the
// streams open on it.
type quicConnection struct {
	quicConn  *quic.Conn
	rawConn   io.Closer
	closeIdle *atomic.Bool

	access  sync.Mutex
	done    chan struct{}
	err     error
	streams int
	retired bool // takes no new streams, closed when the last one ends
}

func (c *quicConnection) active() bool {
	select {
	case <-c.quicConn.Context().Done():
		return false
	case <-c.done:
		return false
	default:
	}
	c.access.Lock()
	defer c.access.Unlock()
	return !c.retired
}

func (c *quicConnection) acquire() bool {
	c.access.Lock()
	defer c.access.Unlock()
	select {
	case <-c.done:
		return false
	default:
	}
	if c.retired {
		return false
	}
	c.streams++
	return true
}

func (c *quicConnection) release(keepSession bool) {
	c.access.Lock()
	c.streams--
	closed := c.streams == 0 && (c.retired || (c.closeIdle.Load() && !keepSession)) && c.markClosedLocked(os.ErrClosed)
	c.access.Unlock()
	if closed {
		c.closeTransport()
	}
}

func (c *quicConnection) retire() {
	c.access.Lock()
	c.retired = true
	c.access.Unlock()
}

func (c *quicConnection) closeIfIdle() {
	c.access.Lock()
	closed := c.streams == 0 && c.markClosedLocked(os.ErrClosed)
	c.access.Unlock()
	if closed {
		c.closeTransport()
	}
}

func (c *quicConnection) markClosedLocked(err error) bool {
	select {
	case <-c.done:
		return false
	default:
	}
	c.err = err
	close(c.done)
	return true
}

func (c *quicConnection) closeWithError(err error) {
	c.access.Lock()
	closed := c.markClosedLocked(err)
	c.access.Unlock()
	if closed {
		c.closeTransport()
	}
}

func (c *quicConnection) closeTransport() {
	_ = c.quicConn.CloseWithError(0, "")
	_ = c.rawConn.Close()
}

// failure is why reads and writes on a stream stopped: what closed the
// connection, when that is known, says more than QUIC's own error.
func (c *quicConnection) failure(err error) error {
	if err == nil {
		return nil
	}
	c.access.Lock()
	cause := c.err
	c.access.Unlock()
	if cause != nil && cause != os.ErrClosed {
		return cause
	}
	return qtls.WrapError(err)
}
