package v2rayxhttp

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/sagernet/sing/common/baderror"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// baseConn is the download half and the life of a connection; the upload
// half is streamConn or packetConn.
type baseConn struct {
	client *Client
	lane   lane
	// downloadLane is lane unless the download comes from another server
	downloadLane lane
	ctx          context.Context
	cancel       context.CancelCauseFunc
	onFail       func(err error)

	access  sync.Mutex
	created chan struct{} // closed when the download answered or failed
	body    io.ReadCloser
	done    func()
	err     error
	closed  bool
}

// download sends the request whose response is the download and hands the
// response to Read.
func (c *baseConn) download(request *http.Request, responseTimeout time.Duration) {
	timer := time.AfterFunc(responseTimeout, func() {
		c.fail(os.ErrDeadlineExceeded)
	})
	response, done, err := c.downloadLane.RoundTrip(c.ctx, request)
	timer.Stop()
	if err == nil && response.StatusCode != http.StatusOK {
		response.Body.Close()
		done()
		err = E.New("unexpected status: ", response.Status)
	}
	if err != nil {
		c.fail(err)
		close(c.created)
		return
	}
	c.access.Lock()
	if c.closed || c.err != nil {
		response.Body.Close()
		done()
	} else {
		c.body = response.Body
		c.done = done
	}
	close(c.created)
	c.access.Unlock()
}

// streamUpload sends the upload request of stream-up. Its response says
// nothing and only ends with the upload; the server may send filler on it.
func (c *baseConn) streamUpload(request *http.Request) {
	response, done, err := c.lane.RoundTrip(c.ctx, request)
	if err != nil {
		c.fail(E.Cause(err, "upload"))
		return
	}
	if response.StatusCode != http.StatusOK {
		err = E.New("upload: unexpected status: ", response.Status)
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	done()
	if err != nil {
		c.fail(err)
	}
}

// fail ends the connection because a request of it failed.
func (c *baseConn) fail(err error) {
	c.access.Lock()
	if c.closed || c.err != nil {
		if c.err == nil {
			c.err = err
		}
		c.access.Unlock()
		return
	}
	c.err = err
	body, done := c.body, c.done
	c.access.Unlock()
	c.cancel(err)
	if body != nil {
		body.Close()
		done()
	}
	if c.onFail != nil {
		c.onFail(err)
	}
}

func (c *baseConn) Read(p []byte) (int, error) {
	select {
	case <-c.created:
	case <-c.ctx.Done():
		return 0, c.wrapError(context.Cause(c.ctx))
	}
	c.access.Lock()
	body, err := c.body, c.err
	c.access.Unlock()
	if body == nil {
		if err == nil {
			err = net.ErrClosed
		}
		return 0, c.wrapError(err)
	}
	n, err := body.Read(p)
	return n, c.wrapError(err)
}

func (c *baseConn) wrapError(err error) error {
	if err == nil || err == io.EOF {
		return err
	}
	c.access.Lock()
	closed, failure := c.closed, c.err
	c.access.Unlock()
	if closed {
		return net.ErrClosed
	}
	if failure != nil {
		return failure
	}
	return baderror.WrapH2(err)
}

// close ends the connection; it reports whether this call did it.
func (c *baseConn) close() bool {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return false
	}
	c.closed = true
	body, done, failed := c.body, c.done, c.err != nil
	c.access.Unlock()
	c.cancel(net.ErrClosed)
	c.lane.Close()
	if c.downloadLane != nil && c.downloadLane != c.lane {
		c.downloadLane.Close()
	}
	if body != nil && !failed {
		body.Close()
		done()
	}
	return true
}

func (c *baseConn) LocalAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *baseConn) RemoteAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *baseConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *baseConn) SetReadDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *baseConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *baseConn) NeedAdditionalReadDeadline() bool {
	return true
}

// streamConn uploads through the body of one request.
type streamConn struct {
	*baseConn
	writer *io.PipeWriter
}

var (
	_ net.Conn      = (*streamConn)(nil)
	_ N.WriteCloser = (*streamConn)(nil)
	_ net.Conn      = (*packetConn)(nil)
)

func (c *streamConn) Write(p []byte) (int, error) {
	n, err := c.writer.Write(p)
	return n, c.wrapError(err)
}

func (c *streamConn) CloseWrite() error {
	return c.writer.Close()
}

func (c *streamConn) Close() error {
	if c.close() {
		c.writer.CloseWithError(net.ErrClosed)
	}
	return nil
}

// packetConn uploads in numbered requests. Writes are gathered, so that many
// small writes become few requests, and the server puts the pieces back in
// order.
type packetConn struct {
	*baseConn
	sessionID string
	maxPost   int

	uploadAccess sync.Mutex
	wake         *sync.Cond
	buffer       []byte
	inFlight     int
	finished     bool // no more writes; the loop ends when the buffer is sent
}

// uploads in flight at a time; the server keeps up to 30 pieces that arrived
// ahead of their turn.
const maxConcurrentPosts = 8

// how long Close waits for what was written but not sent yet.
const closeFlushTimeout = 3 * time.Second

func newPacketConn(base *baseConn, sessionID string, maxPost int) *packetConn {
	conn := &packetConn{
		baseConn:  base,
		sessionID: sessionID,
		maxPost:   maxPost,
	}
	conn.wake = sync.NewCond(&conn.uploadAccess)
	// Whatever ends the connection wakes the writers and the loop.
	context.AfterFunc(base.ctx, func() {
		conn.uploadAccess.Lock()
		conn.wake.Broadcast()
		conn.uploadAccess.Unlock()
	})
	return conn
}

func (c *packetConn) Write(p []byte) (int, error) {
	var written int
	for len(p) > 0 {
		c.uploadAccess.Lock()
		for len(c.buffer) >= c.maxPost && !c.finished && c.ctx.Err() == nil {
			c.wake.Wait()
		}
		if c.finished || c.ctx.Err() != nil {
			c.uploadAccess.Unlock()
			err := context.Cause(c.ctx)
			if err == nil {
				err = net.ErrClosed
			}
			return written, c.wrapError(err)
		}
		n := min(len(p), c.maxPost-len(c.buffer))
		c.buffer = append(c.buffer, p[:n]...)
		c.wake.Broadcast()
		c.uploadAccess.Unlock()
		written += n
		p = p[n:]
	}
	return written, nil
}

func (c *packetConn) uploadLoop() {
	var (
		sequence int64
		lastPost time.Time
	)
	interval := time.Duration(pick(c.client.postInterval)) * time.Millisecond
	for {
		c.uploadAccess.Lock()
		for len(c.buffer) == 0 && !c.finished && c.ctx.Err() == nil {
			c.wake.Wait()
		}
		if c.ctx.Err() != nil || len(c.buffer) == 0 {
			c.uploadAccess.Unlock()
			return
		}
		c.uploadAccess.Unlock()

		// Waiting here, before the piece is taken, lets the writes of the
		// meantime go into the same request.
		if wait := interval - time.Since(lastPost); wait > 0 && !lastPost.IsZero() {
			select {
			case <-time.After(wait):
			case <-c.ctx.Done():
				return
			}
		}

		c.uploadAccess.Lock()
		for c.inFlight >= maxConcurrentPosts && c.ctx.Err() == nil {
			c.wake.Wait()
		}
		if c.ctx.Err() != nil {
			c.uploadAccess.Unlock()
			return
		}
		piece := c.buffer
		c.buffer = nil
		c.inFlight++
		c.wake.Broadcast()
		c.uploadAccess.Unlock()

		lastPost = time.Now()
		written := make(chan struct{})
		go c.post(strconv.FormatInt(sequence, 10), piece, written)
		sequence++
		// The next piece goes out once this one is on the wire, which keeps
		// the pieces in order without waiting for every answer.
		select {
		case <-written:
		case <-c.ctx.Done():
			return
		}
	}
}

func (c *packetConn) post(sequence string, piece []byte, written chan struct{}) {
	var writtenOnce sync.Once
	markWritten := func() { writtenOnce.Do(func() { close(written) }) }
	err := c.sendPiece(sequence, piece, markWritten)
	markWritten()
	c.uploadAccess.Lock()
	c.inFlight--
	c.wake.Broadcast()
	c.uploadAccess.Unlock()
	if err != nil {
		c.fail(E.Cause(err, "upload"))
	}
}

func (c *packetConn) sendPiece(sequence string, piece []byte, markWritten func()) error {
	ctx := httptrace.WithClientTrace(c.ctx, &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { markWritten() },
	})
	request, err := c.client.newRequest(ctx, c.client.upload, c.client.shape.uplinkMethod, c.sessionID, sequence, bytes.NewReader(piece), piece)
	if err != nil {
		return err
	}
	response, done, err := c.lane.RoundTrip(ctx, request)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	done()
	if response.StatusCode != http.StatusOK {
		return E.New("unexpected status: ", response.Status)
	}
	return nil
}

func (c *packetConn) Close() error {
	c.uploadAccess.Lock()
	if c.finished {
		c.uploadAccess.Unlock()
		return nil
	}
	c.finished = true
	c.wake.Broadcast()
	pending := len(c.buffer) > 0 || c.inFlight > 0
	c.uploadAccess.Unlock()
	if !pending || c.ctx.Err() != nil {
		c.close()
		return nil
	}
	// Something was written and is not sent yet: give it a moment, the
	// reading side is over either way.
	go func() {
		deadline := time.AfterFunc(closeFlushTimeout, func() { c.close() })
		c.uploadAccess.Lock()
		for (len(c.buffer) > 0 || c.inFlight > 0) && c.ctx.Err() == nil {
			c.wake.Wait()
		}
		c.uploadAccess.Unlock()
		deadline.Stop()
		c.close()
	}()
	return nil
}
