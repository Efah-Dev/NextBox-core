package v2rayxhttp

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// echoServer speaks the server side of XHTTP as far as the client needs it
// and sends back whatever a connection uploads.
type echoServer struct {
	t        *testing.T
	listener net.Listener
	server   *http.Server

	access   sync.Mutex
	sessions map[string]*echoSession
	remotes  map[string]int // requests per TCP connection
	requests int
	bad      []string
}

type echoSession struct {
	reader *io.PipeReader
	writer *io.PipeWriter

	access  sync.Mutex
	next    int
	waiting map[int][]byte
}

func newEchoServer(t *testing.T) *echoServer {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &echoServer{
		t:        t,
		listener: listener,
		sessions: make(map[string]*echoSession),
		remotes:  make(map[string]int),
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	s.server = &http.Server{Handler: http.HandlerFunc(s.serve), Protocols: protocols}
	go s.server.Serve(listener)
	t.Cleanup(func() { s.server.Close() })
	return s
}

func (s *echoServer) address() M.Socksaddr {
	return M.SocksaddrFromNet(s.listener.Addr())
}

func (s *echoServer) session(id string) *echoSession {
	s.access.Lock()
	defer s.access.Unlock()
	session := s.sessions[id]
	if session == nil {
		session = &echoSession{waiting: make(map[int][]byte)}
		session.reader, session.writer = io.Pipe()
		s.sessions[id] = session
	}
	return session
}

func (s *echoServer) complain(message string) {
	s.access.Lock()
	s.bad = append(s.bad, message)
	s.access.Unlock()
}

func (s *echoServer) serve(writer http.ResponseWriter, request *http.Request) {
	s.access.Lock()
	s.remotes[request.RemoteAddr]++
	s.requests++
	s.access.Unlock()

	if !strings.HasPrefix(request.URL.Path, "/xh/") {
		s.complain("path " + request.URL.Path)
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	referer, err := url.Parse(request.Header.Get("Referer"))
	if err != nil || referer.Path != "/xh/" {
		s.complain("referer " + request.Header.Get("Referer"))
	} else if padding := referer.Query().Get("x_padding"); len(padding) < 100 || len(padding) > 1000 || strings.Trim(padding, "X") != "" {
		s.complain("padding of " + strconv.Itoa(len(padding)))
	}
	if request.Host != "echo.test" {
		s.complain("host " + request.Host)
	}
	if !strings.Contains(request.Header.Get("User-Agent"), "Chrome/") {
		s.complain("user agent " + request.Header.Get("User-Agent"))
	}

	parts := strings.Split(strings.TrimPrefix(request.URL.Path, "/xh/"), "/")
	control := http.NewResponseController(writer)
	switch {
	case request.Method == http.MethodPost && parts[0] == "": // stream-one
		control.EnableFullDuplex()
		writer.WriteHeader(http.StatusOK)
		control.Flush()
		echo(writer, control, request.Body)
	case request.Method == http.MethodGet && len(parts) == 1: // the download of a session
		session := s.session(parts[0])
		writer.WriteHeader(http.StatusOK)
		control.Flush()
		go func() {
			<-request.Context().Done()
			session.reader.CloseWithError(io.ErrClosedPipe)
		}()
		echo(writer, control, session.reader)
	case request.Method == http.MethodPost && len(parts) == 1: // stream-up
		if request.Header.Get("Content-Type") != "application/grpc" {
			s.complain("stream-up content type " + request.Header.Get("Content-Type"))
		}
		session := s.session(parts[0])
		io.Copy(session.writer, request.Body)
		writer.WriteHeader(http.StatusOK)
	case request.Method == http.MethodPost && len(parts) == 2: // one piece of packet-up
		number, err := strconv.Atoi(parts[1])
		if err != nil {
			s.complain("sequence " + parts[1])
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		piece, _ := io.ReadAll(request.Body)
		session := s.session(parts[0])
		session.access.Lock()
		session.waiting[number] = piece
		for {
			next, ready := session.waiting[session.next]
			if !ready {
				break
			}
			delete(session.waiting, session.next)
			session.next++
			session.writer.Write(next)
		}
		session.access.Unlock()
		writer.WriteHeader(http.StatusOK)
	default:
		s.complain(request.Method + " " + request.URL.Path)
		writer.WriteHeader(http.StatusBadRequest)
	}
}

func echo(writer io.Writer, control *http.ResponseController, reader io.Reader) {
	buffer := make([]byte, 32*1024)
	for {
		n, err := reader.Read(buffer)
		if n > 0 {
			writer.Write(buffer[:n])
			control.Flush()
		}
		if err != nil {
			return
		}
	}
}

func (s *echoServer) check(t *testing.T) {
	t.Helper()
	s.access.Lock()
	defer s.access.Unlock()
	for _, message := range s.bad {
		t.Error("server saw a bad request: ", message)
	}
}

// newTestClient builds a client against the echo server; version 2 is HTTP/2
// without TLS, which the pool speaks to any connection its dialer gives it.
func newTestClient(t *testing.T, server *echoServer, version int, mode string, change func(c *Client, settings *reuse)) *Client {
	settings, err := newReuse(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{
		mode:         mode,
		headers:      requestHeaders(nil),
		grpcHeader:   true,
		padding:      rangeOr(nil, 100, 1000),
		postBytes:    rangeOr(nil, 1000000, 1000000),
		postInterval: rangeOr(nil, 30, 30),
	}
	client.requestURL = url.URL{Scheme: "http", Host: "echo.test", Path: "/xh/"}
	if change != nil {
		change(client, &settings)
	}
	if version == 1 {
		client.transport = newHTTP1Transport(N.SystemDialer, server.address())
	} else {
		client.transport = newHTTP2Transport(N.SystemDialer, server.address(), settings, 0, 0)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

// roundTrip uploads data in pieces of uneven size and expects it back.
func roundTrip(t *testing.T, conn net.Conn, size int) {
	t.Helper()
	data := make([]byte, size)
	rand.Read(data)
	failed := make(chan error, 1)
	go func() {
		rest := data
		for step := 1; len(rest) > 0; step++ {
			n := min(len(rest), 1+(step*7919)%60000)
			_, err := conn.Write(rest[:n])
			if err != nil {
				failed <- err
				return
			}
			rest = rest[n:]
		}
		failed <- nil
	}()
	got := make([]byte, size)
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(conn, got)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal("read: ", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("nothing came back in time")
	}
	if err := <-failed; err != nil {
		t.Fatal("write: ", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("what came back is not what was sent")
	}
}

func TestModes(t *testing.T) {
	for _, version := range []int{1, 2} {
		for _, mode := range []string{ModePacketUp, ModeStreamUp, ModeStreamOne} {
			t.Run("http"+strconv.Itoa(version)+" "+mode, func(t *testing.T) {
				server := newEchoServer(t)
				client := newTestClient(t, server, version, mode, nil)
				conn, err := client.DialContext(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				roundTrip(t, conn, 3*1024*1024)
				// and again on the same connection, after a pause
				time.Sleep(100 * time.Millisecond)
				roundTrip(t, conn, 70000)
				conn.Close()
				_, err = conn.Read(make([]byte, 1))
				if err == nil {
					t.Error("read after close gave no error")
				}
				_, err = conn.Write([]byte("late"))
				if err == nil {
					t.Error("write after close gave no error")
				}
				server.check(t)
			})
		}
	}
}

func TestManyConnections(t *testing.T) {
	for _, version := range []int{1, 2} {
		for _, mode := range []string{ModePacketUp, ModeStreamUp, ModeStreamOne} {
			t.Run("http"+strconv.Itoa(version)+" "+mode, func(t *testing.T) {
				server := newEchoServer(t)
				client := newTestClient(t, server, version, mode, nil)
				var group sync.WaitGroup
				for range 24 {
					group.Add(1)
					go func() {
						defer group.Done()
						conn, err := client.DialContext(context.Background())
						if err != nil {
							t.Error(err)
							return
						}
						defer conn.Close()
						roundTrip(t, conn, 300000)
					}()
				}
				group.Wait()
				server.check(t)
				if version == 2 {
					server.access.Lock()
					connections := len(server.remotes)
					server.access.Unlock()
					if connections > 3 {
						t.Errorf("%d HTTP/2 connections were opened, the default is up to 3", connections)
					}
				}
			})
		}
	}
}

// Small pieces and a low request limit: the uploads move from one HTTP/2
// connection to the next many times and still arrive whole and in order.
func TestConnectionsRetire(t *testing.T) {
	server := newEchoServer(t)
	client := newTestClient(t, server, 2, ModePacketUp, func(c *Client, settings *reuse) {
		c.postBytes = option.XHTTPRange{From: 2000, To: 5000}
		c.postInterval = option.XHTTPRange{From: 1, To: 1}
		settings.maxConnections = option.XHTTPRange{From: 1, To: 1}
		settings.maxRequestTimes = option.XHTTPRange{From: 7, To: 12}
	})
	conn, err := client.DialContext(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, conn, 600000)
	conn.Close()
	server.check(t)
	server.access.Lock()
	defer server.access.Unlock()
	if len(server.remotes) < 10 {
		t.Errorf("%d requests went over %d connections; a limit of 7 to 12 requests was set", server.requests, len(server.remotes))
	}
	for remote, count := range server.remotes {
		if count > 12 {
			t.Errorf("connection %s carried %d requests, the limit was 12", remote, count)
		}
	}
}

func TestConcurrencyLimit(t *testing.T) {
	server := newEchoServer(t)
	client := newTestClient(t, server, 2, ModeStreamOne, func(c *Client, settings *reuse) {
		*settings = reuse{maxConcurrency: option.XHTTPRange{From: 2, To: 2}}
	})
	var conns []net.Conn
	for range 6 {
		conn, err := client.DialContext(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
		roundTrip(t, conn, 1000)
	}
	server.access.Lock()
	connections := len(server.remotes)
	server.access.Unlock()
	if connections != 3 {
		t.Errorf("6 connections, 2 at a time on each: expected 3 HTTP/2 connections, got %d", connections)
	}
	for _, conn := range conns {
		conn.Close()
	}
	server.check(t)
}

func TestServerGone(t *testing.T) {
	for _, mode := range []string{ModePacketUp, ModeStreamUp, ModeStreamOne} {
		t.Run(mode, func(t *testing.T) {
			server := newEchoServer(t)
			client := newTestClient(t, server, 2, mode, nil)
			conn, err := client.DialContext(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			roundTrip(t, conn, 5000)
			server.server.Close()
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			result := make(chan error, 1)
			go func() {
				_, err := conn.Read(make([]byte, 1))
				result <- err
			}()
			select {
			case err := <-result:
				if err == nil {
					t.Error("read gave no error after the server went away")
				}
			case <-time.After(5 * time.Second):
				t.Error("read did not end after the server went away")
			}
			conn.Close()
		})
	}
}

func TestRefused(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusNotFound)
	})}
	go server.Serve(listener)
	defer server.Close()
	for _, mode := range []string{ModePacketUp, ModeStreamUp, ModeStreamOne} {
		client := &Client{mode: mode, headers: requestHeaders(nil), padding: rangeOr(nil, 100, 1000), postBytes: rangeOr(nil, 1000, 1000), postInterval: rangeOr(nil, 30, 30)}
		client.requestURL = url.URL{Scheme: "http", Host: "echo.test", Path: "/xh/"}
		client.transport = newHTTP1Transport(N.SystemDialer, M.SocksaddrFromNet(listener.Addr()))
		conn, err := client.DialContext(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		conn.Write([]byte("hello"))
		result := make(chan error, 1)
		go func() {
			_, err := conn.Read(make([]byte, 1))
			result <- err
		}()
		select {
		case err := <-result:
			if err == nil || !strings.Contains(err.Error(), "404") {
				t.Errorf("%s: expected the status in the error, got %v", mode, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: read did not end", mode)
		}
		conn.Close()
		client.Close()
	}
}

func TestNoLeak(t *testing.T) {
	server := newEchoServer(t)
	before := runtime.NumGoroutine()
	for _, version := range []int{1, 2} {
		for _, mode := range []string{ModePacketUp, ModeStreamUp, ModeStreamOne} {
			client := newTestClient(t, server, version, mode, nil)
			for range 10 {
				conn, err := client.DialContext(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				roundTrip(t, conn, 20000)
				conn.Close()
			}
			client.Close()
		}
	}
	server.server.Close()
	var after int
	for range 50 {
		time.Sleep(100 * time.Millisecond)
		after = runtime.NumGoroutine()
		if after <= before+2 {
			return
		}
	}
	buffer := make([]byte, 1<<20)
	t.Errorf("goroutines: %d before, %d after\n%s", before, after, buffer[:runtime.Stack(buffer, true)])
}

func TestOptions(t *testing.T) {
	var options option.V2RayTransportOptions
	err := json.Unmarshal([]byte(`{"type":"xhttp","path":"/x","mode":"packet-up","x_padding_bytes":"100-200","sc_max_each_post_bytes":5000,"xmux":{"max_concurrency":"16-32"}}`), &options)
	if err != nil {
		t.Fatal(err)
	}
	xhttp := options.XHTTPOptions
	if xhttp.Path != "/x" || xhttp.Mode != "packet-up" || *xhttp.XPaddingBytes != (option.XHTTPRange{From: 100, To: 200}) || *xhttp.ScMaxEachPostBytes != (option.XHTTPRange{From: 5000, To: 5000}) || *xhttp.Xmux.MaxConcurrency != (option.XHTTPRange{From: 16, To: 32}) {
		t.Errorf("read as %+v", xhttp)
	}
	content, err := json.Marshal(options)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{`"type":"xhttp"`, `"x_padding_bytes":"100-200"`, `"sc_max_each_post_bytes":5000`, `"max_concurrency":"16-32"`} {
		if !strings.Contains(string(content), part) {
			t.Errorf("written as %s, without %s", content, part)
		}
	}
	for _, bad := range []string{`"5-1"`, `"a"`, `-3`, `true`} {
		var value option.XHTTPRange
		if json.Unmarshal([]byte(bad), &value) == nil {
			t.Errorf("%s was taken as a range", bad)
		}
	}
	_, err = newReuse(&option.V2RayXHTTPXmuxOptions{MaxConcurrency: &option.XHTTPRange{From: 1, To: 1}, MaxConnections: &option.XHTTPRange{From: 1, To: 1}})
	if err == nil {
		t.Error("max_connections together with max_concurrency was accepted")
	}
}

func TestHeaders(t *testing.T) {
	if version := chromeVersion(time.Date(2026, 1, 20, 0, 0, 0, 0, time.UTC)); version != 144 {
		t.Error("2026-01-20: ", version)
	}
	if version := chromeVersion(time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)); version != 152 {
		t.Error("2026-12-18: ", version)
	}
	hint := clientHint(152)
	if strings.Count(hint, `;v="`) != 3 || !strings.Contains(hint, `"Google Chrome";v="152"`) || !strings.Contains(hint, `"Chromium";v="152"`) {
		t.Error(hint)
	}
	own := http.Header{}
	own.Set("User-Agent", "mine")
	own.Set("Accept", "text/plain")
	header := requestHeaders(own)
	if header.Get("User-Agent") != "mine" || header.Get("Accept") != "text/plain" || len(header["Sec-CH-UA"]) != 0 || header.Get("Sec-Fetch-Mode") != "cors" {
		t.Error(header)
	}
}
