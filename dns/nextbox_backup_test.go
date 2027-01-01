package dns

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"

	mDNS "github.com/miekg/dns"
)

// scriptedTransport answers, or waits for its context and gives its error.
type scriptedTransport struct {
	adapter.DNSTransport
	tag    string
	answer bool
	rcode  int
	asked  atomic.Int32
}

func (t *scriptedTransport) Tag() string { return t.tag }

func (t *scriptedTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	t.asked.Add(1)
	if t.rcode != 0 {
		return nil, RcodeError(t.rcode)
	}
	if t.answer {
		return &mDNS.Msg{MsgHdr: mDNS.MsgHdr{Id: message.Id, Response: true}, Question: message.Question}, nil
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

type transportsByTag map[string]adapter.DNSTransport

func (m transportsByTag) Transport(tag string) (adapter.DNSTransport, bool) {
	t, loaded := m[tag]
	return t, loaded
}

// the rest of adapter.DNSTransportManager is not used by the client
type testTransportManager struct {
	adapter.DNSTransportManager
	transportsByTag
}

func (m testTransportManager) Transport(tag string) (adapter.DNSTransport, bool) {
	return m.transportsByTag.Transport(tag)
}

type warnings struct {
	logger.ContextLogger
	lines []string
}

func (w *warnings) Warn(args ...any) {
	line := ""
	for _, arg := range args {
		switch v := arg.(type) {
		case string:
			line += v
		case error:
			line += v.Error()
		case time.Duration:
			line += v.String()
		}
	}
	w.lines = append(w.lines, line)
}

func backupClient(log *warnings, backups map[string]string, transports ...*scriptedTransport) *Client {
	byTag := transportsByTag{}
	for _, t := range transports {
		byTag[t.tag] = t
	}
	c := &Client{logger: log}
	c.setBackups(backups, testTransportManager{transportsByTag: byTag})
	return c
}

func TestBackupServer(t *testing.T) {
	query := &mDNS.Msg{Question: []mDNS.Question{{Name: "example.com.", Qtype: mDNS.TypeA, Qclass: mDNS.ClassINET}}}
	ask := func(c *Client, transport adapter.DNSTransport, options adapter.DNSQueryOptions, timeout time.Duration) (*mDNS.Msg, error, time.Duration) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		at := time.Now()
		response, err := c.exchangeWithBackup(ctx, transport, query, options)
		return response, err, time.Since(at)
	}

	t.Run("the backup answers when the server does not", func(t *testing.T) {
		log := &warnings{}
		remote, backup := &scriptedTransport{tag: "remote"}, &scriptedTransport{tag: "backup", answer: true}
		c := backupClient(log, map[string]string{"remote": "backup"}, remote, backup)
		response, err, took := ask(c, remote, adapter.DNSQueryOptions{}, 600*time.Millisecond)
		if err != nil || response == nil {
			t.Fatalf("no answer through the backup: %v", err)
		}
		// the server had half of the time
		if took < 250*time.Millisecond || took > 450*time.Millisecond {
			t.Errorf("took %v, want about 300ms", took)
		}
		// the next query does not wait for the server: it is left alone
		_, err, took = ask(c, remote, adapter.DNSQueryOptions{}, 600*time.Millisecond)
		if err != nil || took > 100*time.Millisecond {
			t.Errorf("the second query: %v after %v", err, took)
		}
		if remote.asked.Load() != 1 || backup.asked.Load() != 2 {
			t.Errorf("asked: the server %d, the backup %d; want 1 and 2", remote.asked.Load(), backup.asked.Load())
		}
		if len(log.lines) != 1 || log.lines[0] != "DNS server remote did not answer (context deadline exceeded): its backup backup is asked for 30s" {
			t.Errorf("log: %q", log.lines)
		}
	})

	t.Run("an answer is not asked again elsewhere", func(t *testing.T) {
		remote, backup := &scriptedTransport{tag: "remote", rcode: mDNS.RcodeNameError}, &scriptedTransport{tag: "backup", answer: true}
		c := backupClient(&warnings{}, map[string]string{"remote": "backup"}, remote, backup)
		response, err, _ := ask(c, remote, adapter.DNSQueryOptions{}, 600*time.Millisecond)
		if err != nil || response == nil || response.Rcode != mDNS.RcodeNameError {
			t.Fatalf("got %v, %v; want the server's NXDOMAIN", response, err)
		}
		if backup.asked.Load() != 0 {
			t.Error("the backup was asked after an answer")
		}
	})

	t.Run("neither answers", func(t *testing.T) {
		log := &warnings{}
		remote, backup := &scriptedTransport{tag: "remote"}, &scriptedTransport{tag: "backup"}
		c := backupClient(log, map[string]string{"remote": "backup"}, remote, backup)
		_, err, took := ask(c, remote, adapter.DNSQueryOptions{}, 400*time.Millisecond)
		if !errors.Is(err, context.DeadlineExceeded) || took < 350*time.Millisecond {
			t.Fatalf("got %v after %v; want the timeout", err, took)
		}
		// the server is left alone, the backup is asked each time (nobody else is there)
		_, err, _ = ask(c, remote, adapter.DNSQueryOptions{}, 200*time.Millisecond)
		if err == nil || remote.asked.Load() != 1 || backup.asked.Load() != 2 {
			t.Errorf("second query: %v; asked the server %d, the backup %d", err, remote.asked.Load(), backup.asked.Load())
		}
		want := []string{
			"DNS server remote did not answer (context deadline exceeded): its backup backup is asked for 30s",
			"DNS server remote did not answer, nor did its backup backup (context deadline exceeded)",
		}
		if len(log.lines) != 2 || log.lines[0] != want[0] || log.lines[1] != want[1] {
			t.Errorf("log: %q", log.lines)
		}
	})

	t.Run("a lookup before routing does not wait for either", func(t *testing.T) {
		log := &warnings{}
		remote, backup := &scriptedTransport{tag: "remote"}, &scriptedTransport{tag: "backup"}
		c := backupClient(log, map[string]string{"remote": "backup"}, remote, backup)
		fast := adapter.DNSQueryOptions{FailFast: true}
		ask(c, remote, fast, 300*time.Millisecond)
		_, err, took := ask(c, remote, fast, 300*time.Millisecond)
		if !errors.Is(err, ErrServerPaused) || took > 50*time.Millisecond {
			t.Errorf("got %v after %v; want both left alone", err, took)
		}
		if len(log.lines) != 2 || log.lines[1] != "DNS server backup did not answer (context deadline exceeded): for 30s the names it would have resolved before routing are left to the outbound" {
			t.Errorf("log: %q", log.lines)
		}
	})

	t.Run("without a backup nothing changes", func(t *testing.T) {
		remote := &scriptedTransport{tag: "remote"}
		c := backupClient(&warnings{}, nil, remote)
		for i := 0; i < 2; i++ {
			_, err, took := ask(c, remote, adapter.DNSQueryOptions{}, 200*time.Millisecond)
			if !errors.Is(err, context.DeadlineExceeded) || took < 150*time.Millisecond {
				t.Errorf("got %v after %v", err, took)
			}
		}
		if remote.asked.Load() != 2 {
			t.Errorf("asked %d times, want each time", remote.asked.Load())
		}
	})

	t.Run("the asker gives up", func(t *testing.T) {
		log := &warnings{}
		remote, backup := &scriptedTransport{tag: "remote"}, &scriptedTransport{tag: "backup", answer: true}
		c := backupClient(log, map[string]string{"remote": "backup"}, remote, backup)
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(50*time.Millisecond, cancel)
		_, err := c.exchangeWithBackup(ctx, remote, query, adapter.DNSQueryOptions{})
		if !errors.Is(err, context.Canceled) || backup.asked.Load() != 0 || len(log.lines) != 0 {
			t.Errorf("got %v; the backup asked %d times; log %q", err, backup.asked.Load(), log.lines)
		}
		if c.failFast.check(remote) != nil {
			t.Error("the server is left alone though nothing is known about it")
		}
	})

	t.Run("options that name a server which is not there", func(t *testing.T) {
		remote := &scriptedTransport{tag: "remote"}
		for _, backups := range []map[string]string{{"remote": "nowhere"}, {"nowhere": "remote"}, {"remote": "remote"}} {
			if err := backupClient(&warnings{}, backups, remote).checkBackups(); err == nil {
				t.Errorf("%v was accepted", backups)
			}
		}
	})

	t.Run("backups that lead back to a server", func(t *testing.T) {
		servers := []*scriptedTransport{{tag: "A"}, {tag: "B"}, {tag: "C"}, {tag: "D"}}
		for _, loop := range []struct {
			backups map[string]string
			want    string
		}{
			{map[string]string{"A": "B", "B": "A"}, "DNS backups lead back to A: A -> B -> A"},
			{map[string]string{"A": "B", "B": "C", "C": "A"}, "DNS backups lead back to A: A -> B -> C -> A"},
			// the loop is not where the chain begins
			{map[string]string{"A": "D", "D": "C", "C": "D"}, "DNS backups lead back to D: A -> D -> C -> D"},
		} {
			err := backupClient(&warnings{}, loop.backups, servers...).checkBackups()
			if err == nil || err.Error() != loop.want {
				t.Errorf("%v: %v, want %q", loop.backups, err, loop.want)
			}
		}
		for _, backups := range []map[string]string{
			{"A": "B", "B": "C", "C": "D"},
			// one backup for two servers is no loop
			{"A": "C", "B": "C"},
		} {
			if err := backupClient(&warnings{}, backups, servers...).checkBackups(); err != nil {
				t.Errorf("%v was refused: %v", backups, err)
			}
		}
	})
}

// addressTransport answers with its address for a second, or not at all.
type addressTransport struct {
	adapter.DNSTransport
	tag     string
	address string
	silent  atomic.Bool
	asked   atomic.Int32
}

func (t *addressTransport) Tag() string { return t.tag }

func (t *addressTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	t.asked.Add(1)
	if t.silent.Load() {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return &mDNS.Msg{MsgHdr: mDNS.MsgHdr{Id: message.Id, Response: true}, Question: message.Question, Answer: []mDNS.RR{
		&mDNS.A{Hdr: mDNS.RR_Header{Name: message.Question[0].Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 1}, A: net.ParseIP(t.address)},
	}}, nil
}

// The refresh of an answer that is served past its time goes to the backup
// when the server does not answer, as a query that waits for its answer does.
func TestOptimisticRefreshAsksBackup(t *testing.T) {
	remote, backup := &addressTransport{tag: "remote", address: "192.0.2.1"}, &addressTransport{tag: "backup", address: "192.0.2.2"}
	c := NewClient(ClientOptions{Context: context.Background(), Timeout: 400 * time.Millisecond, OptimisticTimeout: time.Hour})
	c.setBackups(map[string]string{"remote": "backup"}, testTransportManager{transportsByTag: transportsByTag{"remote": remote, "backup": backup}})
	ask := func() (string, time.Duration) {
		query := &mDNS.Msg{MsgHdr: mDNS.MsgHdr{Id: 7, RecursionDesired: true}, Question: []mDNS.Question{{Name: "example.com.", Qtype: mDNS.TypeA, Qclass: mDNS.ClassINET}}}
		at := time.Now()
		response, err := c.Exchange(context.Background(), remote, query, adapter.DNSQueryOptions{}, nil)
		if err != nil || len(response.Answer) != 1 {
			t.Fatalf("no answer: %v, %v", response, err)
		}
		return response.Answer[0].(*mDNS.A).A.String(), time.Since(at)
	}
	if address, _ := ask(); address != "192.0.2.1" {
		t.Fatalf("the first answer is %s", address)
	}
	time.Sleep(1200 * time.Millisecond) // the answer's second is over
	remote.silent.Store(true)
	// the old answer at once, and a refresh behind it
	if address, took := ask(); address != "192.0.2.1" || took > 100*time.Millisecond {
		t.Fatalf("past its time: %s after %v, want the old answer at once", address, took)
	}
	// the server has half of the 400ms, then the backup is asked
	deadline := time.Now().Add(3 * time.Second)
	for {
		time.Sleep(100 * time.Millisecond)
		address, _ := ask()
		if address == "192.0.2.2" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("still %s after 3s; asked the server %d times, the backup %d times", address, remote.asked.Load(), backup.asked.Load())
		}
	}
	if c.failFast.check(remote) == nil {
		t.Error("the server that did not answer the refresh is not left alone")
	}
}
