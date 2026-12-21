package dns

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"

	mDNS "github.com/miekg/dns"
)

type taggedTransport struct {
	adapter.DNSTransport
	tag string
}

func (t taggedTransport) Tag() string { return t.tag }

func TestFailFast(t *testing.T) {
	var f failFast
	remote, direct := taggedTransport{tag: "remote"}, taggedTransport{tag: "direct"}
	fast := adapter.DNSQueryOptions{FailFast: true}
	timedOut, cancelTimeout := context.WithTimeout(context.Background(), 0)
	defer cancelTimeout()
	<-timedOut.Done()

	// a query of another kind that got no answer pauses nothing
	f.note(timedOut, nil, remote, adapter.DNSQueryOptions{}, context.DeadlineExceeded)
	if err := f.check(remote); err != nil {
		t.Fatal("paused by a query that is not FailFast: ", err)
	}
	// the asker gave up: nothing is known about the server
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	f.note(gone, nil, remote, fast, context.Canceled)
	f.note(gone, nil, remote, fast, errors.New("use of closed network connection"))
	if err := f.check(remote); err != nil {
		t.Fatal("paused though the asker gave up: ", err)
	}
	// an answer that the name does not exist is an answer
	f.note(timedOut, nil, remote, fast, RcodeError(mDNS.RcodeNameError))
	if err := f.check(remote); err != nil {
		t.Fatal("paused by NXDOMAIN: ", err)
	}
	// no answer to a FailFast query: that server is paused, the other is not
	f.note(timedOut, nil, remote, fast, context.DeadlineExceeded)
	if err := f.check(remote); !errors.Is(err, ErrServerPaused) {
		t.Fatal("not paused after a timeout: ", err)
	}
	if err := f.check(direct); err != nil {
		t.Fatal("the other server is paused: ", err)
	}
	// an answer to any query ends the pause
	f.note(context.Background(), nil, remote, adapter.DNSQueryOptions{}, nil)
	if err := f.check(remote); err != nil {
		t.Fatal("still paused after an answer: ", err)
	}
	// a pause ends by itself, and with the cache
	f.note(timedOut, nil, remote, fast, context.DeadlineExceeded)
	f.until["remote"] = time.Now().Add(-time.Second)
	if err := f.check(remote); err != nil {
		t.Fatal("paused after its time: ", err)
	}
	// tried again without an answer: the pause doubles, up to the longest
	for _, want := range []time.Duration{2 * failFastPause, 4 * failFastPause, failFastLongest, failFastLongest} {
		f.until["remote"] = time.Now().Add(-time.Second)
		if err := f.check(remote); err != nil {
			t.Fatal(err)
		}
		f.note(timedOut, nil, remote, fast, context.DeadlineExceeded)
		if got := f.pause["remote"]; got != min(want, failFastLongest) {
			t.Fatalf("pause %v, want %v", got, want)
		}
	}
	// queries that were on their way together count once
	f.note(timedOut, nil, remote, fast, context.DeadlineExceeded)
	if got := f.pause["remote"]; got != failFastLongest {
		t.Fatalf("pause %v after a second failure of the same round", got)
	}
	// an answer forgets the pause
	f.note(context.Background(), nil, remote, adapter.DNSQueryOptions{}, nil)
	f.note(timedOut, nil, remote, fast, context.DeadlineExceeded)
	if got := f.pause["remote"]; got != failFastPause {
		t.Fatalf("pause %v after an answer, want %v", got, failFastPause)
	}
	f.reset()
	if err := f.check(remote); err != nil {
		t.Fatal("paused after reset: ", err)
	}
}
