package dns

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

// NextBox: the lookup made before routing ("resolve" with ignore_failure) may
// ask a DNS server that cannot be reached, for example one behind a proxy
// server that does not get to it. Every connection would then wait for the
// timeout before it goes on by its name. A server that did not answer such a
// query is therefore left alone for a while: queries marked FailFast fail at
// once meanwhile, all other queries are sent as ever. The pause is
// failFastPause at first and doubles each time the server is tried again and
// still does not answer, up to failFastLongest.
const (
	failFastPause   = 30 * time.Second
	failFastLongest = 2 * time.Minute
)

// ErrServerPaused is what a FailFast query gets while its server is paused.
var ErrServerPaused = E.New("DNS server did not answer a moment ago")

type failFast struct {
	access sync.Mutex
	until  map[string]time.Time
	pause  map[string]time.Duration // the last pause of a server that has not answered since
	// when the log last said that a server and its backups all gave no answer
	allTold map[string]time.Time
}

// check tells whether the transport is paused.
func (f *failFast) check(transport adapter.DNSTransport) error {
	f.access.Lock()
	defer f.access.Unlock()
	until, paused := f.until[transport.Tag()]
	if !paused {
		return nil
	}
	if time.Now().After(until) {
		delete(f.until, transport.Tag()) // its pause is kept: the next one is longer
		return nil
	}
	return ErrServerPaused
}

// note takes the outcome of a query sent to the transport. An answer (also
// one saying that the name does not exist) ends a pause; no answer starts
// one when the query may do without this server (pausable: a FailFast query,
// or a server with a backup, whose tag is given then), unless the asker
// itself gave up (ctx is the asker's context, with the query's timeout).
func (f *failFast) note(ctx context.Context, log logger.ContextLogger, transport adapter.DNSTransport, pausable bool, backup string, err error) {
	if err != nil {
		if _, answered := errors.AsType[RcodeError](err); answered {
			err = nil
		}
	}
	tag := transport.Tag()
	f.access.Lock()
	if err == nil {
		if len(f.pause) > 0 {
			delete(f.until, tag)
			delete(f.pause, tag)
		}
		f.access.Unlock()
		return
	}
	if !pausable || errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		f.access.Unlock()
		return
	}
	if _, already := f.until[tag]; already {
		// several queries were on their way together
		f.access.Unlock()
		return
	}
	if f.until == nil {
		f.until = make(map[string]time.Time)
		f.pause = make(map[string]time.Duration)
	}
	pause := failFastPause
	if last := f.pause[tag]; last > 0 {
		pause = min(2*last, failFastLongest)
	}
	f.pause[tag] = pause
	f.until[tag] = time.Now().Add(pause)
	f.access.Unlock()
	if log == nil {
		return
	}
	if backup != "" {
		log.Warn("DNS server ", tag, " did not answer (", err, "): its backup ", backup, " is asked for ", pause)
	} else {
		log.Warn("DNS server ", tag, " did not answer (", err, "): for ", pause, " the names it would have resolved before routing are left to the outbound")
	}
}

// noteAll takes that a server and the backups after it all gave no answer:
// said in the log, once in failFastPause.
func (f *failFast) noteAll(log logger.ContextLogger, first, last string, err error) {
	f.access.Lock()
	told := f.allTold[first]
	now := time.Now()
	if now.Sub(told) < failFastPause {
		f.access.Unlock()
		return
	}
	if f.allTold == nil {
		f.allTold = make(map[string]time.Time)
	}
	f.allTold[first] = now
	f.access.Unlock()
	if log != nil {
		log.Warn("DNS server ", first, " did not answer, nor did its backup ", last, " (", err, ")")
	}
}

func (f *failFast) reset() {
	f.access.Lock()
	f.until, f.pause, f.allTold = nil, nil, nil
	f.access.Unlock()
}
