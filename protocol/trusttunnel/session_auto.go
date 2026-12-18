package trusttunnel

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// autoSession chooses between HTTP/3 and HTTP/2 as the specification
// describes it: HTTP/3 is tried, HTTP/2 as well once that took a second or
// failed, and what gets through first is used from then on. When the chosen
// one has no connection to the endpoint any more, the two are tried again in
// the same manner, the chosen one first.
type autoSession struct {
	http3 session
	http2 session
	delay time.Duration

	access sync.Mutex
	chosen session
}

func newAutoSession(http3 session, http2 session) *autoSession {
	return &autoSession{http3: http3, http2: http2, delay: time.Second}
}

// answered says whether an error is the endpoint's own answer, which means
// the way to it works.
func answered(err error) bool {
	var answer *answerError
	return errors.As(err, &answer)
}

func (s *autoSession) choose(from session, unless session) {
	s.access.Lock()
	if unless == nil || s.chosen == unless {
		s.chosen = from
	}
	s.access.Unlock()
}

func (s *autoSession) open(ctx context.Context, authority string, application string) (net.Conn, error) {
	s.access.Lock()
	chosen := s.chosen
	s.access.Unlock()
	if chosen != nil && chosen.connected() {
		conn, err := chosen.open(ctx, authority, application)
		if err == nil || answered(err) || ctx.Err() != nil {
			return conn, err
		}
	}
	first, second := s.http3, s.http2
	if chosen == s.http2 {
		first, second = s.http2, s.http3
	}

	type result struct {
		conn net.Conn
		err  error
		from session
	}
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan result, 2)
	try := func(from session) {
		go func() {
			conn, err := from.open(raceCtx, authority, application)
			results <- result{conn, err, from}
		}()
	}
	try(first)
	pending, secondStarted := 1, false
	timer := time.NewTimer(s.delay)
	defer timer.Stop()
	startSecond := func() {
		if !secondStarted {
			secondStarted = true
			pending++
			try(second)
		}
	}
	var lastErr error
	for {
		select {
		case <-timer.C:
			startSecond()
		case outcome := <-results:
			pending--
			if outcome.err == nil || answered(outcome.err) {
				s.choose(outcome.from, nil)
				if pending > 0 {
					// the other one may still get through: it is not needed
					go func() {
						if late := <-results; late.conn != nil {
							late.conn.Close()
						}
					}()
				}
				return outcome.conn, outcome.err
			}
			if outcome.from == second || lastErr == nil {
				lastErr = outcome.err
			}
			startSecond()
			if pending == 0 {
				return nil, lastErr
			}
		case <-ctx.Done():
			go func() {
				for ; pending > 0; pending-- {
					if late := <-results; late.conn != nil {
						late.conn.Close()
					}
				}
			}()
			return nil, context.Cause(ctx)
		}
	}
}

func (s *autoSession) connected() bool {
	s.access.Lock()
	chosen := s.chosen
	s.access.Unlock()
	return chosen != nil && chosen.connected()
}

func (s *autoSession) setKeepIdleConnections(keep bool) {
	s.http3.setKeepIdleConnections(keep)
	s.http2.setKeepIdleConnections(keep)
}

func (s *autoSession) closeIdleConnections() {
	s.http3.closeIdleConnections()
	s.http2.closeIdleConnections()
}

func (s *autoSession) reset() {
	s.http3.reset()
	s.http2.reset()
}
