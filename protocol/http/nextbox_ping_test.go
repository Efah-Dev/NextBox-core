package http

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

func TestDefaultPing(t *testing.T) {
	second := func(n int) badoption.Duration { return badoption.Duration(time.Duration(n) * time.Second) }
	for _, c := range []struct {
		name               string
		period, wait       badoption.Duration
		wantPeriod, wantWt badoption.Duration
	}{
		{"unset", 0, 0, second(15), second(10)},
		{"own wait", 0, second(4), second(15), second(4)},
		{"own period", second(60), 0, second(60), 0},
		{"both own", second(30), second(5), second(30), second(5)},
		{"off", second(-1), 0, 0, 0},
		{"off keeps the wait", second(-1), second(7), 0, second(7)},
	} {
		got := withDefaultPing(option.HTTP2Options{KeepAlivePeriod: c.period, IdleTimeout: c.wait})
		if got.KeepAlivePeriod != c.wantPeriod || got.IdleTimeout != c.wantWt {
			t.Errorf("%s: period %v wait %v, want %v and %v", c.name,
				time.Duration(got.KeepAlivePeriod), time.Duration(got.IdleTimeout), time.Duration(c.wantPeriod), time.Duration(c.wantWt))
		}
	}
}
