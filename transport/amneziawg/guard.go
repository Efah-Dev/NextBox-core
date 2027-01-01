package amneziawg

import (
	"sync"
	"time"
)

// A WireGuard device that has many handshake messages waiting takes itself to
// be under load: it answers the next ones with a cookie and wants it back in
// their second checksum. sing-wireguard does so for a second once 16 messages
// wait in its queue of 128 (runHandshakes), and it counts every packet that
// has a handshake's type and length. Through a Codec that cannot work: the
// cookie is sealed to the checksum the device saw and checked against the
// bytes the device saw, and neither is what the other side has. So whoever
// can send this side handshake messages with a valid first checksum (it takes
// this side's public key and nothing else) could keep every handshake from
// completing, for as long as the packets keep coming.
//
// The guard keeps the device from ever getting there. It lets through:
//
//   - a response, or a cookie reply, only if it answers an initiation this
//     side sent a short while ago (it names that initiation's number, which
//     is random), and only a few for each one;
//   - initiations at the pace a peer sends them, a few at once and then two
//     a second.
//
// Everything else is dropped before the device sees it. What is let through
// at once stays below the 16 that would make the device ask for cookies, so
// a handshake this side starts completes whatever else arrives. What a flood
// of initiations does take is the other side's chance to start one: its
// initiations wait in the same line as the flood's. This side then starts
// the next handshake itself, when its session ends at the latest.
const (
	// how many initiations may come at once, and how often one more
	initiationBurst    = 6
	initiationInterval = time.Second / 2
	// how many responses, and how many cookie replies, one initiation of
	// this side may be answered with (a packet can come twice)
	answersPerInitiation = 3
	// how long an initiation waits for its answer: as long as the device
	// goes on trying
	initiationMemory = 90 * time.Second
)

type guard struct {
	access sync.Mutex
	// sent are the initiations of this side, the newest last written; a
	// peer has one that counts at any time, its latest
	sent []sentInitiation
	next int
	// tokens are the initiations that may come in now
	tokens int
	filled time.Time
}

type sentInitiation struct {
	index uint32
	// mac1 is the first checksum it went out with: a cookie reply is
	// sealed to it
	mac1               [macSize]byte
	at                 time.Time
	responses, cookies int
}

func newGuard(peers int) *guard {
	return &guard{sent: make([]sentInitiation, 2*peers+2), tokens: initiationBurst}
}

// initiated notes an initiation of this side. (One that goes to several
// addresses is written several times: it is one.)
func (g *guard) initiated(index uint32, mac1 [macSize]byte, now time.Time) {
	if g == nil {
		return
	}
	g.access.Lock()
	defer g.access.Unlock()
	for i := range g.sent {
		if g.sent[i].index == index && !g.sent[i].at.IsZero() {
			return
		}
	}
	g.sent[g.next] = sentInitiation{index: index, mac1: mac1, at: now, responses: answersPerInitiation, cookies: answersPerInitiation}
	g.next = (g.next + 1) % len(g.sent)
}

// find gives the initiation of this side with this number, if it still
// waits for an answer. The caller holds the lock.
func (g *guard) find(index uint32, now time.Time) *sentInitiation {
	for i := range g.sent {
		entry := &g.sent[i]
		if entry.index == index && !entry.at.IsZero() && now.Sub(entry.at) < initiationMemory {
			return entry
		}
	}
	return nil
}

// response reports whether a response to the initiation with this number may
// pass.
func (g *guard) response(index uint32, now time.Time) bool {
	if g == nil {
		return true
	}
	g.access.Lock()
	defer g.access.Unlock()
	entry := g.find(index, now)
	if entry == nil || entry.responses == 0 {
		return false
	}
	entry.responses--
	return true
}

// cookie reports whether a cookie reply to the initiation with this number
// may pass; valid is asked whether the reply opens with the checksum that
// initiation went out with.
func (g *guard) cookie(index uint32, now time.Time, valid func(mac1 []byte) bool) bool {
	if g == nil {
		return true
	}
	g.access.Lock()
	defer g.access.Unlock()
	entry := g.find(index, now)
	if entry == nil || entry.cookies == 0 || !valid(entry.mac1[:]) {
		return false
	}
	entry.cookies--
	return true
}

// initiation reports whether one more initiation of the other side may pass.
func (g *guard) initiation(now time.Time) bool {
	if g == nil {
		return true
	}
	g.access.Lock()
	defer g.access.Unlock()
	if g.filled.IsZero() {
		g.filled = now
	}
	if earned := int(now.Sub(g.filled) / initiationInterval); earned > 0 {
		g.tokens = min(g.tokens+earned, initiationBurst)
		g.filled = g.filled.Add(time.Duration(earned) * initiationInterval)
		if g.tokens == initiationBurst {
			g.filled = now
		}
	}
	if g.tokens == 0 {
		return false
	}
	g.tokens--
	return true
}
