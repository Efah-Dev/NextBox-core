package dns

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/miekg/dns"
)

// NextBox: a DNS server may have a backup ("backup" in the DNS options: the
// tag of a server, the tag of the one asked in its place). When the server
// gives no answer the same query goes to the backup, and the server is left
// alone for a while (see failFast), so that the next queries go to the backup
// at once. An answer is an answer: one saying that the name does not exist,
// or that the server failed, is not asked again elsewhere.
//
// This is for a server behind a proxy server that does not get to it: the
// programs' own queries (a TUN without fake addresses) had nobody else to ask.

const (
	// backupWait is how long a server with a backup may take, at most half of
	// the time the query has left.
	backupWait = 4 * time.Second
	// backupDepth bounds a chain of backups (and ends a loop in the options).
	backupDepth = 4
)

func (c *Client) setBackups(backups map[string]string, transports adapter.DNSTransportManager) {
	c.backups = backups
	c.transports = transports
}

// checkBackups reports a backup option that names a server which is not
// there, and backups that lead back to a server asked before.
func (c *Client) checkBackups() error {
	tags := make([]string, 0, len(c.backups))
	for tag := range c.backups {
		tags = append(tags, tag)
	}
	// the same options are refused with the same words each time
	slices.Sort(tags)
	for _, tag := range tags {
		backup := c.backups[tag]
		if _, loaded := c.transports.Transport(tag); !loaded {
			return E.New("backup: DNS server not found: ", tag)
		}
		if _, loaded := c.transports.Transport(backup); !loaded {
			return E.New("backup of ", tag, ": DNS server not found: ", backup)
		}
		if tag == backup {
			return E.New("DNS server ", tag, " is its own backup")
		}
	}
	// backupDepth ends a loop of any length when a query runs, but a server
	// that is asked again after it did not answer is a mistake in the options.
	for _, tag := range tags {
		chain := []string{tag}
		for next, has := c.backups[tag]; has; next, has = c.backups[next] {
			if slices.Contains(chain, next) {
				return E.New("DNS backups lead back to ", next, ": ", strings.Join(append(chain, next), " -> "))
			}
			chain = append(chain, next)
		}
	}
	return nil
}

func (c *Client) backupOf(transport adapter.DNSTransport) (adapter.DNSTransport, bool) {
	if len(c.backups) == 0 || c.transports == nil {
		return nil, false
	}
	tag, has := c.backups[transport.Tag()]
	if !has {
		return nil, false
	}
	return c.transports.Transport(tag)
}

// exchangeWithBackup sends the query to the transport, and to its backups in
// turn while there is no answer. ctx is the query's, with its timeout.
func (c *Client) exchangeWithBackup(ctx context.Context, transport adapter.DNSTransport, message *dns.Msg, options adapter.DNSQueryOptions) (*dns.Msg, error) {
	first := transport
	for depth := 0; ; depth++ {
		next, hasNext := c.backupOf(transport)
		if depth >= backupDepth {
			hasNext = false
		}
		if (hasNext || options.FailFast) && c.failFast.check(transport) != nil {
			if !hasNext {
				return nil, ErrServerPaused
			}
			transport = next
			continue
		}
		attempt, cancel := ctx, context.CancelFunc(func() {})
		if hasNext {
			wait := backupWait
			if deadline, timed := ctx.Deadline(); timed {
				wait = min(wait, time.Until(deadline)/2)
			}
			attempt, cancel = context.WithTimeout(ctx, wait)
		}
		if depth > 0 {
			attempt = adapter.ContextWithDNSTransportTag(attempt, transport.Tag())
		}
		response, err := c.exchangeToTransport(attempt, transport, message)
		cancel()
		nextTag := ""
		if hasNext {
			nextTag = next.Tag()
		}
		c.failFast.note(ctx, c.logger, transport, hasNext || options.FailFast, nextTag, err)
		if err == nil {
			return response, nil
		}
		if !hasNext || ctx.Err() != nil {
			// a lookup before routing has had its line when the last server was
			// left alone; the other queries say it here
			if transport != first && !options.FailFast && ctx.Err() != context.Canceled {
				c.failFast.noteAll(c.logger, first.Tag(), transport.Tag(), err)
			}
			return nil, err
		}
		transport = next
	}
}
