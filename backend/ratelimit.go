package main

import (
	"net"
	"sync"
	"time"
)

// rateLimiter counts events per key (client network, email, user, organization)
// in a fixed window: failed sign-ins, to slow down password and 2FA-code
// guessing, and the few requests that have a budget (new organizations,
// channel tests, host reports). In-memory: the limits reset on restart,
// which is acceptable for a single instance.
type rateLimiter struct {
	mu      sync.Mutex
	entries map[string]*rlEntry
	now     func() time.Time
}

type rlEntry struct {
	fails int
	reset time.Time
}

const rateWindow = 15 * time.Minute

// Budgets per window.
const (
	maxFailsPerAccount = 10  // per account and client network, and per user: password or code guesses
	maxFailsPerEmail   = 100 // per account from all networks together: password guesses
	maxFailsPerIP      = 50  // per client network across all accounts
	maxCaptchaFails    = 20  // per client network: challenges that were not accepted
	maxInviteAttempts  = 20  // per client network: invitations presented
	maxEmailChanges    = 5   // per user: changes of the sign-in address
	maxDeniedNotes     = 30  // per user: refused requests written to the audit log
	maxChannelTests    = 30  // per organization: "Send test" on a channel
	maxChannelSaves    = 60  // per organization: channels created or changed (each one looks names up)
	maxReportsPerUser  = 20  // per user: host reports
	maxTestDeliveries  = 200 // per organization of a test instance: notifications sent (one per recipient)
)

func newRateLimiter() *rateLimiter {
	return &rateLimiter{entries: map[string]*rlEntry{}, now: time.Now}
}

// budget is one counter a request draws on: a key and its limit per window.
type budget struct {
	key   string
	limit int
}

// take reserves one unit on every budget, or none: when any of them is used
// up nothing is counted and false is returned. A check that may fail (a
// password, a code) is reserved before it is made, so requests arriving
// together cannot all pass a limit read in advance; refund gives the unit
// back when the check succeeded.
func (l *rateLimiter) take(budgets ...budget) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for _, b := range budgets {
		if e := l.entries[b.key]; e != nil && !now.After(e.reset) && e.fails >= b.limit {
			return false
		}
	}
	for _, b := range budgets {
		l.add(b.key, now)
	}
	l.sweep(now)
	return true
}

// takeN reserves n units of one budget, or none when they do not fit.
func (l *rateLimiter) takeN(key string, limit, n int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e := l.entries[key]
	if e == nil || now.After(e.reset) {
		e = &rlEntry{reset: now.Add(rateWindow)}
		l.entries[key] = e
	}
	if e.fails+n > limit {
		return false
	}
	e.fails += n
	l.sweep(now)
	return true
}

// refund returns one unit to each key (see take).
func (l *rateLimiter) refund(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for _, k := range keys {
		if e := l.entries[k]; e != nil && !now.After(e.reset) && e.fails > 0 {
			e.fails--
		}
	}
}

// first reports whether key is seen for the first time in this window; it
// lets an event that repeats be noted once.
func (l *rateLimiter) first(key string) bool {
	return l.take(budget{key, 1})
}

func (l *rateLimiter) add(key string, now time.Time) {
	e := l.entries[key]
	if e == nil || now.After(e.reset) {
		e = &rlEntry{reset: now.Add(rateWindow)}
		l.entries[key] = e
	}
	e.fails++
}

// sweep keeps the map bounded.
func (l *rateLimiter) sweep(now time.Time) {
	if len(l.entries) > 10000 {
		for k, e := range l.entries {
			if now.After(e.reset) {
				delete(l.entries, k)
			}
		}
	}
}

// blocked reports whether key has used up its budget.
func (l *rateLimiter) blocked(key string, limit int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[key]
	if e == nil || l.now().After(e.reset) {
		return false
	}
	return e.fails >= limit
}

func (l *rateLimiter) fail(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for _, k := range keys {
		l.add(k, now)
	}
	l.sweep(now)
}

func (l *rateLimiter) clear(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		delete(l.entries, k)
	}
}

// rateAddr is the part of a client address that budgets are counted on: the
// address itself for IPv4, the /64 network for IPv6, where one subscriber
// holds all of it.
func rateAddr(ip string) string {
	p := net.ParseIP(ip)
	if p == nil || p.To4() != nil {
		return ip
	}
	return p.Mask(net.CIDRMask(64, 128)).String() + "/64"
}
