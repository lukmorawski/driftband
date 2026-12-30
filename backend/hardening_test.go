package main

// Tests of the limits that must hold when requests arrive together, when the
// other side of a connection is hostile, and when something has no natural
// ceiling: the three questions the single-request tests do not ask.

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// together runs n calls of fn at the same time and returns their answers.
func together(n int, fn func(i int) *resp) []*resp {
	out := make([]*resp, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			out[i] = fn(i)
		}(i)
	}
	close(start)
	wg.Wait()
	return out
}

func statuses(rs []*resp) map[int]int {
	m := map[int]int{}
	for _, r := range rs {
		m[r.Status]++
	}
	return m
}

func auditCount(t *testing.T, email, action string, since time.Time) int {
	t.Helper()
	var n int
	if err := testDB.QueryRow(context.Background(),
		`SELECT count(*) FROM audit_log WHERE user_email = $1 AND action = $2 AND created_at >= $3`, email, action, since).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// ----- sign-in budgets -----

func TestSignInAttemptsArrivingTogether(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("burst")
	t0 := dbNow(t)
	rs := together(40, func(i int) *resp { return e.login(o.Owner.Email, fmt.Sprintf("Wrong-pass-%03d", i), "") })
	st := statuses(rs)
	checked := auditCount(t, o.Owner.Email, "auth.login_failed", t0)
	if checked > maxFailsPerAccount || st[401] > maxFailsPerAccount || st[401]+st[429] != 40 {
		t.Fatalf("40 guesses at once: %d passwords checked (limit %d), answers %v", checked, maxFailsPerAccount, st)
	}
	// the refusals are noted once, not once per request
	if n := auditCount(t, o.Owner.Email, "auth.login_blocked", t0); n != 1 {
		t.Errorf("%d notes about the blocked sign-in, want 1", n)
	}
	// ... and the account is not locked for its owner on another network
	e.must(e.login(o.Owner.Email, o.Owner.Password, "", "X-Forwarded-For: 203.0.113.77"), 200, "owner from another network")
	if r := e.login(o.Owner.Email, o.Owner.Password, ""); r.Status != http.StatusTooManyRequests {
		t.Errorf("the network that guessed is not blocked: %d", r.Status)
	}
}

func TestSecondFactorAttemptsArrivingTogether(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("burst2fa")
	a := o.Admin
	secret := e.must(e.req(a, "POST", "/api/account/2fa/setup", map[string]any{"password": a.Password}), 200, "setup").JSON["secret"].(string)
	e.must(e.req(a, "POST", "/api/account/2fa/enable", map[string]any{"code": currentTotp(t, secret, 0)}), 200, "enable")
	valid := map[string]bool{}
	for off := int64(-2); off <= 3; off++ {
		valid[currentTotp(t, secret, off)] = true
	}
	t0 := dbNow(t)
	rs := together(40, func(i int) *resp {
		code := fmt.Sprintf("%06d", 100000+i*7)
		for valid[code] {
			code = fmt.Sprintf("%06d", 900000+i)
		}
		// each from another address: the budget of the second factor is the account's
		return e.login(a.Email, a.Password, code, fmt.Sprintf("X-Forwarded-For: 203.0.113.%d", 10+i))
	})
	if n := auditCount(t, a.Email, "auth.login_failed", t0); n > maxFailsPerAccount {
		t.Fatalf("40 codes at once from 40 addresses: %d checked (limit %d), answers %v", n, maxFailsPerAccount, statuses(rs))
	}
	if r := e.login(a.Email, a.Password, currentTotp(t, secret, 1), "X-Forwarded-For: 198.51.100.200"); r.Status != http.StatusTooManyRequests {
		t.Errorf("a right code after the budget of codes was used: %d", r.Status)
	}
	// the password alone, without a code, is still answered: nothing is guessed
	if r := e.login(a.Email, a.Password, "", "X-Forwarded-For: 198.51.100.201"); r.Status != 401 || r.JSON["two_factor_required"] != true {
		t.Errorf("first step after the budget of codes was used: %d %s", r.Status, r.Body)
	}
}

func TestTotpCodeSignsInOnce(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("totponce")
	a := o.Member
	secret := e.must(e.req(a, "POST", "/api/account/2fa/setup", map[string]any{"password": a.Password}), 200, "setup").JSON["secret"].(string)
	e.must(e.req(a, "POST", "/api/account/2fa/enable", map[string]any{"code": currentTotp(t, secret, 0)}), 200, "enable")
	code := currentTotp(t, secret, 1)
	rs := together(8, func(i int) *resp { return e.login(a.Email, a.Password, code) })
	if st := statuses(rs); st[200] != 1 {
		t.Fatalf("one code used by 8 requests at once: %v, want exactly one sign-in", st)
	}
}

func TestBudgetsCountIPv6Networks(t *testing.T) {
	e := newEnv(t)
	if rateAddr("2001:db8:1:2:aaaa::1") != rateAddr("2001:db8:1:2:bbbb::2") || rateAddr("2001:db8:1:3::1") == rateAddr("2001:db8:1:2::1") {
		t.Fatal("rateAddr must name the /64 of an IPv6 address")
	}
	if rateAddr("192.0.2.7") != "192.0.2.7" || rateAddr("not an address") != "not an address" {
		t.Fatal("rateAddr must leave IPv4 addresses and other text alone")
	}
	// Failed sign-ins from many addresses of one /64 are failures of one client.
	for i := 0; i < maxFailsPerIP; i++ {
		e.login(uniqueEmail("nobody"), "Wrong-pass-123", "", fmt.Sprintf("X-Forwarded-For: 2001:db8:77:1::%x", i+1))
	}
	if r := e.login(uniqueEmail("nobody"), "Wrong-pass-123", "", "X-Forwarded-For: 2001:db8:77:1:ffff::1"); r.Status != http.StatusTooManyRequests {
		t.Errorf("another address of the same /64 after %d failures: %d", maxFailsPerIP, r.Status)
	}
	if r := e.login(uniqueEmail("nobody"), "Wrong-pass-123", "", "X-Forwarded-For: 2001:db8:77:2::1"); r.Status != 401 {
		t.Errorf("an address of another /64: %d", r.Status)
	}
	// New organizations are counted the same way.
	e.app.registrationLimit = 3
	reg := func(ip string) int {
		return e.req(anon, "POST", "/api/auth/register-org", map[string]any{"org_name": "v6", "email": uniqueEmail("v6"), "password": "Register-pass-123"},
			"X-Forwarded-For: "+ip).Status
	}
	for i := 0; i < 3; i++ {
		if s := reg(fmt.Sprintf("2001:db8:99:1::%x", i+1)); s != 200 {
			t.Fatalf("organization %d: %d", i, s)
		}
	}
	if s := reg("2001:db8:99:1:1234::1"); s != http.StatusTooManyRequests {
		t.Errorf("fourth organization from one /64: %d", s)
	}
}

func TestRegistrationsArrivingTogether(t *testing.T) {
	e := newEnv(t)
	e.app.registrationLimit = 4
	rs := together(16, func(i int) *resp {
		return e.req(anon, "POST", "/api/auth/register-org", map[string]any{"org_name": "burst", "email": uniqueEmail("regburst"), "password": "Register-pass-123"},
			"X-Forwarded-For: 203.0.113.140")
	})
	if st := statuses(rs); st[200] != 4 {
		t.Fatalf("16 organizations at once with a limit of 4: %v", st)
	}
}

func TestOversizedSignInFields(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("oversize")
	t0 := dbNow(t)
	long := strings.Repeat("a", 300) + "@example.org"
	if r := e.login(long, "Whatever-pass-1", ""); r.Status != 401 {
		t.Errorf("an address longer than an address: %d", r.Status)
	}
	if r := e.req(anon, "POST", "/api/auth/login", map[string]any{"email": o.Owner.Email, "password": "x", "code": strings.Repeat("9", 70<<10)}); r.Status != 400 {
		t.Errorf("a sign-in body above its limit: %d", r.Status)
	}
	if r := e.req(anon, "POST", "/api/auth/accept-invite", map[string]any{"token": o.InviteToken, "email": long, "password": "Joiner-pass-1234"}); r.Status != 400 {
		t.Errorf("accept-invite with an oversized address: %d", r.Status)
	}
	var longest int
	_ = testDB.QueryRow(context.Background(), `SELECT COALESCE(max(length(COALESCE(user_email, '')) + length(COALESCE(detail, ''))), 0)
		FROM audit_log WHERE created_at >= $1`, t0).Scan(&longest)
	if longest > maxAuditEmail+maxAuditDetail+6 {
		t.Errorf("an audit entry of %d characters was written", longest)
	}
	// Whatever a caller passes, an entry is cut to size.
	e.app.auditSystem(context.Background(), strings.Repeat("e", 5000), "192.0.2.1", "test.clip", strings.Repeat("é", 5000))
	var el, dl int
	_ = testDB.QueryRow(context.Background(), `SELECT length(user_email), octet_length(detail) FROM audit_log WHERE action = 'test.clip' ORDER BY id DESC LIMIT 1`).Scan(&el, &dl)
	if el > maxAuditEmail+3 || dl > maxAuditDetail+3 || dl < maxAuditDetail-4 {
		t.Errorf("stored entry: address %d characters, detail %d bytes", el, dl)
	}
	if got := clip("żółw", 3); got != "ż..." {
		t.Errorf("clip cut inside a character: %q", got)
	}
}

func TestHashQueueIsBounded(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("hashq")
	// All slots taken and the line full: the next password is not hashed.
	for i := 0; i < cap(hashSlots); i++ {
		hashSlots <- struct{}{}
	}
	release := func() {
		for i := 0; i < cap(hashSlots); i++ {
			<-hashSlots
		}
	}
	hashWaiting.Add(maxHashWaiting)
	if _, err := verifyPassword(context.Background(), "x", dummyHash); !errors.Is(err, errBusy) {
		t.Errorf("a full line: %v", err)
	}
	r := e.login(o.Owner.Email, o.Owner.Password, "")
	if r.Status != http.StatusServiceUnavailable || r.Header.Get("Retry-After") == "" {
		t.Errorf("sign-in with a full line: %d", r.Status)
	}
	if r := e.req(o.Owner, "POST", "/api/account/2fa/disable", map[string]any{"password": o.Owner.Password}); r.Status != http.StatusServiceUnavailable {
		t.Errorf("password confirmation with a full line: %d", r.Status)
	}
	hashWaiting.Add(-maxHashWaiting)
	// A request whose client went away leaves the line.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	_, err := verifyPassword(ctx, "x", dummyHash)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) || hashWaiting.Load() != 0 {
		t.Errorf("a waiting request whose context ended: %v, %d still waiting", err, hashWaiting.Load())
	}
	release()
	// Nothing of this counted as a failed attempt.
	e.must(e.login(o.Owner.Email, o.Owner.Password, ""), 200, "sign-in afterwards")
}

func TestInvitationAcceptedTogether(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("invburst")
	rs := together(12, func(i int) *resp {
		return e.req(anon, "POST", "/api/auth/accept-invite", map[string]any{"token": o.InviteToken, "email": uniqueEmail("ib"), "password": "Joiner-pass-1234"})
	})
	if st := statuses(rs); st[200] != 1 || st[410] != 11 {
		t.Fatalf("one invitation presented 12 times at once: %v", st)
	}
	// An address that already has an account leaves the invitation valid,
	// and such attempts have a budget.
	inv := e.must(e.req(o.Owner, "POST", "/api/invites", map[string]any{"role": "member"}), 200, "invite").JSON["token"].(string)
	last := 0
	for i := 0; i < maxInviteAttempts+2; i++ {
		last = e.req(anon, "POST", "/api/auth/accept-invite", map[string]any{"token": inv, "email": o.Owner.Email, "password": "Joiner-pass-1234"},
			"X-Forwarded-For: 203.0.113.150").Status
		if i == 0 && last != 409 {
			t.Fatalf("an address in use: %d", last)
		}
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("accept-invite repeated past its budget: %d", last)
	}
	e.must(e.req(anon, "POST", "/api/auth/accept-invite", map[string]any{"token": inv, "email": uniqueEmail("ib2"), "password": "Joiner-pass-1234"}), 200, "the invitation still works")
}

func TestCaptchaFailuresHaveABudget(t *testing.T) {
	e := newEnv(t)
	fake := newFakeTurnstile(t, "test-secret")
	e.app.captcha = newTurnstile("site", "test-secret")
	e.app.captcha.verifyURL = fake.URL
	t0 := dbNow(t)
	last := 0
	for i := 0; i < maxCaptchaFails+10; i++ {
		last = e.req(anon, "POST", "/api/auth/login", map[string]any{"email": "nobody@example.org", "password": "Whatever-pass-1", "turnstile_token": fmt.Sprintf("bad-%d", i)},
			"X-Forwarded-For: 203.0.113.160").Status
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("refused challenges past their budget: %d", last)
	}
	if n := fake.count(); n > maxCaptchaFails {
		t.Errorf("Cloudflare was asked %d times, budget %d", n, maxCaptchaFails)
	}
	if n := auditCount(t, "nobody@example.org", "auth.captcha_failed", t0); n > maxCaptchaFails {
		t.Errorf("%d audit entries for refused challenges, budget %d", n, maxCaptchaFails)
	}
}

// ----- requests from other sites -----

func TestRequestsFromOtherSitesAreRefused(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("csrf")
	folder := map[string]any{"kind": "folder", "name": "planted"}
	for name, c := range map[string]struct {
		hdrs []string
		want int
	}{
		"same origin":            {[]string{"Sec-Fetch-Site: same-origin"}, 200},
		"typed address":          {[]string{"Sec-Fetch-Site: none"}, 200},
		"sibling host":           {[]string{"Sec-Fetch-Site: same-site"}, 403},
		"another site":           {[]string{"Sec-Fetch-Site: cross-site"}, 403},
		"origin of another host": {[]string{"Origin: https://evil.example"}, 403},
		"own origin":             {[]string{"Origin: " + testOrigin}, 200},
		"a form's content type":  {[]string{"Content-Type: text/plain"}, 415},
		"a form, url-encoded":    {[]string{"Content-Type: application/x-www-form-urlencoded"}, 415},
		"json with a charset":    {[]string{"Content-Type: application/json; charset=utf-8"}, 200},
		"a client, no headers":   {nil, 200},
	} {
		if r := e.req(o.Owner, "POST", "/api/nodes", folder, c.hdrs...); r.Status != c.want {
			t.Errorf("%s: %d, want %d (%s)", name, r.Status, c.want, r.Body)
		}
	}
	var planted int
	_ = testDB.QueryRow(context.Background(), `SELECT count(*) FROM nodes WHERE org_id = $1 AND name = 'planted'`, o.Owner.OrgID).Scan(&planted)
	if planted != 5 {
		t.Errorf("%d folders created, want the 5 accepted requests", planted)
	}
	// Signing somebody in or out from another site is refused the same way.
	if r := e.req(anon, "POST", "/api/auth/login", fmt.Sprintf(`{"email":%q,"password":%q}`, o.Owner.Email, o.Owner.Password), "Content-Type: text/plain"); r.Status != 415 || r.cookie(sessionCookie) != nil {
		t.Errorf("sign-in sent as a form: %d", r.Status)
	}
	if r := e.req(o.Member, "POST", "/api/auth/logout", nil, "Sec-Fetch-Site: cross-site"); r.Status != 403 {
		t.Errorf("sign-out from another site: %d", r.Status)
	}
	e.must(e.req(o.Member, "GET", "/api/me", nil), 200, "the session is still there")
	// Reading is not affected (a link from another site opens the application).
	e.must(e.req(o.Member, "GET", "/api/tree", nil, "Sec-Fetch-Site: cross-site"), 200, "GET from another site")
	// A body without a content type is not taken for JSON.
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/nodes", strings.NewReader(`{"kind":"folder","name":"untyped"}`))
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: o.Owner.Token})
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 415 {
		t.Errorf("a body without a content type: %d", res.StatusCode)
	}
}

func TestSessionCookieOverTLSIsHostBound(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("hostcookie")
	// Over TLS only the __Host- cookie is a session: one named like the
	// cookie of plain HTTP, which a sibling host could set, is ignored.
	req, _ := http.NewRequest("GET", e.srv.URL+"/api/me", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: o.Owner.Token})
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Errorf("the unprefixed cookie was accepted over TLS: %d", res.StatusCode)
	}
	e.must(e.req(o.Owner, "GET", "/api/me", nil, "X-Forwarded-Proto: https"), 200, "the __Host- cookie")
}

// ----- one request, the whole history -----

func TestSeriesStepIsTheServersChoice(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("step")
	// sixty days of one-minute cycles
	if _, err := testDB.Exec(context.Background(), `
		INSERT INTO samples (host_id, ts, sent, recv, rtts)
		SELECT $1, date_trunc('minute', now()) - make_interval(mins => g), 5, 5, ARRAY[1.0, 1.1, 1.2, 1.3, 1.4]
		FROM generate_series(40, 86400) g ON CONFLICT DO NOTHING`, o.HostID); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"step=1", "step=0", "step=59", "step=61", "step=7"} {
		r := e.must(e.req(o.Member, "GET", pathf("/api/series?host=%d&from=0&%s", o.HostID, q), nil), 200, q)
		pts, _ := r.JSON["points"].([]any)
		step, _ := r.JSON["step"].(float64)
		if len(pts) > maxPoints+1 || step < 60 {
			t.Errorf("%s over sixty days: %d points with step %v (at most %d points)", q, len(pts), step, maxPoints)
		}
	}
	// A step the window allows is honoured: incremental refreshes rely on it.
	r := e.must(e.req(o.Member, "GET", pathf("/api/series?host=%d&from=0&step=7200", o.HostID), nil), 200, "step=7200")
	if step, _ := r.JSON["step"].(float64); step != 7200 {
		t.Errorf("a coarser step was not honoured: %v", step)
	}
	now := time.Now().Unix()
	r = e.must(e.req(o.Member, "GET", pathf("/api/series?host=%d&from=%d&to=%d&step=0", o.HostID, now-3600, now), nil), 200, "raw hour")
	if step, _ := r.JSON["step"].(float64); step != 0 {
		t.Errorf("raw cycles of one hour were not given: step %v", step)
	}
}

func TestOrgGate(t *testing.T) {
	g := newOrgGate(2)
	l1, _ := g.enter(context.Background(), 7)
	l2, _ := g.enter(context.Background(), 7)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := g.enter(ctx, 7); err == nil {
		t.Fatal("a third reader of one organization did not wait")
	}
	l3, err := g.enter(context.Background(), 8) // another organization is not held up
	if err != nil {
		t.Fatal(err)
	}
	l1()
	l4, err := g.enter(context.Background(), 7)
	if err != nil {
		t.Fatal(err)
	}
	l2()
	l3()
	l4()
	if len(g.slots) != 0 {
		t.Errorf("%d organizations left in the gate", len(g.slots))
	}
}

func TestReportRowsInEveryZone(t *testing.T) {
	zones := []string{"UTC", "Europe/Warsaw", "America/Santiago", "Atlantic/Azores", "America/Havana", "Asia/Beirut", "Africa/Cairo",
		"America/Asuncion", "America/New_York", "Australia/Lord_Howe", "Asia/Kathmandu", "Pacific/Chatham", "America/Sao_Paulo", "Asia/Tehran"}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	to := time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	for _, z := range zones {
		loc, err := time.LoadLocation(z)
		if err != nil {
			t.Fatalf("%s: %v", z, err)
		}
		for _, kind := range []string{"Hour", "Day", "Week"} {
			a := &reportAnalysis{RowKind: kind}
			for ts := from; ts < to; ts += 1500 {
				start := a.rowStart(ts, loc)
				next := a.rowNext(start, loc)
				if start > ts || next <= ts || next <= start {
					t.Fatalf("%s, %s rows, %s: row [%d, %d) does not hold %d", z, kind, time.Unix(ts, 0).In(loc), start, next, ts)
				}
			}
		}
		// ticks: bounded, ascending, inside the period
		for _, days := range []int64{3, 6, 20, 100, 366} {
			for start := from; start < to-days*86400; start += 29 * 86400 {
				ticks := reportTicks(start, start+days*86400, loc)
				if len(ticks) > 400 {
					t.Fatalf("%s: %d ticks for %d days", z, len(ticks), days)
				}
				for i, tk := range ticks {
					if tk.ts < start || tk.ts >= start+days*86400 || (i > 0 && tk.ts <= ticks[i-1].ts) {
						t.Fatalf("%s: ticks out of order or out of the period: %v", z, ticks)
					}
				}
			}
		}
	}
	// A period across a day without midnight, with a gap in the
	// measurements over that day, is analysed in bounded time.
	loc, _ := time.LoadLocation("America/Santiago")
	var cycles []reportCycle
	for ts := int64(1788393600); ts < 1788912000; ts += 60 {
		if ts > 1788393600+86400 && ts < 1788912000-86400 {
			continue
		}
		cycles = append(cycles, reportCycle{ts: ts, sent: 5, recv: 5})
	}
	done := make(chan *reportAnalysis, 1)
	go func() { done <- analyseReport(cycles, 1788393600, 1788912000, 60, loc) }()
	select {
	case a := <-done:
		var gap int64
		for _, r := range a.Rows {
			gap += r.TimeGap
		}
		if gap != a.TimeGap || a.TimeGap < 3*86400 {
			t.Errorf("the gap of %d s is spread over the rows as %d s", a.TimeGap, gap)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the analysis of a period across a day without midnight did not end")
	}
}

// ----- the tree -----

func TestFolderMovesArrivingTogether(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("cycle")
	mk := func(name string) int64 {
		return int64(e.must(e.req(o.Owner, "POST", "/api/nodes", map[string]any{"kind": "folder", "name": name}), 200, "folder").JSON["id"].(float64))
	}
	for round := 0; round < 15; round++ {
		a, b := mk(fmt.Sprintf("a%d", round)), mk(fmt.Sprintf("b%d", round))
		rs := together(2, func(i int) *resp {
			if i == 0 {
				return e.req(o.Admin, "POST", pathf("/api/nodes/%d/move", a), map[string]any{"parent_id": b, "position": 0})
			}
			return e.req(o.Owner, "POST", pathf("/api/nodes/%d/move", b), map[string]any{"parent_id": a, "position": 0})
		})
		if st := statuses(rs); st[200] != 1 || st[400] != 1 {
			t.Fatalf("round %d: two moves into each other: %v", round, st)
		}
	}
	var loops int
	_ = testDB.QueryRow(context.Background(), `
		WITH RECURSIVE up AS (
			SELECT id AS start, parent_id, 1 AS d FROM nodes WHERE org_id = $1
			UNION ALL SELECT up.start, n.parent_id, up.d + 1 FROM nodes n JOIN up ON n.id = up.parent_id WHERE up.d < 20
		) SELECT count(*) FROM up WHERE d >= 20`, o.Owner.OrgID).Scan(&loops)
	if loops != 0 {
		t.Fatalf("the tree has a loop")
	}
}

// A loop in stored data must not make any reader of the tree run for ever.
func TestTreeReadersSurviveALoop(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("loop")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var a, b int64
	for _, p := range []*int64{&a, &b} {
		*p = int64(e.must(e.req(o.Owner, "POST", "/api/nodes", map[string]any{"kind": "folder", "name": "loop"}), 200, "folder").JSON["id"].(float64))
	}
	e.must(e.req(o.Owner, "POST", "/api/nodes", map[string]any{"kind": "host", "name": "inside", "host": "192.0.2.50", "parent_id": a}), 200, "host")
	if _, err := testDB.Exec(ctx, `UPDATE nodes SET parent_id = CASE id WHEN $1 THEN $2::bigint ELSE $1 END WHERE id IN ($1, $2)`, a, b); err != nil {
		t.Fatal(err)
	}
	e.must(e.req(o.Owner, "POST", "/api/notify/rules", ruleBody("on the loop", a, o.ChannelID)), 200, "rule")
	done := make(chan error, 1)
	go func() {
		if _, err := e.app.scopeHosts(ctx, &alertRule{orgID: o.Owner.OrgID, NodeID: &a}); err != nil {
			done <- err
			return
		}
		if _, err := e.app.maintenanceHosts(ctx, time.Now()); err != nil {
			done <- err
			return
		}
		_ = e.app.nodeDepth(ctx, testDB, o.Owner.OrgID, a)
		done <- e.app.evaluateAlerts(ctx, time.Now())
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("reading a tree with a loop: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("a reader of the tree did not come back from a loop")
	}
	for _, path := range []string{"/api/tree", pathf("/api/admin/orgs/%d/hosts", o.Owner.OrgID)} {
		actor := o.Owner
		if strings.Contains(path, "admin") {
			actor = e.superadmin()
		}
		if r := e.req(actor, "GET", path, nil); r.Status != 200 {
			t.Errorf("%s with a loop in the tree: %d", path, r.Status)
		}
	}
	e.must(e.req(o.Owner, "POST", pathf("/api/nodes/%d/move", a), map[string]any{"parent_id": nil, "position": 0}), 200, "moving a folder out of the loop")
}

func TestHostLimitWithRequestsArrivingTogether(t *testing.T) {
	e := newEnv(t)
	e.app.testMode = true
	o := e.newOrg("quotarace") // has one host
	rs := together(30, func(i int) *resp {
		return e.req(o.Member, "POST", "/api/nodes", map[string]any{"kind": "host", "name": fmt.Sprintf("h%d", i), "host": fmt.Sprintf("192.0.2.%d", 100+i)})
	})
	if n := countHosts(t, o.Owner.OrgID); n != testHostLimit {
		t.Fatalf("%d hosts with a limit of %d (answers %v)", n, testHostLimit, statuses(rs))
	}
	// an import counts the same way
	rs = together(4, func(i int) *resp {
		return e.req(o.Owner, "POST", "/api/import/smokeping", map[string]any{"config": fmt.Sprintf("*** Targets ***\n+ G%d\nmenu = G%d\n++ h\nhost = 192.0.2.9\n", i, i)})
	})
	if n := countHosts(t, o.Owner.OrgID); n != testHostLimit {
		t.Fatalf("%d hosts after imports with a limit of %d (answers %v)", n, testHostLimit, statuses(rs))
	}
}

func TestOrganizationCeilings(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("ceil")
	ctx := context.Background()
	org := o.Owner.OrgID
	fill := func(sql string, args ...any) {
		t.Helper()
		if _, err := testDB.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	fill(`INSERT INTO alert_rules (org_id, name, enabled, metric, threshold, recover_threshold, for_minutes, recover_minutes,
		notify_recovery, repeat_minutes, flap_transitions, flap_window_minutes, channel_ids)
		SELECT $1, 'r' || g, false, 'loss', 50, 10, 5, 5, true, 0, 0, 60, ARRAY[$2::bigint] FROM generate_series(1, $3) g`, org, o.ChannelID, maxRulesPerOrg)
	if r := e.req(o.Owner, "POST", "/api/notify/rules", ruleBody("one more", o.FolderID, o.ChannelID)); r.Status != 409 {
		t.Errorf("rule above the ceiling: %d %s", r.Status, r.Body)
	}
	fill(`INSERT INTO notify_channels (org_id, name, kind, secret, enc_version) SELECT $1, 'c' || g, 'slack', '\x00'::bytea, 2 FROM generate_series(1, $2) g`, org, maxChannelsPerOrg)
	if r := e.req(o.Owner, "POST", "/api/notify/channels", map[string]any{"name": "one more", "kind": "telegram", "config": map[string]any{"chat_id": "-100123456"},
		"secrets": map[string]any{"bot_token": testBotToken}}); r.Status != 409 {
		t.Errorf("channel above the ceiling: %d %s", r.Status, r.Body)
	}
	fill(`INSERT INTO probe_profiles (org_id, name, interval_s, ping_count, packet_size) SELECT $1, 'p' || g, 60, 5, 56 FROM generate_series(1, $2) g`, org, maxProfilesPerOrg)
	if r := e.req(o.Owner, "POST", "/api/profiles", map[string]any{"name": "one more", "interval_s": 60, "ping_count": 5, "packet_size": 56}); r.Status != 409 {
		t.Errorf("profile above the ceiling: %d %s", r.Status, r.Body)
	}
	fill(`INSERT INTO nodes (org_id, kind, name, position) SELECT $1, 'folder', 'f' || g, g FROM generate_series(1, $2) g`, org, maxFoldersPerOrg)
	if r := e.req(o.Owner, "POST", "/api/nodes", map[string]any{"kind": "folder", "name": "one more"}); r.Status != 409 {
		t.Errorf("folder above the ceiling: %d %s", r.Status, r.Body)
	}
	if r := e.req(o.Owner, "POST", "/api/import/smokeping", map[string]any{"config": "*** Targets ***\n+ Grp\nmenu = Grp\n++ h\nhost = 192.0.2.9\n"}); r.Status != 409 {
		t.Errorf("import of a folder above the ceiling: %d %s", r.Status, r.Body)
	}
	e.must(e.req(o.Owner, "POST", "/api/nodes", map[string]any{"kind": "host", "name": "a host still fits", "host": "192.0.2.77"}), 200, "host")
	// sent together, exactly the ceiling is reached (one is pending already)
	rs := together(maxPendingInvites+20, func(int) *resp { return e.req(o.Owner, "POST", "/api/invites", map[string]any{"role": "member"}) })
	if st := statuses(rs); st[200] != maxPendingInvites-1 || st[409] != 21 {
		t.Errorf("invitations sent together against a ceiling of %d with one pending: %v", maxPendingInvites, st)
	}
}

func TestEvaluatorSharesTimeBetweenOrganizations(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("evalshare")
	for i := 0; i < 3; i++ {
		e.must(e.req(o.Owner, "POST", "/api/notify/rules", ruleBody(fmt.Sprintf("extra %d", i), o.FolderID, o.ChannelID)), 200, "rule")
	}
	old := evalShare
	evalShare = -time.Second // every share is over at once: one rule per pass
	defer func() { evalShare = old }()
	seen := map[int]bool{}
	for pass := 0; pass < 4; pass++ {
		if err := e.app.evaluateAlerts(context.Background(), time.Now()); err != nil {
			t.Fatal(err)
		}
		evalResume.Lock()
		seen[evalResume.at[o.Owner.OrgID]] = true
		evalResume.Unlock()
	}
	// four rules, one per pass: the pass resumes at 1, 2, 3 and then starts over
	if len(seen) != 4 {
		t.Errorf("the passes resumed at %v; every rule must get its turn", seen)
	}
	evalShare = old
	if err := e.app.evaluateAlerts(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	evalResume.Lock()
	_, pending := evalResume.at[o.Owner.OrgID]
	evalResume.Unlock()
	if pending {
		t.Error("a pass that reached every rule left a place to resume at")
	}
}

// An audit entry is written although the client left right after its change.
func TestAuditEntrySurvivesTheClientLeaving(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("auditleave")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	t0 := dbNow(t)
	e.app.audit(ctx, &currentUser{ID: o.Owner.ID, OrgID: o.Owner.OrgID, Email: o.Owner.Email}, "192.0.2.1", "test.left", "")
	e.app.auditAnon(ctx, o.Owner.OrgID, o.Owner.Email, "192.0.2.1", "test.left", "")
	if n := auditCount(t, o.Owner.Email, "test.left", t0); n != 2 {
		t.Errorf("%d of 2 audit entries written with a context that had ended", n)
	}
}

// ----- notifications -----

func TestAcknowledgementIsAnnouncedOnce(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("ackloop")
	e.setFiring(o.RuleID, o.HostID, "")
	ack := pathf("/api/notify/alerts/%d/%d/ack", o.RuleID, o.HostID)
	for i := 0; i < 6; i++ {
		e.must(e.req(o.Member, "POST", ack, map[string]any{"note": fmt.Sprintf("round %d", i)}), 200, "ack")
		e.must(e.req(o.Member, "DELETE", ack, nil), 200, "unack")
	}
	announced := func() int {
		n := 0
		for _, r := range e.sink.all() {
			if strings.Contains(r.Body, "ACKNOWLEDGED") {
				n++
			}
		}
		return n
	}
	reaches(t, 1, announced)
	time.Sleep(300 * time.Millisecond) // a second one would have followed by now
	if n := announced(); n != 1 {
		t.Fatalf("six acknowledgements of one incident were announced %d times", n)
	}
	// The next incident of the same alert is announced again.
	if _, err := testDB.Exec(context.Background(), `UPDATE alert_state SET ack_announced = false WHERE rule_id = $1 AND host_id = $2`, o.RuleID, o.HostID); err != nil {
		t.Fatal(err)
	}
	e.must(e.req(o.Member, "POST", ack, map[string]any{}), 200, "ack of the next incident")
	if n := reaches(t, 2, announced); n != 2 {
		t.Errorf("the next incident: %d announcements in all, want 2", n)
	}
}

// reaches waits until count answers at least want (ten seconds at most)
// and returns its last answer.
func reaches(t *testing.T, want int, count func() int) int {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		n := count()
		if n >= want || time.Now().After(deadline) {
			return n
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTestInstanceDeliveryBudget(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("sendbudget")
	c, err := e.app.loadChannel(context.Background(), o.Owner.OrgID, o.ChannelID)
	if err != nil {
		t.Fatal(err)
	}
	m := alertMessage{Event: "firing", Title: "t"}
	key := fmt.Sprintf("notify-sent:%d", o.Owner.OrgID)
	e.app.limiter.takeN(key, maxTestDeliveries, maxTestDeliveries)
	if err := e.app.send(context.Background(), c, m); err != nil {
		t.Fatalf("an ordinary instance has no budget of notifications: %v", err)
	}
	e.app.testMode = true
	if err := e.app.send(context.Background(), c, m); !errors.Is(err, errDeliveryBudget) {
		t.Fatalf("a test instance past its budget: %v", err)
	}
	e.app.limiter.clear(key)
	// an email counts once per recipient
	mail := &channel{OrgID: o.Owner.OrgID, Kind: "email", Config: channelConfig{To: make([]string, 20)}}
	e.app.limiter.takeN(key, maxTestDeliveries, maxTestDeliveries-19)
	if err := e.app.send(context.Background(), mail, m); !errors.Is(err, errDeliveryBudget) {
		t.Errorf("20 recipients with 19 left: %v", err)
	}
}

// A mail server that never ends its greeting is cut off: what it sends is
// not collected in memory.
func TestMailServerThatKeepsSending(t *testing.T) {
	e := newEnv(t) // private targets allowed: the server is local
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var sent atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				chunk := []byte("220-" + strings.Repeat("x", 64<<10))
				_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
				for {
					n, err := conn.Write(chunk)
					sent.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	c := &channel{Kind: "email", Config: channelConfig{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Security: "none", Auth: "none",
		From: "a@example.com", To: []string{"b@example.com"}}}
	start := time.Now()
	derr := e.app.deliver(context.Background(), c, alertMessage{Title: "t"})
	if derr == nil || time.Since(start) > 10*time.Second {
		t.Fatalf("delivery to a server that keeps sending: %v after %s", derr, time.Since(start))
	}
	if strings.Contains(derr.Error(), "xxxx") {
		t.Errorf("the error carries what the server sent: %.80s", derr)
	}
	time.Sleep(200 * time.Millisecond)
	// what was taken off the wire is the limit, plus what sat in buffers
	if n := sent.Load(); n > 16<<20 {
		t.Errorf("the server got rid of %d MiB before it was cut off", n>>20)
	}
	cc := &cappedConn{Conn: nopConn{}, left: 10}
	buf := make([]byte, 64)
	if n, _ := cc.Read(buf); n != 10 {
		t.Errorf("first read: %d bytes of 10 allowed", n)
	}
	if _, err := cc.Read(buf); !errors.Is(err, errSMTPTooMuch) {
		t.Errorf("read past the limit: %v", err)
	}
}

// nopConn reads zeroes for ever.
type nopConn struct{ net.Conn }

func (nopConn) Read(p []byte) (int, error) { return len(p), nil }

func TestStoredSecretStaysWithItsServer(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("secretmove")
	cfg := func(host string, port int) map[string]any {
		return map[string]any{"host": host, "port": port, "security": "starttls", "auth": "password", "username": "alerts@example.org",
			"from": "alerts@example.org", "to": []string{"ops@example.org"}}
	}
	r := e.must(e.req(o.Owner, "POST", "/api/notify/channels", map[string]any{"name": "mail", "kind": "email", "config": cfg("smtp.example.org", 587),
		"secrets": map[string]any{"password": randomToken()}}), 200, "channel")
	path := pathf("/api/notify/channels/%d", int64(r.JSON["id"].(float64)))
	// same server: the stored password is kept
	e.must(e.req(o.Admin, "PATCH", path, map[string]any{"name": "mail renamed", "config": cfg("smtp.example.org", 587)}), 200, "rename")
	// another server or port: the password has to be typed again
	for name, c := range map[string]map[string]any{"host": cfg("smtp.evil.example", 587), "port": cfg("smtp.example.org", 465)} {
		if r := e.req(o.Admin, "PATCH", path, map[string]any{"name": "mail", "config": c}); r.Status != 400 || !strings.Contains(string(r.Body), "again") {
			t.Errorf("%s changed without the password: %d %s", name, r.Status, r.Body)
		}
	}
	e.must(e.req(o.Admin, "PATCH", path, map[string]any{"name": "mail", "config": cfg("smtp.other.example", 587),
		"secrets": map[string]any{"password": randomToken()}}), 200, "another server with its password")

	z := e.must(e.req(o.Owner, "POST", "/api/notify/channels", map[string]any{"name": "zbx", "kind": "zabbix",
		"config": map[string]any{"zabbix_url": e.sink.URL + "/zabbix", "zabbix_host": "driftband"}, "secrets": map[string]any{"api_token": strings.Repeat("a", 64)}}), 200, "zabbix")
	zpath := pathf("/api/notify/channels/%d", int64(z.JSON["id"].(float64)))
	if r := e.req(o.Admin, "PATCH", zpath, map[string]any{"name": "zbx", "config": map[string]any{"zabbix_url": e.sink.URL + "/elsewhere", "zabbix_host": "driftband"}}); r.Status != 400 {
		t.Errorf("Zabbix address changed without the token: %d %s", r.Status, r.Body)
	}
	e.must(e.req(o.Admin, "PATCH", zpath, map[string]any{"name": "zbx", "config": map[string]any{"zabbix_url": e.sink.URL + "/zabbix", "zabbix_host": "other-host"}}), 200, "same address, another host name")
}

func TestOutboundErrorsSayLittle(t *testing.T) {
	e := newEnv(t)
	err := e.app.postJSON(context.Background(), e.sink.URL+"/fail", map[string]any{}, false)
	if err == nil || err.Error() != "HTTP 500" {
		t.Errorf("a refusal of an address somebody typed in: %v", err)
	}
	if err := e.app.postJSON(context.Background(), e.sink.URL+"/fail", map[string]any{}, true); err == nil || err.Error() != "HTTP 500: nope" {
		t.Errorf("a refusal of a known service: %v", err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	err = e.app.postJSON(context.Background(), "http://"+addr+"/hook/secret-part", map[string]any{}, true)
	if err == nil || strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "secret-part") {
		t.Errorf("a failed connection names its target: %v", err)
	}
	if tr, ok := e.app.httpClient().Transport.(*http.Transport); !ok || !tr.DisableKeepAlives {
		t.Error("outbound connections are kept open after the request")
	}
	if got := teamsEscape("[click](https://evil.example) *now* _x_ #1 `c`"); strings.Contains(strings.ReplaceAll(got, `\[`, ""), "[") || !strings.Contains(got, `\*now\*`) {
		t.Errorf("markdown in a card: %q", got)
	}
}

// ----- what is probed -----

func TestPublicTargetsOnly(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("targets")
	old := lookupHost
	lookupHost = func(_ context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "db", "inside.example":
			return []net.IPAddr{{IP: net.ParseIP("10.0.62.11")}}, nil
		case "both.example":
			return []net.IPAddr{{IP: net.ParseIP("198.51.100.7")}, {IP: net.ParseIP("127.0.0.1")}}, nil
		case "public.example":
			return []net.IPAddr{{IP: net.ParseIP("2001:db8::7")}, {IP: net.ParseIP("198.51.100.7")}}, nil
		}
		return nil, errors.New("no such host")
	}
	defer func() { lookupHost = old }()
	add := func(host string) int {
		return e.req(o.Member, "POST", "/api/nodes", map[string]any{"kind": "host", "name": host, "host": host}).Status
	}
	// An ordinary installation monitors its own network.
	if s := add("10.0.0.5"); s != 200 {
		t.Fatalf("a private address on an ordinary instance: %d", s)
	}
	e.app.probePrivate = false
	for _, host := range []string{"127.0.0.1", "10.0.0.6", "192.168.1.1", "172.17.0.1", "169.254.169.254", "::1", "fd00::1", "0.0.0.1",
		"2002:7f00:1::1", "db", "inside.example", "both.example"} {
		if s := add(host); s != 400 {
			t.Errorf("%s accepted where only public addresses are monitored: %d", host, s)
		}
	}
	for _, host := range []string{"198.51.100.9", "public.example", "does-not-resolve.example"} {
		if s := add(host); s != 200 {
			t.Errorf("%s refused: %d", host, s)
		}
	}
	if r := e.req(o.Member, "PATCH", pathf("/api/nodes/%d", o.HostID), map[string]any{"name": "moved inside", "host": "inside.example"}); r.Status != 400 {
		t.Errorf("a host edited to a private name: %d", r.Status)
	}
	if r := e.req(o.Owner, "POST", "/api/import/smokeping", map[string]any{"config": "*** Targets ***\n+ Grp\nmenu = Grp\n++ h\nhost = 10.1.2.3\n"}); r.Status != 400 {
		t.Errorf("import of a private address: %d %s", r.Status, r.Body)
	}
	if lim, _ := e.must(e.req(o.Member, "GET", "/api/me", nil), 200, "me").JSON["limits"].(map[string]any); lim["public_only"] != true {
		t.Errorf("the limits do not say that only public addresses are monitored: %v", lim)
	}
	// What is probed is the address the name stood for when it was checked.
	if addr, known, err := publicAddress(context.Background(), "public.example"); err != nil || !known || addr != "198.51.100.7" {
		t.Errorf("address to probe: %q %v %v", addr, known, err)
	}
	// A stored host that is private now (it was added before, or its name
	// moved) is not probed: the cycle counts as lost without a packet sent.
	start := time.Now()
	rtts, sent, recv := fpingOnce(context.Background(), hostSpec{host: "inside.example", pingCount: 5, packetSize: 56, publicOnly: true})
	if len(rtts) != 0 || sent != 5 || recv != 0 || time.Since(start) > time.Second {
		t.Errorf("cycle for a private host: %v %d %d after %s", rtts, sent, recv, time.Since(start))
	}
	if _, err := e.app.traceHost(context.Background(), o.Owner.OrgID, o.HostID, "inside.example", "manual", ""); !errors.Is(err, errPrivateProbe) {
		t.Errorf("trace to a private host: %v", err)
	}
	// An organization exempt from the limits of a test instance is exempt here too.
	if !publicTargetsOnly(false, true, false) || publicTargetsOnly(false, true, true) || publicTargetsOnly(true, true, false) || !publicTargetsOnly(false, false, true) {
		t.Error("publicTargetsOnly: wrong for one of the combinations")
	}
	t.Setenv("PROBE_PRIVATE_TARGETS", "")
	if probePrivateFromEnv(true) || !probePrivateFromEnv(false) {
		t.Error("default: private addresses are probed unless this is a test instance")
	}
	t.Setenv("PROBE_PRIVATE_TARGETS", "no")
	if probePrivateFromEnv(false) {
		t.Error("PROBE_PRIVATE_TARGETS=no is not read")
	}
}

func TestProberKeepsToTheScheduleWhenRestarted(t *testing.T) {
	m := newProberMgr(nil)
	var cycles atomic.Int32
	m.cycleFn = func(context.Context, hostSpec) { cycles.Add(1) }
	ran := func() int { return int(cycles.Load()) }
	s := hostSpec{id: 1, orgID: 9, host: "192.0.2.1", intervalS: 60, pingCount: 5, packetSize: 56}
	// Twenty restarts in a row (a host edited again and again), and the
	// same address under a new host: one cycle, not one per restart.
	for i := 0; i < 20; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		spec := s
		spec.id = int64(1 + i%2)
		done := make(chan struct{})
		go func() { m.probe(ctx, spec); close(done) }()
		reaches(t, 1, ran) // the first one probes at once
		time.Sleep(5 * time.Millisecond)
		cancel()
		<-done
	}
	if n := cycles.Load(); n != 1 {
		t.Fatalf("%d cycles after 20 restarts within one interval", n)
	}
	// Another address, or the same address in another organization, starts at once.
	for i, spec := range []hostSpec{{id: 3, orgID: 9, host: "192.0.2.2", intervalS: 60}, {id: 4, orgID: 10, host: "192.0.2.1", intervalS: 60}} {
		ctx, cancel := context.WithCancel(context.Background())
		go m.probe(ctx, spec)
		reaches(t, 2+i, ran)
		cancel()
	}
	if n := cycles.Load(); n != 3 {
		t.Errorf("%d cycles, want 3: new targets are probed at once", n)
	}
	// Once the interval has passed the restarted prober runs.
	m.now = func() time.Time { return time.Now().Add(61 * time.Second) }
	ctx, cancel := context.WithCancel(context.Background())
	go m.probe(ctx, s)
	reaches(t, 4, ran)
	cancel()
	if n := cycles.Load(); n != 4 {
		t.Errorf("%d cycles, want 4: the interval has passed", n)
	}
	for _, kv := range childEnv() {
		if k, _, _ := strings.Cut(kv, "="); k != "PATH" && k != "HOME" && k != "TZ" && k != "LC_ALL" {
			t.Errorf("a program run by the server would get %s", k)
		}
	}
}

// ----- accounts, sessions, invitations -----

func TestSessionsEndWhenSignInChanges(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("sessend")
	a := o.Member
	second := func() *actor {
		t.Helper()
		c := e.must(e.login(a.Email, a.Password, ""), 200, "second session").cookie(sessionCookie)
		return &actor{Email: a.Email, Token: c.Value}
	}
	other := second()
	newMail := uniqueEmail("moved")
	e.must(e.req(a, "POST", "/api/account/email", map[string]any{"email": newMail, "password": a.Password}), 200, "email change")
	a.Email = newMail
	if r := e.req(other, "GET", "/api/me", nil); r.Status != 401 {
		t.Errorf("another session after a change of address: %d", r.Status)
	}
	e.must(e.req(a, "GET", "/api/me", nil), 200, "the session that made the change")

	other = second()
	secret := e.must(e.req(a, "POST", "/api/account/2fa/setup", map[string]any{"password": a.Password}), 200, "setup").JSON["secret"].(string)
	e.must(e.req(a, "POST", "/api/account/2fa/enable", map[string]any{"code": currentTotp(t, secret, 0)}), 200, "enable")
	if r := e.req(other, "GET", "/api/me", nil); r.Status != 401 {
		t.Errorf("another session after two-factor was turned on: %d", r.Status)
	}
	e.must(e.req(a, "POST", "/api/account/2fa/disable", map[string]any{"password": a.Password}), 200, "disable")

	// Signing out everywhere else, on request.
	s1, s2 := second(), second()
	r := e.must(e.req(s1, "POST", "/api/account/sessions/end-others", nil), 200, "end others")
	if n, _ := r.JSON["ended"].(float64); n != 2 {
		t.Errorf("sessions ended: %v, want 2", r.JSON["ended"])
	}
	if e.req(s2, "GET", "/api/me", nil).Status != 401 || e.req(a, "GET", "/api/me", nil).Status != 401 || e.req(s1, "GET", "/api/me", nil).Status != 200 {
		t.Error("end-others must end every session but the one that asked")
	}
	// A user keeps the newest sessions only.
	for i := 0; i < maxSessions+5; i++ {
		second()
	}
	var n int
	_ = testDB.QueryRow(context.Background(), `SELECT count(*) FROM sessions WHERE user_id = $1`, a.ID).Scan(&n)
	if n != maxSessions {
		t.Errorf("%d sessions of one user, at most %d are kept", n, maxSessions)
	}
	// Changing the address has a budget of its own (the answer tells
	// whether an address has an account).
	cur := &actor{Email: a.Email, Token: second().Token}
	last := 0
	for i := 0; i < maxEmailChanges+1; i++ {
		last = e.req(cur, "POST", "/api/account/email", map[string]any{"email": o.Owner.Email, "password": a.Password}).Status
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("address changes past their budget: %d", last)
	}
}

func TestPasswordsAndAddressesThatAreRefused(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("weakpw")
	for _, pw := range []string{"password", "12345678", "Password123", "qwertyuiop", "aaaaaaaaaa", "DRIFTBAND"} {
		email := uniqueEmail("weak")
		if r := e.req(anon, "POST", "/api/auth/register-org", map[string]any{"org_name": "Weak", "email": email, "password": pw}); r.Status != 400 {
			t.Errorf("registration with %q: %d", pw, r.Status)
		}
		if r := e.req(o.Member, "POST", "/api/account/password", map[string]any{"current": o.Member.Password, "new": pw, "confirm": pw}); r.Status != 400 {
			t.Errorf("password changed to %q: %d", pw, r.Status)
		}
	}
	own := uniqueEmail("ownname")
	if r := e.req(anon, "POST", "/api/auth/register-org", map[string]any{"org_name": "Own", "email": own, "password": strings.ToUpper(own)}); r.Status != 400 {
		t.Errorf("the address as the password: %d", r.Status)
	}
	if r := e.req(anon, "POST", "/api/auth/accept-invite", map[string]any{"token": o.InviteToken, "email": uniqueEmail("wj"), "password": "iloveyou1"}); r.Status != 400 {
		t.Errorf("invitation accepted with a common password: %d", r.Status)
	}
	// Addresses with characters nobody sees: a second account that looks like the first.
	for _, mail := range []string{"ad\u200bmin@example.org", "admin\u202e@example.org", "ad\u00admin@example.org", "admin@exam\ufeffple.org"} {
		if validEmail(mail) {
			t.Errorf("address %q accepted", mail)
		}
	}
	if !validEmail("zażółć@example.org") {
		t.Error("an address with letters outside ASCII refused")
	}
	// Names keep no control or direction characters.
	if got := cleanLabel(" core\u202e router\x07\n "); got != "core router" {
		t.Errorf("cleanLabel: %q", got)
	}
	r := e.must(e.req(o.Owner, "POST", "/api/nodes", map[string]any{"kind": "folder", "name": "edge\u202e site"}), 200, "folder")
	var name string
	_ = testDB.QueryRow(context.Background(), `SELECT name FROM nodes WHERE id = $1`, int64(r.JSON["id"].(float64))).Scan(&name)
	if strings.ContainsRune(name, '\u202e') {
		t.Errorf("stored name keeps a direction mark: %q", name)
	}
}

func TestInvitationsDoNotOutliveTheirAuthor(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("invauthor")
	admin2 := e.invite(o.Owner, "admin", "invauthor-admin2")
	tok := func(a *actor, role string) string {
		return e.must(e.req(a, "POST", "/api/invites", map[string]any{"role": role}), 200, "invite").JSON["token"].(string)
	}
	byRemoved, byDemoted := tok(admin2, "admin"), tok(o.Admin, "admin")
	// The list names the author and holds no token; the database holds a digest.
	list := e.must(e.req(o.Owner, "GET", "/api/invites", nil), 200, "list")
	if strings.Contains(string(list.Body), byRemoved) || strings.Contains(string(list.Body), `"token"`) || !strings.Contains(string(list.Body), admin2.Email) {
		t.Errorf("list of invitations: %s", list.Body)
	}
	var plain int
	_ = testDB.QueryRow(context.Background(), `SELECT count(*) FROM invites WHERE token IN ($1, $2) OR length(token) <> 64`, byRemoved, byDemoted).Scan(&plain)
	if plain != 0 {
		t.Errorf("%d invitations stored with their token", plain)
	}
	e.must(e.req(o.Owner, "DELETE", pathf("/api/users/%d", admin2.ID), nil), 200, "remove the admin")
	e.must(e.req(o.Owner, "PATCH", pathf("/api/users/%d/role", o.Admin.ID), map[string]any{"role": "member"}), 200, "demote the other admin")
	for name, token := range map[string]string{"removed": byRemoved, "demoted": byDemoted} {
		if r := e.req(anon, "POST", "/api/auth/accept-invite", map[string]any{"token": token, "email": uniqueEmail("back"), "password": "Joiner-pass-1234"}); r.Status != 410 {
			t.Errorf("invitation of a %s admin still works: %d", name, r.Status)
		}
	}
	// An invitation stored before digests keeps working after the conversion.
	old := randomToken()
	if _, err := testDB.Exec(context.Background(), `INSERT INTO invites (token, org_id, role, expires_at) VALUES ($1, $2, 'member', now() + interval '1 hour')`, old, o.Owner.OrgID); err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.Exec(context.Background(), `UPDATE invites SET token = encode(sha256(convert_to(token, 'UTF8')), 'hex') WHERE length(token) = 43`); err != nil {
		t.Fatal(err)
	}
	e.must(e.req(anon, "POST", "/api/auth/accept-invite", map[string]any{"token": old, "email": uniqueEmail("old"), "password": "Joiner-pass-1234"}), 200, "an invitation from before")
}

func TestTemporaryPassword(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("temppw")
	super := e.superadmin()
	r := e.must(e.req(super, "POST", pathf("/api/admin/users/%d/reset-password", o.Member.ID), map[string]any{}), 200, "reset")
	temp := r.JSON["password"].(string)
	if exp, _ := r.JSON["expires_at"].(float64); int64(exp) < time.Now().Add(23*time.Hour).Unix() {
		t.Errorf("expiry of the temporary password: %v", r.JSON["expires_at"])
	}
	c := e.must(e.login(o.Member.Email, temp, ""), 200, "sign-in with the temporary password").cookie(sessionCookie)
	u := &actor{Email: o.Member.Email, Token: c.Value}
	// Until the password is replaced only the way to a new one is open.
	if me := e.must(e.req(u, "GET", "/api/me", nil), 200, "me"); me.JSON["must_change_password"] != true {
		t.Errorf("me does not ask for a new password: %s", me.Body)
	}
	for _, p := range [][2]string{{"GET", "/api/tree"}, {"GET", "/api/users"}, {"POST", "/api/account/name"}, {"POST", "/api/account/2fa/setup"}} {
		if r := e.req(u, p[0], p[1], map[string]any{}); r.Status != 403 || r.JSON["password_change_required"] != true {
			t.Errorf("%s %s with a temporary password: %d %s", p[0], p[1], r.Status, r.Body)
		}
	}
	e.must(e.req(u, "POST", "/api/account/password", map[string]any{"current": temp, "new": "My-own-pass-2468", "confirm": "My-own-pass-2468"}), 200, "own password")
	e.must(e.req(u, "GET", "/api/tree", nil), 200, "after the change")
	// A temporary password nobody used stops working.
	temp = e.must(e.req(super, "POST", pathf("/api/admin/users/%d/reset-password", o.Member.ID), map[string]any{}), 200, "reset").JSON["password"].(string)
	if _, err := testDB.Exec(context.Background(), `UPDATE users SET temp_password_expires = now() - interval '1 minute' WHERE id = $1`, o.Member.ID); err != nil {
		t.Fatal(err)
	}
	if r := e.login(o.Member.Email, temp, ""); r.Status != 403 || !strings.Contains(string(r.Body), "expired") {
		t.Errorf("expired temporary password: %d %s", r.Status, r.Body)
	}
	if r := e.login(o.Member.Email, "Wrong-pass-123", ""); r.Status != 401 {
		t.Errorf("a wrong password for an account with an expired temporary one must look like any wrong password: %d", r.Status)
	}
}

func TestPlatformLimitsKeepWhatWasNotSent(t *testing.T) {
	e := newEnv(t)
	e.app.testMode = true
	o := e.newOrg("limkeep")
	super := e.superadmin()
	path := pathf("/api/admin/orgs/%d/limits", o.Owner.OrgID)
	e.must(e.req(super, "PATCH", path, map[string]any{"host_limit": 25}), 200, "limit")
	r := e.must(e.req(super, "PATCH", path, map[string]any{"exempt_limits": true}), 200, "exemption alone")
	if v, _ := r.JSON["effective_host_limit"].(float64); v != 25 {
		t.Errorf("the limit after changing the exemption alone: %v, want 25", r.JSON["effective_host_limit"])
	}
	r = e.must(e.req(super, "PATCH", path, map[string]any{"host_limit": nil, "exempt_limits": false}), 200, "back to the default")
	if v, _ := r.JSON["effective_host_limit"].(float64); v != testHostLimit {
		t.Errorf("null must restore the default: %v", r.JSON["effective_host_limit"])
	}
	for _, bad := range []any{-1, 100001, "ten", 1.5} {
		if r := e.req(super, "PATCH", path, map[string]any{"host_limit": bad}); r.Status != 400 {
			t.Errorf("host_limit %v: %d", bad, r.Status)
		}
	}
}

func TestMaintenanceWindowFarAway(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("maintfar")
	now := time.Now().Unix()
	for name, b := range map[string]map[string]any{
		"centuries long":         {"name": "x", "starts_at": now + 60, "ends_at": now + 9223372037},
		"ends in 2319":           {"name": "x", "starts_at": now + 60, "ends_at": 11017296000},
		"the largest number":     {"name": "x", "starts_at": now + 60, "ends_at": int64(9223372036854775807)},
		"starts after year 2100": {"name": "x", "starts_at": 4102444801, "ends_at": 4102448400},
	} {
		if r := e.req(o.Owner, "POST", "/api/notify/maintenance", b); r.Status != 400 {
			t.Errorf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	e.must(e.req(o.Owner, "POST", "/api/notify/maintenance", map[string]any{"name": "a month", "starts_at": now + 60, "ends_at": now + 60 + 31*86400}), 200, "31 days")
}

func TestRefusalsDoNotFillTheAuditLog(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("denyflood")
	t0 := dbNow(t)
	for i := 0; i < maxDeniedNotes+25; i++ {
		if r := e.req(o.Member, "GET", "/api/audit", nil); r.Status != 403 {
			t.Fatalf("member reading the audit log: %d", r.Status)
		}
	}
	if n := auditCount(t, o.Member.Email, "denied.audit.list", t0); n != maxDeniedNotes {
		t.Errorf("%d refusals written down, want %d", n, maxDeniedNotes)
	}
}

// ----- the server itself -----

func TestRequestLinesAndForwardedPorts(t *testing.T) {
	if got := logSafe("/api/x\nsecond line\r\u2028"); strings.ContainsAny(got, "\r\n\u2028") {
		t.Errorf("logSafe leaves a line break: %q", got)
	}
	if got := logSafe(strings.Repeat("a", 5000)); len(got) > 310 {
		t.Errorf("logSafe leaves %d characters", len(got))
	}
	a := &App{trusted: parseTrustedProxies("10.0.0.0/8")}
	for chain, want := range map[string]string{
		"203.0.113.5:51234, 10.0.0.2":      "203.0.113.5",
		"[2001:db8::5]:51234, 10.0.0.2:80": "2001:db8::5",
		"203.0.113.5, 10.0.0.2":            "203.0.113.5",
		"garbage, 10.0.0.2":                "10.0.0.2",
	} {
		if got := a.forwardedClient([]string{chain}); got != want {
			t.Errorf("X-Forwarded-For %q: client %q, want %q", chain, got, want)
		}
	}
}

func TestStampedAssetsMustCarryTheirHash(t *testing.T) {
	e := newEnv(t)
	real := fmt.Sprintf("%x", sha256.Sum256([]byte("console.log(1)")))[:10]
	for path, want := range map[string]string{
		"/app.js?v=" + real:       "public, max-age=31536000, immutable",
		"/app.js?v=0123456789":    "public, max-age=60",
		"/app.js?v=" + real + "0": "public, max-age=60",
		"/app.js?v=":              "public, max-age=60",
	} {
		if cc := e.req(anon, "GET", path, nil).Header.Get("Cache-Control"); cc != want {
			t.Errorf("%s: Cache-Control %q, want %q", path, cc, want)
		}
	}
}

func TestWellKnownIsNotThePage(t *testing.T) {
	e := newEnv(t)
	if r := e.req(anon, "GET", "/.well-known/security.txt", nil); r.Status != 404 || strings.Contains(string(r.Body), "<title>") {
		t.Errorf("a missing /.well-known file: %d %.40s", r.Status, r.Body)
	}
	_ = os.MkdirAll(e.web+"/.well-known", 0o755)
	_ = os.WriteFile(e.web+"/.well-known/security.txt", []byte("Contact: mailto:security@example.org\n"), 0o644)
	if r := e.req(anon, "GET", "/.well-known/security.txt", nil); r.Status != 200 || !strings.HasPrefix(string(r.Body), "Contact:") {
		t.Errorf("security.txt: %d %.40s", r.Status, r.Body)
	}
}

func TestDatabaseSessionIsRestricted(t *testing.T) {
	needDB(t)
	ctx := context.Background()
	var user, timeout, lock, idle, temp string
	var super bool
	if err := testDB.QueryRow(ctx, `SELECT current_user, (SELECT rolsuper FROM pg_roles WHERE rolname = current_user),
		current_setting('statement_timeout'), current_setting('lock_timeout'),
		current_setting('idle_in_transaction_session_timeout'), current_setting('temp_file_limit')`).
		Scan(&user, &super, &timeout, &lock, &idle, &temp); err != nil {
		t.Fatal(err)
	}
	if user != appRole || super {
		t.Errorf("the application's statements run as %q (superuser: %v)", user, super)
	}
	if timeout != dbStatementTimeout || lock != dbLockTimeout || idle != dbIdleInTxTimeout || temp != dbTempFileLimit {
		t.Errorf("session limits: statement %s, lock %s, idle in transaction %s, temporary files %s", timeout, lock, idle, temp)
	}
	// What a superuser could do through one statement is refused.
	for _, q := range []string{
		`COPY (SELECT 1) TO PROGRAM 'true'`,
		`SELECT pg_read_file('/etc/passwd')`,
		`CREATE TABLE planted (x int)`,
		`ALTER TABLE users ADD COLUMN planted int`,
		`SET temp_file_limit = -1`,
	} {
		if _, err := testDB.Exec(ctx, q); err == nil {
			t.Errorf("%s was allowed", q)
		}
	}
	// A statement that does not end stops, and says so.
	tx, err := testDB.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout = '200ms'`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT pg_sleep(5)`); err == nil || !strings.Contains(err.Error(), "statement timeout") {
		t.Errorf("a statement past its time: %v", err)
	}
}

func TestAuditRetention(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("auditkeep")
	ctx := context.Background()
	if _, err := testDB.Exec(ctx, `INSERT INTO audit_log (org_id, user_email, action, created_at) VALUES
		($1, 'old@example.org', 'test.old', now() - interval '500 days'), ($1, 'new@example.org', 'test.new', now() - interval '300 days')`, o.Owner.OrgID); err != nil {
		t.Fatal(err)
	}
	count := func(action string) (n int) {
		_ = testDB.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE org_id = $1 AND action = $2`, o.Owner.OrgID, action).Scan(&n)
		return n
	}
	h := newHousekeeper(testDB)
	h.auditDays = 0
	h.sweep(ctx)
	if count("test.old") != 1 {
		t.Fatal("AUDIT_RETENTION_DAYS=0 must keep everything")
	}
	h.auditDays = 400
	h.sweep(ctx)
	if count("test.old") != 0 || count("test.new") != 1 {
		t.Errorf("after the sweep: old %d, new %d", count("test.old"), count("test.new"))
	}
	for v, want := range map[string]int{"": defaultAuditRetentionDays, "0": 0, "90": 90, "7": defaultAuditRetentionDays, "-5": defaultAuditRetentionDays, "x": defaultAuditRetentionDays} {
		t.Setenv("AUDIT_RETENTION_DAYS", v)
		if got := auditRetentionDays(); got != want {
			t.Errorf("AUDIT_RETENTION_DAYS=%q: %d, want %d", v, got, want)
		}
	}
}

func TestRateLimiterReservations(t *testing.T) {
	l := newRateLimiter()
	b := []budget{{"a", 2}, {"b", 5}}
	if !l.take(b...) || !l.take(b...) || l.take(b...) {
		t.Fatal("take must stop at the smallest budget")
	}
	if l.entries["b"].fails != 2 {
		t.Errorf("a refused take counted on the other budget: %d", l.entries["b"].fails)
	}
	l.refund("a", "b", "missing")
	if !l.take(b...) || l.take(b...) {
		t.Error("refund must give exactly one unit back")
	}
	if !l.first("note") || l.first("note") {
		t.Error("first must be true once per window")
	}
	if !l.takeN("n", 10, 7) || l.takeN("n", 10, 4) || !l.takeN("n", 10, 3) {
		t.Error("takeN must take all units or none")
	}
	now := time.Now()
	l.now = func() time.Time { return now.Add(rateWindow + time.Second) }
	if !l.take(b...) || !l.first("note") {
		t.Error("a new window starts with full budgets")
	}
}
