package main

// Route tracing: which routers answer on the way to a host, taken when an
// alert rule with that option starts alerting or recovers, and on request.
// An alert then says where the answers stop, and whether the path differs
// from the last one that reached the host.
//
// The trace is run by traceroute(8) as a separate process, in its ICMP
// mode, which needs no privileges where unprivileged ICMP sockets are
// allowed (the same sysctl fping relies on). The address is the host's
// stored address, validated when it was saved and again here, and is passed
// as a single argument after "--".
//
// The first hops of every trace lie in the network of whoever runs the
// instance. TRACE_FIRST_HOP sets the hop traces start at, so an operator
// whose instance is shared with others can leave that part out;
// TRACEROUTE=no turns tracing off.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	traceMaxHops  = 20
	traceTimeout  = 30 * time.Second
	traceCooldown = 30 * time.Second // between two traces of one host
	traceParallel = 4                // traces running at once
	traceKeep     = 50               // traces kept per host
)

type traceHop struct {
	TTL  int      `json:"ttl"`
	Addr string   `json:"addr,omitempty"` // empty: no answer from this hop
	RTT  *float64 `json:"rtt,omitempty"`  // ms
}

type hostTrace struct {
	ID          int64      `json:"id"`
	Reason      string     `json:"reason"` // alert | recovery | manual
	RequestedBy string     `json:"requested_by,omitempty"`
	Reached     bool       `json:"reached"`
	Hops        []traceHop `json:"hops"`
	At          int64      `json:"at"`
	Summary     string     `json:"summary"`
	Change      string     `json:"change,omitempty"` // against the last trace that reached the host
}

type tracer struct {
	path     string
	firstHop int
	sem      chan struct{}

	mu   sync.Mutex
	last map[int64]time.Time
	now  func() time.Time
}

// tracerFromEnv returns nil when tracing is turned off or traceroute is not
// installed (an image built without it).
func tracerFromEnv() *tracer {
	if v := strings.TrimSpace(os.Getenv("TRACEROUTE")); v != "" && !parseBoolEnv(v) {
		return nil
	}
	path, err := exec.LookPath("traceroute")
	if err != nil {
		return nil
	}
	first := 1
	if v := strings.TrimSpace(os.Getenv("TRACE_FIRST_HOP")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n >= traceMaxHops {
			log.Fatalf("TRACE_FIRST_HOP must be a number from 1 to %d", traceMaxHops-1)
		}
		first = n
	}
	return newTracer(path, first)
}

func newTracer(path string, firstHop int) *tracer {
	return &tracer{path: path, firstHop: firstHop, sem: make(chan struct{}, traceParallel), last: map[int64]time.Time{}, now: time.Now}
}

var (
	traceHeadRe = regexp.MustCompile(`^traceroute to \S+ \(([0-9A-Fa-f:.]+)\)`)
	traceHopRe  = regexp.MustCompile(`^\s*(\d+)\s+(?:\*|([0-9A-Fa-f:.]+)\s+([0-9.]+)\s+ms)`)
)

// parseTrace reads traceroute's output (one probe per hop, numeric). The
// silent hops after the last answer are left out: reached says whether that
// last answer came from the host itself.
func parseTrace(out string) (hops []traceHop, reached bool) {
	target := ""
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if m := traceHeadRe.FindStringSubmatch(line); m != nil {
			target = m[1]
			continue
		}
		m := traceHopRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ttl, err := strconv.Atoi(m[1])
		if err != nil || ttl < 1 || ttl > 255 || len(hops) >= 64 {
			continue
		}
		h := traceHop{TTL: ttl, Addr: m[2]}
		if m[3] != "" {
			if v, err := strconv.ParseFloat(m[3], 64); err == nil {
				h.RTT = &v
			}
		}
		hops = append(hops, h)
	}
	for len(hops) > 0 && hops[len(hops)-1].Addr == "" {
		hops = hops[:len(hops)-1]
	}
	if hops == nil {
		hops = []traceHop{}
	}
	return hops, target != "" && len(hops) > 0 && hops[len(hops)-1].Addr == target
}

var errTraceBusy = errors.New("a route to this host was traced a moment ago; try again shortly")

// run traces the route to addr for host hostID. It refuses a host that was
// traced within traceCooldown and waits for a free slot otherwise.
func (t *tracer) run(ctx context.Context, hostID int64, addr string) ([]traceHop, bool, error) {
	if !validHostAddr(addr) {
		return nil, false, errors.New("not a host address")
	}
	t.mu.Lock()
	now := t.now()
	if last, ok := t.last[hostID]; ok && now.Sub(last) < traceCooldown {
		t.mu.Unlock()
		return nil, false, errTraceBusy
	}
	t.last[hostID] = now
	for id, at := range t.last {
		if now.Sub(at) > traceCooldown {
			delete(t.last, id)
		}
	}
	t.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, traceTimeout)
	defer cancel()
	select {
	case t.sem <- struct{}{}:
		defer func() { <-t.sem }()
	case <-ctx.Done():
		return nil, false, errors.New("too many traces are running; try again shortly")
	}
	// #nosec G204 -- fixed program and options; the address is validated above and follows "--"
	cmd := exec.CommandContext(ctx, t.path, "-n", "-I", "-q", "1", "-w", "1",
		"-f", strconv.Itoa(t.firstHop), "-m", strconv.Itoa(traceMaxHops), "--", addr)
	cmd.Env = childEnv()
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.Output()
	if len(out) > 1<<16 {
		out = out[:1<<16]
	}
	hops, reached := parseTrace(string(out))
	if err != nil && len(hops) == 0 {
		if ctx.Err() != nil {
			return nil, false, errors.New("the trace took too long")
		}
		return nil, false, errors.New("the route could not be traced (does the address resolve?)")
	}
	return hops, reached, nil
}

// traceSummary says in one line how far the trace got.
func traceSummary(hops []traceHop, reached bool) string {
	if len(hops) == 0 {
		return "Route: no router on the way answered."
	}
	last := hops[len(hops)-1]
	if reached {
		return fmt.Sprintf("Route: the host answers at hop %d.", last.TTL)
	}
	return fmt.Sprintf("Route: the last answer came from %s (hop %d); nothing answers beyond it.", last.Addr, last.TTL)
}

// traceChange compares a trace with an earlier one that reached the host
// and names the first hop where they part; "" when they agree.
func traceChange(prev, cur []traceHop) string {
	at := map[int]string{}
	for _, h := range prev {
		if h.Addr != "" {
			at[h.TTL] = h.Addr
		}
	}
	for _, h := range cur {
		if was, ok := at[h.TTL]; ok && h.Addr != "" && was != h.Addr {
			return fmt.Sprintf("The path changed at hop %d: it was %s, now %s.", h.TTL, was, h.Addr)
		}
	}
	return ""
}

// traceHost traces the route to a host, stores it and returns it with the
// comparison against the last trace that reached the host.
func (a *App) traceHost(ctx context.Context, orgID, hostID int64, addr, reason, by string) (*hostTrace, error) {
	if a.tracer == nil {
		return nil, errors.New("route tracing is not available on this instance")
	}
	// Where only public addresses are monitored, the route is traced to
	// the address the name stands for right now, checked first.
	if a.publicTargetsOnly(ctx, orgID) {
		public, known, err := publicAddress(ctx, addr)
		if err != nil {
			return nil, err
		}
		if !known {
			return nil, errors.New("the route could not be traced (does the address resolve?)")
		}
		addr = public
	}
	hops, reached, err := a.tracer.run(ctx, hostID, addr)
	if err != nil {
		return nil, err
	}
	tr := &hostTrace{Reason: reason, RequestedBy: by, Reached: reached, Hops: hops, At: time.Now().Unix(), Summary: traceSummary(hops, reached)}
	var prev []byte
	if a.db.QueryRow(ctx, `SELECT hops FROM host_traces WHERE host_id = $1 AND reached ORDER BY id DESC LIMIT 1`, hostID).Scan(&prev) == nil {
		var was []traceHop
		if json.Unmarshal(prev, &was) == nil {
			tr.Change = traceChange(was, hops)
		}
	}
	j, _ := json.Marshal(hops)
	if err := a.db.QueryRow(ctx, `INSERT INTO host_traces (org_id, host_id, reason, requested_by, reached, hops)
		VALUES ($1,$2,$3,NULLIF($4,''),$5,$6) RETURNING id`, orgID, hostID, reason, by, reached, j).Scan(&tr.ID); err != nil {
		return nil, errors.New("the trace could not be stored")
	}
	_, _ = a.db.Exec(ctx, `DELETE FROM host_traces WHERE host_id = $1 AND id NOT IN
		(SELECT id FROM host_traces WHERE host_id = $1 ORDER BY id DESC LIMIT $2)`, hostID, traceKeep)
	return tr, nil
}

// hostOfOrg resolves the host of the path for the caller's organization.
func (a *App) hostOfOrg(r *http.Request) (id int64, addr, name string, ok bool) {
	id, err := pathID(r, "id")
	if err != nil {
		return 0, "", "", false
	}
	err = a.db.QueryRow(r.Context(), `SELECT COALESCE(host, ''), name FROM nodes WHERE id = $1 AND org_id = $2 AND kind = 'host'`,
		id, userFrom(r).OrgID).Scan(&addr, &name)
	return id, addr, name, err == nil
}

// handleListTraces returns the newest traces of a host, each compared with
// the one before it that reached the host.
func (a *App) handleListTraces(w http.ResponseWriter, r *http.Request) {
	id, _, _, ok := a.hostOfOrg(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "host not found")
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT id, reason, COALESCE(requested_by, ''), reached, hops, created_at
		FROM host_traces WHERE host_id = $1 ORDER BY id DESC LIMIT 20`, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	defer rows.Close()
	out := []*hostTrace{}
	for rows.Next() {
		var t hostTrace
		var hops []byte
		var at time.Time
		if rows.Scan(&t.ID, &t.Reason, &t.RequestedBy, &t.Reached, &hops, &at) != nil {
			continue
		}
		_ = json.Unmarshal(hops, &t.Hops)
		if t.Hops == nil {
			t.Hops = []traceHop{}
		}
		t.At, t.Summary = at.Unix(), traceSummary(t.Hops, t.Reached)
		out = append(out, &t)
	}
	// newest first: each is compared with the nearest older one that reached
	for i, t := range out {
		for _, older := range out[i+1:] {
			if older.Reached {
				t.Change = traceChange(older.Hops, t.Hops)
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"available": a.tracer != nil, "traces": out})
}

// handleTraceNow traces the route to a host on request.
func (a *App) handleTraceNow(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	id, addr, name, ok := a.hostOfOrg(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "host not found")
		return
	}
	if a.tracer == nil {
		writeErr(w, http.StatusServiceUnavailable, "route tracing is not available on this instance")
		return
	}
	tr, err := a.traceHost(r.Context(), u.OrgID, id, addr, "manual", u.Email)
	if err != nil {
		code := http.StatusBadGateway
		if errors.Is(err, errTraceBusy) {
			code = http.StatusTooManyRequests
		}
		writeErr(w, code, err.Error())
		return
	}
	a.audit(r.Context(), u, clientIP(r), "host.trace", name+" ("+addr+")")
	writeJSON(w, http.StatusOK, tr)
}
