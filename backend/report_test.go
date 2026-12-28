package main

// Host reports: what the analysis counts, what the document says, and the
// rules of the route that builds it. See SECURITY-TESTING.md.

import (
	"context"
	"math"
	"regexp"
	"strings"
	"testing"
	"time"
)

// cyc builds a probe cycle of 20 pings for the analysis tests.
func cyc(ts int64, recv int, med float64) reportCycle {
	c := reportCycle{ts: ts, sent: 20, recv: int32(recv), med: float32(math.NaN()), lo: float32(math.NaN()), hi: float32(math.NaN())}
	if recv > 0 {
		c.med, c.lo, c.hi = float32(med), float32(med*0.9), float32(med*1.5)
	}
	return c
}

// Three hours at one measurement a minute: five minutes unreachable followed
// closely by a measurement with loss, three slow minutes later on, and
// twenty minutes without any measurement.
func reportFixture() (c []reportCycle, from, to int64) {
	from = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC).Unix()
	to = from + 3*3600
	for m := int64(0); m < 180; m++ {
		ts := from + m*60
		switch {
		case m >= 120 && m < 140: // not probed
		case m >= 30 && m < 35:
			c = append(c, cyc(ts, 0, 0))
		case m == 36:
			c = append(c, cyc(ts, 15, 5))
		case m >= 90 && m < 93:
			c = append(c, cyc(ts, 20, 50))
		default:
			c = append(c, cyc(ts, 20, 5))
		}
	}
	return c, from, to
}

func TestReportAnalysis(t *testing.T) {
	c, from, to := reportFixture()
	a := analyseReport(c, from, to, 60, time.UTC)

	if a.Interval != 60 || a.GapLimit != 180 || a.JoinLimit != 120 {
		t.Errorf("interval %d, gap limit %d, join limit %d", a.Interval, a.GapLimit, a.JoinLimit)
	}
	if a.Baseline != 5 || a.SlowLimit != 15 {
		t.Errorf("typical round-trip time %v, limit %v, want 5 and 15", a.Baseline, a.SlowLimit)
	}
	if a.Cycles != 160 || a.DownCycles != 5 || a.PartialLossCycles() != 1 || a.SlowCycles != 3 {
		t.Errorf("cycles %d, down %d, loss %d, slow %d", a.Cycles, a.DownCycles, a.PartialLossCycles(), a.SlowCycles)
	}
	if a.TimeDown != 300 || a.TimeLoss != 60 || a.TimeSlow != 180 || a.TimeProblems() != 540 {
		t.Errorf("time down %d, loss %d, slow %d", a.TimeDown, a.TimeLoss, a.TimeSlow)
	}
	// 20 minutes were not probed; the cycle before the pause still stands
	// for its own minute
	if a.TimeGap != 20*60 || a.Measured != 160*60 || a.Measured+a.TimeGap != to-from {
		t.Errorf("gap %d s, measured %d s of %d", a.TimeGap, a.Measured, to-from)
	}
	if len(a.Gaps) != 1 || a.Gaps[0].Start != from+120*60 || a.Gaps[0].End != from+140*60 {
		t.Errorf("gaps: %+v", a.Gaps)
	}
	if a.Sent != 160*20 || a.Lost() != 5*20+5 {
		t.Errorf("sent %d, lost %d", a.Sent, a.Lost())
	}
	if got := a.Availability(); math.Abs(got-(1-300.0/9600)) > 1e-9 {
		t.Errorf("availability %v", got)
	}

	// The lossy measurement at minute 36 follows the outage within the
	// join limit: one incident. The slow stretch is another.
	if a.IncidentsTotal != 2 || len(a.Incidents) != 2 {
		t.Fatalf("incidents: %+v", a.Incidents)
	}
	first, second := a.Incidents[0], a.Incidents[1]
	if first.Start != from+30*60 || first.End != from+37*60 || first.Dur() != 7*60 || first.Kind != kindDown ||
		first.TimeDown != 300 || first.TimeLoss != 60 || first.WorstLoss != 1 || first.Cycles != 6 {
		t.Errorf("first incident: %+v", first)
	}
	if first.Detail() != "unreachable 5 min, packet loss 1 min" {
		t.Errorf("detail: %q", first.Detail())
	}
	if second.Start != from+90*60 || second.End != from+93*60 || second.Kind != kindSlow || second.PeakMed != 50 || second.Loss() != 0 {
		t.Errorf("second incident: %+v", second)
	}
	if a.Longest == nil || a.Longest.Start != first.Start {
		t.Errorf("longest: %+v", a.Longest)
	}

	// Hour by hour, and the gap lands in the hour it happened in.
	if a.RowKind != "Hour" || len(a.Rows) != 3 {
		t.Fatalf("rows: %s %+v", a.RowKind, a.Rows)
	}
	if r := a.Rows[0]; r.Cycles != 60 || r.TimeDown != 300 || r.TimeLoss != 60 || r.TimeSlow != 0 || r.TimeGap != 0 {
		t.Errorf("first hour: %+v", r)
	}
	if r := a.Rows[1]; r.TimeSlow != 180 || r.TimeDown != 0 || r.Loss() != 0 || r.Med() <= 5 {
		t.Errorf("second hour: %+v", r)
	}
	if r := a.Rows[2]; r.Cycles != 40 || r.TimeGap != 20*60 {
		t.Errorf("third hour: %+v", r)
	}
}

func TestReportAnalysisEdges(t *testing.T) {
	from := time.Date(2026, 3, 10, 0, 0, 0, 0, time.UTC).Unix()

	// Nothing answered: no round-trip time to judge, one incident.
	var down []reportCycle
	for m := int64(0); m < 30; m++ {
		down = append(down, cyc(from+m*60, 0, 0))
	}
	a := analyseReport(down, from, from+1800, 60, time.UTC)
	if a.HasRTT || a.SlowCycles != 0 || a.IncidentsTotal != 1 || a.TimeDown != 1800 || a.Availability() != 0 {
		t.Errorf("all down: %+v", a)
	}
	if a.Incidents[0].HasPeak() {
		t.Error("an incident without replies has a peak")
	}

	// No measurement at all.
	if a := analyseReport(nil, from, from+3600, 60, time.UTC); a.Cycles != 0 || a.TimeGap != 3600 || len(a.Gaps) != 1 || a.Coverage() != 0 {
		t.Errorf("empty: %+v", a)
	}

	// The host was added in the middle of the period: the time before it
	// is a period without measurements, not a problem.
	var late []reportCycle
	for m := int64(60); m < 120; m++ {
		late = append(late, cyc(from+m*60, 20, 8))
	}
	a = analyseReport(late, from, from+7200, 60, time.UTC)
	if a.TimeGap != 3600 || a.Measured != 3600 || a.IncidentsTotal != 0 || a.Gaps[0].Start != from {
		t.Errorf("late start: gap %d measured %d %+v", a.TimeGap, a.Measured, a.Gaps)
	}

	// More incidents than the table holds: the longest are listed, in
	// order of time, and the totals still count every one.
	var many []reportCycle
	total := reportMaxRows + 20
	for i := 0; i < total; i++ {
		ts := from + int64(i)*600
		for m := int64(0); m < 10; m++ {
			recv := 20
			if m == 0 || i == 7 && m < 3 { // one of them lasts longer
				recv = 10
			}
			many = append(many, cyc(ts+m*60, recv, 5))
		}
	}
	a = analyseReport(many, from, from+int64(total)*600, 60, time.UTC)
	if a.IncidentsTotal != total || len(a.Incidents) != reportMaxRows || a.IncidentsLeftOut() != 20 {
		t.Fatalf("incidents: %d listed of %d", len(a.Incidents), a.IncidentsTotal)
	}
	if a.Longest.Dur() != 180 || a.TimeLoss != int64(total+2)*60 {
		t.Errorf("longest %d s, time with loss %d s", a.Longest.Dur(), a.TimeLoss)
	}
	if len(a.Top) != 5 || a.Top[0].Dur() != 180 || a.Top[1].Dur() != 60 {
		t.Errorf("the longest five: %+v", a.Top)
	}
	for i := 1; i < len(a.Incidents); i++ {
		if a.Incidents[i].Start <= a.Incidents[i-1].Start {
			t.Fatal("incidents are not in order of time")
		}
	}

	// Days and weeks follow the report's time zone.
	loc, err := time.LoadLocation("Europe/Warsaw")
	if err != nil {
		t.Skip("no time zone database:", err)
	}
	day := time.Date(2026, 3, 10, 0, 0, 0, 0, loc).Unix() // a Tuesday
	a = analyseReport([]reportCycle{cyc(day-60, 20, 5), cyc(day, 20, 5)}, day-3*86400, day+86400, 60, loc)
	if a.RowKind != "Day" || len(a.Rows) < 2 || a.Rows[len(a.Rows)-1].Start != day {
		t.Errorf("days: %s %+v", a.RowKind, a.Rows)
	}
	a = analyseReport([]reportCycle{cyc(day, 20, 5)}, day-200*86400, day+86400, 60, loc)
	if a.RowKind != "Week" || time.Unix(a.Rows[len(a.Rows)-1].Start, 0).In(loc).Weekday() != time.Monday {
		t.Errorf("weeks: %s", a.RowKind)
	}
}

func TestReportFormatting(t *testing.T) {
	for in, want := range map[int64]string{0: "0 s", 45: "45 s", 60: "1 min", 125: "2 min 5 s", 3600: "1 h 0 min", 7500: "2 h 5 min", 90000: "1 d 1 h", -5: "0 s"} {
		if got := reportDur(in); got != want {
			t.Errorf("reportDur(%d) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[float64]string{0: "0 %", 0.00001: "< 0.01 %", 0.0042: "0.42 %", 0.125: "12.5 %", 0.9978: "99.78 %", 0.99999: "99.99 %", 1: "100 %"} {
		if got := reportPct(in); got != want {
			t.Errorf("reportPct(%v) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"core-sw1": "core-sw1", "Edge router (Paris)": "Edge-router-Paris", "../../etc/passwd": "etc-passwd",
		`a"b\r\nc`: "a-b-r-nc", "<script>": "script", "żółw": "w", "": "host", "...": "host"} {
		if got := reportSlug(in); got != want {
			t.Errorf("reportSlug(%q) = %q, want %q", in, got, want)
		}
	}
	if reportNum(1234567) != "1,234,567" || reportNum(int64(999)) != "999" {
		t.Error("reportNum")
	}
	for in, want := range map[float64][2]float64{0.7: {0.8, 0.2}, 1.5: {2, 0.5}, 37: {40, 10}, 68: {80, 20}, 90: {100, 20}, 100: {100, 20}} {
		if top, step := niceScale(in); math.Abs(top-want[0]) > 1e-9 || math.Abs(step-want[1]) > 1e-9 {
			t.Errorf("niceScale(%v) = %v, %v", in, top, step)
		}
	}
	from := time.Date(2026, 3, 10, 12, 7, 0, 0, time.UTC).Unix()
	for _, span := range []int64{600, 3600, 86400, 7 * 86400, 30 * 86400, 366 * 86400} {
		ticks := reportTicks(from, from+span, time.UTC)
		if len(ticks) == 0 || len(ticks) > 12 {
			t.Errorf("span %d s: %d ticks", span, len(ticks))
		}
		for _, k := range ticks {
			if k.ts < from || k.ts >= from+span {
				t.Errorf("span %d s: tick outside the period", span)
			}
		}
	}
}

// The report a member gets, as markup for the application and as a file:
// the figures of the period, every stored text as text, nothing that runs.
func TestHostReport(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("report")
	ctx := context.Background()
	// A host and a folder whose names try to be markup.
	r := e.must(e.req(o.Owner, "POST", "/api/nodes", map[string]any{"kind": "folder", "name": `Core <b>links</b>`}), 200, "folder")
	folder := int64(r.JSON["id"].(float64))
	r = e.must(e.req(o.Owner, "POST", "/api/nodes", map[string]any{"kind": "host", "name": `gw <img src=x onerror=alert(1)>`, "host": "192.0.2.77",
		"description": `"><script>alert(2)</script>`, "parent_id": folder}), 200, "host")
	host := int64(r.JSON["id"].(float64))

	// Two hours, one measurement a minute; ten minutes unreachable.
	to := time.Now().Truncate(time.Minute).Add(-time.Minute)
	from := to.Add(-2 * time.Hour)
	for ts := from; ts.Before(to); ts = ts.Add(time.Minute) {
		recv, rtts := 5, []float64{4, 4.5, 5, 5.5, 6}
		if m := int(ts.Sub(from).Minutes()); m >= 40 && m < 50 {
			recv, rtts = 0, []float64{}
		}
		if _, err := testDB.Exec(ctx, `INSERT INTO samples (host_id, ts, sent, recv, rtts) VALUES ($1,$2,5,$3,$4)`, host, ts, recv, rtts); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := testDB.Exec(ctx, `INSERT INTO notify_log (org_id, rule_id, host_id, channel_id, event, message, ok)
		VALUES ($1, $2, $3, $4, 'firing', $5, true), ($1, $2, $3, NULL, 'firing', $5, false), ($1, $2, $3, $4, 'reminder', 'again', true)`,
		o.Owner.OrgID, o.RuleID, host, o.ChannelID, `[ALERT] gw <i>down</i>`); err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.Exec(ctx, `UPDATE notify_log SET created_at = $2 WHERE host_id = $1`, host, from.Add(45*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.Exec(ctx, `INSERT INTO maintenance_windows (org_id, node_id, name, starts_at, ends_at, created_by)
		VALUES ($1, $2, $3, $4, $5, 'owner@example.com'), ($1, NULL, 'whole network', $4, $5, ''), ($1, $6, 'elsewhere', $4, $5, '')`,
		o.Owner.OrgID, folder, `Fibre <u>work</u>`, from.Add(30*time.Minute), from.Add(time.Hour), o.FolderID); err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.Exec(ctx, `INSERT INTO host_traces (org_id, host_id, reason, reached, hops, created_at)
		VALUES ($1, $2, 'alert', false, '[{"ttl":1,"addr":"198.51.100.1","rtt":1.5},{"ttl":2,"addr":"198.51.100.9","rtt":3}]', $3)`,
		o.Owner.OrgID, host, from.Add(41*time.Minute)); err != nil {
		t.Fatal(err)
	}

	t0 := dbNow(t)
	view := map[string]any{"from": from.Unix(), "to": to.Unix(), "tz": "Europe/Warsaw"}
	body := map[string]any{"from": from.Unix(), "to": to.Unix(), "tz": "Europe/Warsaw", "file": true}

	// For the application: markup in a JSON answer, with nothing in it that
	// the application's content policy would have to stop.
	r = e.must(e.req(o.Member, "POST", pathf("/api/nodes/%d/report", host), view), 200, "report")
	if ct := r.Header.Get("Content-Type"); ct != "application/json" || r.Header.Get("Content-Disposition") != "" {
		t.Errorf("report for the application: %q %q", ct, r.Header.Get("Content-Disposition"))
	}
	if !strings.Contains(r.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Errorf("the application's policy is gone: %q", r.Header.Get("Content-Security-Policy"))
	}
	markup, _ := r.JSON["html"].(string)
	if r.JSON["host"] != "gw <img src=x onerror=alert(1)>" || int64(r.JSON["from"].(float64)) != from.Unix() {
		t.Errorf("report answer: %v %v", r.JSON["host"], r.JSON["from"])
	}
	for _, bad := range []string{"<script", "<style", "style=", "<img", "<link", "<html", "<body", "<iframe", "javascript:", " on", "http://", "https://"} {
		if bad == " on" { // an event handler attribute: on...=
			if regexp.MustCompile(`(?i)<[^>]*\son[a-z]+\s*=`).MatchString(markup) {
				t.Error("the markup has an event handler")
			}
			continue
		}
		if strings.Contains(strings.ToLower(markup), bad) {
			t.Errorf("the markup contains %q", bad)
		}
	}
	if !strings.HasPrefix(markup, "<h1>gw &lt;img src=x onerror=alert(1)&gt;</h1>") || !strings.Contains(markup, `<svg viewBox="0 0 1000 440"`) {
		t.Errorf("markup: %.120s", markup)
	}

	// As a file to keep, which may run nothing.
	r = e.must(e.req(o.Member, "POST", pathf("/api/nodes/%d/report", host), body), 200, "report file")
	doc := string(r.Body)
	// the same report, but for the moment each of the two was built at
	built := regexp.MustCompile(`<footer>Generated [0-9: -]+`)
	if !strings.Contains(built.ReplaceAllString(doc, "<footer>"), built.ReplaceAllString(markup, "<footer>")) || !built.MatchString(markup) {
		t.Error("the file does not hold the same report as the application shows")
	}
	if ct := r.Header.Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Errorf("Content-Type %q", ct)
	}
	if cd := r.Header.Get("Content-Disposition"); !regexp.MustCompile(`^attachment; filename="driftband-report-gw-img-src-x-onerror-alert-1-\d{8}-\d{8}\.html"$`).MatchString(cd) {
		t.Errorf("Content-Disposition %q", cd)
	}
	if csp := r.Header.Get("Content-Security-Policy"); csp != "default-src 'none'; style-src 'unsafe-inline'; sandbox" {
		t.Errorf("Content-Security-Policy %q", csp)
	}
	if r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("headers: %v", r.Header)
	}
	low := strings.ToLower(doc)
	for _, bad := range []string{"<script", "<img", "<i>down", "<u>work", "<b>links", "javascript:", "<iframe", "<link", "http://", "https://"} {
		if strings.Contains(low, bad) {
			t.Errorf("the document contains %q", bad)
		}
	}
	for _, want := range []string{
		"gw &lt;img src=x onerror=alert(1)&gt;", "&#34;&gt;&lt;script&gt;alert(2)&lt;/script&gt;", "Core &lt;b&gt;links&lt;/b&gt;",
		"192.0.2.77", "Org report", "Europe/Warsaw",
		"[ALERT] gw &lt;i&gt;down&lt;/i&gt;", "2 (1 failed)", // one line for the message, both deliveries
		"Fibre &lt;u&gt;work&lt;/u&gt;", "whole network", "all hosts",
		"the last answer came from 198.51.100.9 (hop 2)", "an alert began",
		"10 min", "Unreachable", `<svg viewBox="0 0 1000 440"`,
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("the document lacks %q", want)
		}
	}
	if strings.Contains(doc, "elsewhere") || strings.Contains(doc, ">again<") {
		t.Error("the document lists a window of another folder or a reminder")
	}
	// the outage, located to the minute in the report's time zone
	loc, _ := time.LoadLocation("Europe/Warsaw")
	began := from.Add(40 * time.Minute).In(loc).Format("2006-01-02 15:04:05")
	ended := from.Add(50 * time.Minute).In(loc).Format("2006-01-02 15:04:05")
	if !strings.Contains(doc, `<td class="t">`+began+`</td><td class="t">`+ended+`</td><td class="n">10 min</td>`) {
		t.Errorf("the incident from %s to %s is not in the table", began, ended)
	}
	if !strings.Contains(doc, "The host had problems for 10 min in total") || !strings.Contains(doc, "in 1 incident.") {
		t.Errorf("summary: %s", regexp.MustCompile(`(?s)<p class="lead"[^>]*>.*?</p>`).FindString(doc))
	}
	if !auditHas(t, o.Owner.OrgID, o.Member.Email, "host.report", t0) {
		t.Error("the report is not in the audit log")
	}

	// What it refuses.
	now := time.Now().Unix()
	for name, b := range map[string]map[string]any{
		"end before start":  {"from": now - 600, "to": now - 1200},
		"too short":         {"from": now - 120, "to": now},
		"more than a year":  {"from": now - 367*86400, "to": now},
		"no start":          {"to": now},
		"unknown zone":      {"from": now - 3600, "to": now, "tz": "Mars/Olympus_Mons"},
		"zone as a path":    {"from": now - 3600, "to": now, "tz": "../../etc/passwd"},
		"zone with a space": {"from": now - 3600, "to": now, "tz": "Europe/ Warsaw"},
		"unknown field":     {"from": now - 3600, "to": now, "host_id": o.HostID},
	} {
		if r := e.req(o.Member, "POST", pathf("/api/nodes/%d/report", host), b); r.Status != 400 {
			t.Errorf("%s: %d, want 400 (%s)", name, r.Status, r.Body)
		}
	}
	if r := e.req(o.Member, "POST", pathf("/api/nodes/%d/report", host), map[string]any{"from": now - 200*86400, "to": now - 199*86400}); r.Status != 404 {
		t.Errorf("a period without measurements: %d, want 404", r.Status)
	}
	if r := e.req(o.Member, "POST", pathf("/api/nodes/%d/report", folder), body); r.Status != 404 {
		t.Errorf("report of a folder: %d, want 404", r.Status)
	}
	if r := e.req(o.Member, "GET", pathf("/api/nodes/%d/report", host), nil); r.Status == 200 {
		t.Errorf("the report answers a GET: %d", r.Status)
	}
	// more measurements than one report reads
	old := reportMaxCycles
	reportMaxCycles = 50
	if r := e.req(o.Member, "POST", pathf("/api/nodes/%d/report", host), body); r.Status != 400 || !strings.Contains(string(r.Body), "choose a shorter period") {
		t.Errorf("over the measurement limit: %d %s", r.Status, r.Body)
	}
	reportMaxCycles = old
}

// Reports read every measurement of their period: a user has a budget.
func TestHostReportBudget(t *testing.T) {
	e := newEnv(t)
	o := e.newOrg("reportbudget")
	now := time.Now().Unix()
	body := map[string]any{"from": now - 1800, "to": now}
	path := pathf("/api/nodes/%d/report", o.HostID)
	for i := 0; i < maxReportsPerUser; i++ {
		if r := e.req(o.Member, "POST", path, body); r.Status != 200 {
			t.Fatalf("report %d: %d %s", i, r.Status, r.Body)
		}
	}
	t0 := dbNow(t)
	if r := e.req(o.Member, "POST", path, body); r.Status != 429 {
		t.Errorf("over the budget: %d, want 429", r.Status)
	}
	if !auditHas(t, o.Owner.OrgID, o.Member.Email, "denied.host.report", t0) {
		t.Error("refused report not audited")
	}
	e.must(e.req(o.Admin, "POST", path, body), 200, "another user")
}
