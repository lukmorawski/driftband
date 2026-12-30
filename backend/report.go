package main

// Host reports: what happened to a host over a period (report.html.tmpl).
// A report holds the totals of the period, the time spent with each kind of
// problem, every incident with its start, end and duration, a chart, a
// breakdown by hour, day or week, and what else is known about the period:
// alerts sent, maintenance windows, routes traced. The application shows
// it as a page of its own; the same report can be saved as a document
// that stands alone.
//
// The numbers are computed from the raw probe cycles, not from the rollups
// the charts use for long windows, so a problem is located to the cycle.

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	reportMinSpan   = 5 * 60          // seconds
	reportMaxSpan   = 366 * 24 * 3600 // seconds
	reportMaxRows   = 500             // incidents and gaps listed in full
	reportChartCols = 400             // columns of the chart
)

// reportMaxCycles is how many measurements one report reads: a year at one
// a minute fits, a year at one every five seconds does not.
var reportMaxCycles int64 = 1_000_000

// reportSlots bounds the reports built at the same time: each one reads
// every measurement of its period.
var reportSlots = make(chan struct{}, 2)

// What a probe cycle looked like, from best to worst.
const (
	kindOK   = iota
	kindSlow // replies came, but much later than usual
	kindLoss // some pings were lost
	kindDown // no ping was answered
)

// reportCycle is one probe cycle, reduced to what the report needs.
type reportCycle struct {
	ts         int64
	med        float32 // median round-trip time in ms; NaN when nothing replied
	lo, hi     float32 // fastest and slowest reply; NaN when nothing replied
	sent, recv int32
}

type reportIncident struct {
	Start, End                   int64 // End: where the time of the last affected cycle ends
	Kind                         int   // the worst kind in it
	Cycles                       int
	Sent, Recv                   int64
	WorstLoss                    float64 // worst single cycle, as a fraction
	PeakMed                      float64 // highest median in ms; NaN when nothing replied
	TimeDown, TimeLoss, TimeSlow int64
	lastTS                       int64
}

func (i reportIncident) Dur() int64 { return i.End - i.Start }

func (i reportIncident) Loss() float64 {
	if i.Sent <= 0 || i.Recv >= i.Sent {
		return 0
	}
	return float64(i.Sent-i.Recv) / float64(i.Sent)
}

func (i reportIncident) HasPeak() bool { return !math.IsNaN(i.PeakMed) }

// Detail says what the incident consisted of, worst first.
func (i reportIncident) Detail() string {
	var out []string
	for _, p := range []struct {
		t    int64
		what string
	}{{i.TimeDown, "unreachable"}, {i.TimeLoss, "packet loss"}, {i.TimeSlow, "high latency"}} {
		if p.t > 0 {
			out = append(out, p.what+" "+reportDur(p.t))
		}
	}
	return strings.Join(out, ", ")
}

type reportGap struct{ Start, End int64 }

func (g reportGap) Dur() int64 { return g.End - g.Start }

// reportRow is one line of the breakdown: an hour, a day or a week.
type reportRow struct {
	Start                                 int64
	Cycles                                int
	Sent, Recv                            int64
	medSum                                float64
	medN                                  int
	MaxRTT                                float64
	hasRTT                                bool
	TimeDown, TimeLoss, TimeSlow, TimeGap int64
}

func (r reportRow) Loss() float64 {
	if r.Sent <= 0 || r.Recv >= r.Sent {
		return 0
	}
	return float64(r.Sent-r.Recv) / float64(r.Sent)
}
func (r reportRow) HasRTT() bool        { return r.hasRTT }
func (r reportRow) Med() float64        { return r.medSum / float64(max(r.medN, 1)) }
func (r reportRow) TimeProblems() int64 { return r.TimeDown + r.TimeLoss + r.TimeSlow }

// reportAnalysis is everything the report says about the measurements.
type reportAnalysis struct {
	From, To int64

	Cycles, LossCycles, DownCycles, SlowCycles int
	Sent, Recv                                 int64
	First, Last                                int64 // first and last measurement

	Interval  int64   // typical seconds between two measurements
	GapLimit  int64   // a pause longer than this is a period without measurements
	JoinLimit int64   // affected measurements closer than this are one incident
	HasRTT    bool    // false when no ping of the period was answered
	Baseline  float64 // typical round-trip time: the median of the cycle medians
	SlowLimit float64 // a median above this counts as high latency
	MedAvg    float64
	MedP95    float64
	MedSD     float64
	RttMin    float64
	RttMax    float64

	Measured                     int64 // seconds covered by measurements
	TimeDown, TimeLoss, TimeSlow int64
	TimeGap                      int64

	Incidents      []reportIncident // in order of time; the longest ones when there are too many
	IncidentsTotal int
	Longest        *reportIncident
	Top            []reportIncident // the five longest, when the list is long enough to hide them
	Gaps           []reportGap
	GapsTotal      int

	RowKind string // Hour | Day | Week
	Rows    []reportRow

	kinds  []uint8     // per cycle
	weight []int32     // seconds each cycle stands for
	gaps   []reportGap // every period without measurements
}

func (a *reportAnalysis) TimeProblems() int64    { return a.TimeDown + a.TimeLoss + a.TimeSlow }
func (a *reportAnalysis) PartialLossCycles() int { return a.LossCycles - a.DownCycles }
func (a *reportAnalysis) Span() int64            { return a.To - a.From }
func (a *reportAnalysis) Lost() int64            { return max(a.Sent-a.Recv, 0) }
func (a *reportAnalysis) Loss() float64 {
	if a.Sent <= 0 {
		return 0
	}
	return float64(a.Lost()) / float64(a.Sent)
}

// Share is t as a fraction of the time that was measured.
func (a *reportAnalysis) Share(t int64) float64 {
	if a.Measured <= 0 {
		return 0
	}
	return float64(t) / float64(a.Measured)
}

// Availability is the share of the measured time in which the host answered.
func (a *reportAnalysis) Availability() float64 { return 1 - a.Share(a.TimeDown) }
func (a *reportAnalysis) Coverage() float64 {
	if a.Span() <= 0 {
		return 0
	}
	return min(float64(a.Measured)/float64(a.Span()), 1)
}
func (a *reportAnalysis) IncidentsLeftOut() int { return a.IncidentsTotal - len(a.Incidents) }
func (a *reportAnalysis) GapsLeftOut() int      { return a.GapsTotal - len(a.Gaps) }

// analyseReport turns the cycles of [from, to) into totals, incidents, gaps
// and the breakdown. interval is the probe interval to assume when the data
// cannot tell (a single measurement).
func analyseReport(c []reportCycle, from, to, interval int64, loc *time.Location) *reportAnalysis {
	a := &reportAnalysis{From: from, To: to, Interval: max(interval, 1)}
	switch span := to - from; {
	case span <= 48*3600:
		a.RowKind = "Hour"
	case span <= 92*24*3600:
		a.RowKind = "Day"
	default:
		a.RowKind = "Week"
	}
	n := len(c)
	a.Cycles = n
	if n == 0 {
		a.TimeGap = to - from
		a.gaps = []reportGap{{from, to}}
		a.Gaps, a.GapsTotal = a.gaps, 1
		return a
	}
	a.First, a.Last = c[0].ts, c[n-1].ts

	// The typical interval is the median pause between two measurements:
	// it follows what was really measured, whatever the profile says today.
	if n > 1 {
		d := make([]int64, 0, n-1)
		for i := 1; i < n; i++ {
			d = append(d, c[i].ts-c[i-1].ts)
		}
		sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
		a.Interval = max(d[len(d)/2], 1)
	}
	a.GapLimit = max(3*a.Interval, 180)
	a.JoinLimit = max(2*a.Interval, 120)

	// The typical round-trip time and the limit above it.
	meds := make([]float64, 0, n)
	for i := range c {
		if m := float64(c[i].med); !math.IsNaN(m) {
			meds = append(meds, m)
			if lo, hi := float64(c[i].lo), float64(c[i].hi); !a.HasRTT {
				a.RttMin, a.RttMax, a.HasRTT = lo, hi, true
			} else {
				a.RttMin, a.RttMax = min(a.RttMin, lo), max(a.RttMax, hi)
			}
		}
	}
	a.SlowLimit = math.Inf(1)
	if a.HasRTT {
		var sum, sq float64
		for _, m := range meds {
			sum += m
			sq += m * m
		}
		a.MedAvg = sum / float64(len(meds))
		a.MedSD = math.Sqrt(max(sq/float64(len(meds))-a.MedAvg*a.MedAvg, 0))
		sort.Float64s(meds)
		a.Baseline, a.MedP95 = pctlVal(meds, 50), pctlVal(meds, 95)
		a.SlowLimit = max(2*a.Baseline, a.Baseline+10)
	}

	rows := map[int64]*reportRow{}
	row := func(ts int64) *reportRow {
		k := a.rowStart(ts, loc)
		r := rows[k]
		if r == nil {
			r = &reportRow{Start: k}
			rows[k] = r
		}
		return r
	}
	gap := func(s, e int64) {
		if e <= s {
			return
		}
		a.TimeGap += e - s
		a.gaps = append(a.gaps, reportGap{s, e})
		for t := s; t < e; { // a gap is split over the rows it crosses
			// Always forward, whatever the calendar says about the row.
			next := max(min(a.rowNext(a.rowStart(t, loc), loc), e), t+1)
			row(t).TimeGap += next - t
			t = next
		}
	}
	if c[0].ts-from > a.GapLimit {
		gap(from, c[0].ts)
	}

	a.kinds, a.weight = make([]uint8, n), make([]int32, n)
	var cur *reportIncident
	for i := range c {
		// The time a cycle stands for: until the next one, or one interval
		// when the next one is too far away to be the next one.
		w := a.Interval
		if i+1 < n {
			if d := c[i+1].ts - c[i].ts; d <= a.GapLimit {
				w = d
			} else {
				gap(c[i].ts+a.Interval, c[i+1].ts)
			}
		} else if rest := to - c[i].ts; rest > a.GapLimit {
			gap(c[i].ts+a.Interval, to)
		} else {
			w = max(min(a.Interval, rest), 1)
		}
		a.weight[i] = toInt32(w)
		a.Measured += w

		sent, recv := int64(c[i].sent), int64(min(c[i].recv, c[i].sent))
		med := float64(c[i].med)
		kind := kindOK
		switch {
		case sent > 0 && recv == 0:
			kind = kindDown
		case recv < sent:
			kind = kindLoss
		case !math.IsNaN(med) && med > a.SlowLimit:
			kind = kindSlow
		}
		a.kinds[i] = uint8(kind)
		a.Sent += sent
		a.Recv += recv

		r := row(c[i].ts)
		r.Cycles++
		r.Sent += sent
		r.Recv += recv
		if !math.IsNaN(med) {
			r.medSum += med
			r.medN++
			r.MaxRTT, r.hasRTT = max(r.MaxRTT, float64(c[i].hi)), true
		}
		if kind == kindOK {
			continue
		}
		var tDown, tLoss, tSlow int64
		switch kind {
		case kindDown:
			a.DownCycles++
			a.LossCycles++
			tDown = w
		case kindLoss:
			a.LossCycles++
			tLoss = w
		case kindSlow:
			a.SlowCycles++
			tSlow = w
		}
		a.TimeDown, a.TimeLoss, a.TimeSlow = a.TimeDown+tDown, a.TimeLoss+tLoss, a.TimeSlow+tSlow
		r.TimeDown, r.TimeLoss, r.TimeSlow = r.TimeDown+tDown, r.TimeLoss+tLoss, r.TimeSlow+tSlow

		if cur == nil || c[i].ts-cur.lastTS > a.JoinLimit {
			a.Incidents = append(a.Incidents, reportIncident{Start: c[i].ts, PeakMed: math.NaN()})
			cur = &a.Incidents[len(a.Incidents)-1]
		}
		cur.lastTS, cur.End = c[i].ts, c[i].ts+w
		cur.Kind = max(cur.Kind, kind)
		cur.Cycles++
		cur.Sent += sent
		cur.Recv += recv
		cur.TimeDown, cur.TimeLoss, cur.TimeSlow = cur.TimeDown+tDown, cur.TimeLoss+tLoss, cur.TimeSlow+tSlow
		if sent > 0 {
			cur.WorstLoss = max(cur.WorstLoss, float64(sent-recv)/float64(sent))
		}
		if !math.IsNaN(med) && (math.IsNaN(cur.PeakMed) || med > cur.PeakMed) {
			cur.PeakMed = med
		}
	}

	a.IncidentsTotal = len(a.Incidents)
	for i := range a.Incidents {
		if a.Longest == nil || a.Incidents[i].Dur() > a.Longest.Dur() {
			l := a.Incidents[i]
			a.Longest = &l
		}
	}
	if len(a.Incidents) > 10 {
		byDur := append([]reportIncident(nil), a.Incidents...)
		sort.SliceStable(byDur, func(i, j int) bool { return byDur[i].Dur() > byDur[j].Dur() })
		a.Top = append([]reportIncident(nil), byDur[:5]...)
		if len(byDur) > reportMaxRows { // list the longest, in order of time
			a.Incidents = byDur[:reportMaxRows]
			sort.Slice(a.Incidents, func(i, j int) bool { return a.Incidents[i].Start < a.Incidents[j].Start })
		}
	}
	a.Gaps, a.GapsTotal = a.gaps, len(a.gaps)
	if len(a.Gaps) > reportMaxRows {
		a.Gaps = append([]reportGap(nil), a.gaps...)
		sort.SliceStable(a.Gaps, func(i, j int) bool { return a.Gaps[i].Dur() > a.Gaps[j].Dur() })
		a.Gaps = a.Gaps[:reportMaxRows]
		sort.Slice(a.Gaps, func(i, j int) bool { return a.Gaps[i].Start < a.Gaps[j].Start })
	}

	a.Rows = make([]reportRow, 0, len(rows))
	for _, r := range rows {
		a.Rows = append(a.Rows, *r)
	}
	sort.Slice(a.Rows, func(i, j int) bool { return a.Rows[i].Start < a.Rows[j].Start })
	return a
}

// dayStart is the first moment of a calendar day in loc (day may lie
// outside the month; it is normalised like time.Date does). That is 00:00
// except where the zone skips midnight, when clocks go forward at 00:00:
// time.Date may then answer with a moment of the evening before, which
// is not the start of that day.
func dayStart(year int, month time.Month, day int, loc *time.Location) time.Time {
	want := time.Date(year, month, day, 12, 0, 0, 0, loc)
	s := time.Date(year, month, day, 0, 0, 0, 0, loc)
	for i := 0; i < 8 && s.Day() != want.Day(); i++ {
		s = s.Add(30 * time.Minute)
	}
	return s
}

// rowStart is the start of the hour, day or week (Monday) that holds ts, in
// the report's time zone; which of the three depends on the period.
func (a *reportAnalysis) rowStart(ts int64, loc *time.Location) int64 {
	t := time.Unix(ts, 0).In(loc)
	switch a.RowKind {
	case "Hour":
		// The top of the local hour, counted back from ts itself: naming
		// the hour by date and time would be ambiguous where one repeats.
		return ts - int64(t.Minute()*60+t.Second())
	case "Day":
		return dayStart(t.Year(), t.Month(), t.Day(), loc).Unix()
	default:
		back := (int(t.Weekday()) + 6) % 7
		return dayStart(t.Year(), t.Month(), t.Day()-back, loc).Unix()
	}
}

// rowNext is the start of the row after the one that starts at start; it is
// always later than start.
func (a *reportAnalysis) rowNext(start int64, loc *time.Location) int64 {
	days := 7
	switch a.RowKind {
	case "Hour":
		return start + 3600
	case "Day":
		days = 1
	}
	// Counted from the middle of the row's first day.
	t := time.Unix(start, 0).In(loc).Add(12 * time.Hour)
	next := dayStart(t.Year(), t.Month(), t.Day()+days, loc).Unix()
	if next <= start {
		next = start + int64(days)*86400
	}
	return next
}

// ----- the document -----

type reportAlert struct {
	At      int64
	Event   string
	Message string
	Sent    int // deliveries of that message
	Failed  int
}

type reportWindow struct {
	Name       string
	Scope      string
	Start, End int64
	By         string
}

type reportTrace struct {
	At      int64
	Reason  string
	Summary string
}

type hostReport struct {
	Org, Host, Addr, Description, Path string
	Profile                            string
	Zone                               string
	Generated                          int64
	Version                            string
	Summary                            string
	A                                  *reportAnalysis
	Chart                              template.HTML
	Alerts                             []reportAlert
	Windows                            []reportWindow
	Traces                             []reportTrace
	loc                                *time.Location
}

//go:embed report.html.tmpl
var reportTemplateText string

var reportTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"dur":   reportDur,
	"pct":   reportPct,
	"ms":    reportMs,
	"num":   reportNum,
	"count": reportCount,
	"kind": func(k int) string {
		return [...]string{"", "High latency", "Packet loss", "Unreachable"}[k]
	},
	"kindClass": func(k int) string {
		return [...]string{"", "slow", "loss", "down"}[k]
	},
	"event": func(e string) string {
		if s, ok := map[string]string{"firing": "Alert", "resolved": "Recovered", "flapping": "Unstable", "flapping_end": "Stable again",
			"acknowledged": "Acknowledged", "reminder": "Reminder"}[e]; ok {
			return s
		}
		return e
	},
	"inc": func(i int) int { return i + 1 },
}).Parse(reportTemplateText))

// toInt32 narrows a count or a number of seconds that is known to be small.
func toInt32(v int64) int32 {
	if v < 0 {
		return 0
	}
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(v)
}

// reportDur writes a number of seconds the way a person says it.
func reportDur(s int64) string {
	switch {
	case s < 0:
		s = 0
		fallthrough
	case s < 60:
		return fmt.Sprintf("%d s", s)
	case s < 3600:
		if s%60 == 0 {
			return fmt.Sprintf("%d min", s/60)
		}
		return fmt.Sprintf("%d min %d s", s/60, s%60)
	case s < 86400:
		return fmt.Sprintf("%d h %d min", s/3600, s%3600/60)
	default:
		return fmt.Sprintf("%d d %d h", s/86400, s%86400/3600)
	}
}

// reportPct writes a fraction as a percentage, with more digits the
// smaller it is, so that a little is not printed as nothing.
func reportPct(f float64) string {
	p := f * 100
	switch {
	case p == 0:
		return "0 %"
	case p >= 100:
		return "100 %"
	case p >= 99.995:
		return "99.99 %"
	case p < 0.01:
		return "< 0.01 %"
	case p < 10 || p >= 99:
		return strconv.FormatFloat(p, 'f', 2, 64) + " %"
	default:
		return strconv.FormatFloat(p, 'f', 1, 64) + " %"
	}
}

func reportMs(v float64) string {
	switch {
	case math.IsNaN(v) || math.IsInf(v, 0):
		return "-"
	case v < 10:
		return strconv.FormatFloat(v, 'f', 2, 64) + " ms"
	case v < 100:
		return strconv.FormatFloat(v, 'f', 1, 64) + " ms"
	default:
		return strconv.FormatFloat(v, 'f', 0, 64) + " ms"
	}
}

// reportCount writes a number with the thing it counts: "1 measurement",
// "1,440 measurements".
func reportCount(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return reportNum(n) + " " + what + "s"
}

// reportNum groups the digits of a count in threes.
func reportNum(v any) string {
	var n int64
	switch x := v.(type) {
	case int:
		n = int64(x)
	case int64:
		n = x
	}
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func (h *hostReport) Time(ts int64) string {
	return time.Unix(ts, 0).In(h.loc).Format("2006-01-02 15:04:05")
}

// RowLabel names a line of the breakdown.
func (h *hostReport) RowLabel(ts int64) string {
	t := time.Unix(ts, 0).In(h.loc)
	switch h.A.RowKind {
	case "Hour":
		return t.Format("2006-01-02 15:04")
	case "Day":
		return t.Format("2006-01-02, Mon")
	default:
		return "from " + t.Format("2006-01-02")
	}
}

// summarise writes the sentence under the title.
func (h *hostReport) summarise() {
	a := h.A
	switch {
	case a.Cycles == 0:
		h.Summary = "There are no measurements of this host in the period."
	case a.IncidentsTotal == 0:
		h.Summary = "No problem was measured: every measurement of the period (" + reportNum(a.Cycles) + ") got all its replies, at the usual speed."
	default:
		h.Summary = fmt.Sprintf("The host had problems for %s in total, %s of the measured time, in %s. The longest lasted %s and began at %s.",
			reportDur(a.TimeProblems()), reportPct(a.Share(a.TimeProblems())), reportCount(a.IncidentsTotal, "incident"),
			reportDur(a.Longest.Dur()), h.Time(a.Longest.Start))
	}
	if a.Cycles > 0 && a.TimeGap > 0 {
		h.Summary += fmt.Sprintf(" For %s of the period there are no measurements.", reportDur(a.TimeGap))
	}
}

// ----- the handler -----

var reportZoneRe = regexp.MustCompile(`^[A-Za-z0-9_+/-]{1,64}$`)

// handleHostReport builds the report of one host for a period: as markup
// for the application to show (the default), or as a file to keep. Every
// member can ask for one; it is a POST because building it costs something,
// and so that the audit log says who took which report.
func (a *App) handleHostReport(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	id, addr, name, ok := a.hostOfOrg(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "host not found")
		return
	}
	var in struct {
		From int64  `json:"from"`
		To   int64  `json:"to"`
		TZ   string `json:"tz"`
		File bool   `json:"file"` // the standalone document instead of the markup
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	in.To = min(in.To, time.Now().Unix())
	switch span := in.To - in.From; {
	case in.From <= 0 || span < reportMinSpan:
		writeErr(w, http.StatusBadRequest, "the period must lie in the past and be at least five minutes long")
		return
	case span > reportMaxSpan:
		writeErr(w, http.StatusBadRequest, "a report covers at most 366 days")
		return
	}
	loc := time.UTC
	if in.TZ != "" {
		if !reportZoneRe.MatchString(in.TZ) {
			writeErr(w, http.StatusBadRequest, "unknown time zone")
			return
		}
		l, err := time.LoadLocation(in.TZ)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "unknown time zone")
			return
		}
		loc = l
	}
	ctx := r.Context()
	key := "report:" + strconv.FormatInt(u.ID, 10)
	if !a.limiter.take(budget{key, maxReportsPerUser}) {
		if a.limiter.first("report-note:" + strconv.FormatInt(u.ID, 10)) {
			a.audit(ctx, u, clientIP(r), "denied.host.report", "too many reports")
		}
		writeErr(w, http.StatusTooManyRequests, "too many reports, try again later")
		return
	}

	var n int64
	if err := a.db.QueryRow(ctx, `SELECT count(*) FROM samples WHERE host_id = $1 AND ts >= to_timestamp($2) AND ts < to_timestamp($3)`,
		id, in.From, in.To).Scan(&n); err != nil {
		writeErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	switch {
	case n == 0:
		writeErr(w, http.StatusNotFound, "this host has no measurements in that period")
		return
	case n > reportMaxCycles:
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("the period holds %s measurements and a report reads at most %s: choose a shorter period",
			reportNum(n), reportNum(reportMaxCycles)))
		return
	}
	select {
	case reportSlots <- struct{}{}:
		defer func() { <-reportSlots }()
	case <-ctx.Done():
		return
	}
	rep, err := a.buildReport(ctx, u.OrgID, id, in.From, in.To, loc)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "the report could not be built")
		return
	}
	var doc bytes.Buffer
	if err := reportTemplate.ExecuteTemplate(&doc, map[bool]string{true: "file", false: "body"}[in.File], rep); err != nil {
		writeErr(w, http.StatusInternalServerError, "the report could not be built")
		return
	}
	a.audit(ctx, u, clientIP(r), "host.report", fmt.Sprintf("%s (%s), %s to %s", name, addr, rep.Time(in.From), rep.Time(in.To)))
	if !in.File {
		// Markup made by the template above: every stored text in it is
		// escaped, and it has no script, style attribute or address.
		writeJSONGz(w, r, map[string]any{"host": name, "from": in.From, "to": in.To, "html": doc.String()})
		return
	}
	day := func(ts int64) string { return time.Unix(ts, 0).In(loc).Format("20060102") }
	hd := w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="driftband-report-%s-%s-%s.html"`, reportSlug(name), day(in.From), day(in.To)))
	// The document is a file to keep, never a page of this application: it
	// carries its own styles and may run nothing.
	hd.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(doc.Bytes())
}

// reportSlug makes a host name safe for a file name.
func reportSlug(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
		if b.Len() >= 60 {
			break
		}
	}
	if s := strings.Trim(b.String(), "-."); s != "" {
		return s
	}
	return "host"
}

// buildReport reads what the report shows. The host is known to belong to
// the organization.
func (a *App) buildReport(ctx context.Context, orgID, hostID, from, to int64, loc *time.Location) (*hostReport, error) {
	h := &hostReport{Zone: loc.String(), Generated: time.Now().Unix(), Version: version, loc: loc}
	var interval, pings, size int64
	var profile string
	err := a.db.QueryRow(ctx, `
		SELECT o.name, n.name, COALESCE(n.host, ''), COALESCE(n.description, ''),
		       COALESCE(p.name, dp.name, ''), COALESCE(p.interval_s, dp.interval_s, 60),
		       COALESCE(p.ping_count, dp.ping_count, 0), COALESCE(p.packet_size, dp.packet_size, 0)
		FROM nodes n
		JOIN organizations o ON o.id = n.org_id
		LEFT JOIN probe_profiles p ON p.id = n.profile_id
		LEFT JOIN LATERAL (
		    SELECT name, interval_s, ping_count, packet_size FROM probe_profiles d
		    WHERE d.org_id = n.org_id ORDER BY is_default DESC, id LIMIT 1
		) dp ON true
		WHERE n.id = $1 AND n.org_id = $2 AND n.kind = 'host'`, hostID, orgID).
		Scan(&h.Org, &h.Host, &h.Addr, &h.Description, &profile, &interval, &pings, &size)
	if err != nil {
		return nil, err
	}
	if profile != "" {
		h.Profile = fmt.Sprintf("%s: %d pings every %d s, %d bytes", profile, pings, interval, size)
	}

	// The folders above the host: its path, and the scopes a maintenance
	// window can have for it.
	scope := []int64{hostID}
	var path []string
	rows, err := a.db.Query(ctx, `
		WITH RECURSIVE up AS (
			SELECT f.id, f.parent_id, f.name, 0 AS depth FROM nodes f
			 WHERE f.id = (SELECT parent_id FROM nodes WHERE id = $1) AND f.org_id = $2
			UNION ALL
			SELECT f.id, f.parent_id, f.name, up.depth + 1 FROM nodes f JOIN up ON f.id = up.parent_id
		)
		SELECT id, name FROM up ORDER BY depth DESC`, hostID, orgID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var fid int64
		var fname string
		if err := rows.Scan(&fid, &fname); err != nil {
			rows.Close()
			return nil, err
		}
		scope, path = append(scope, fid), append(path, fname)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	h.Path = strings.Join(path, " / ")

	step := max((to-from+reportChartCols-1)/reportChartCols, 1)
	cycles, parts, err := a.scanReport(ctx, hostID, from, to, step)
	if err != nil {
		return nil, err
	}
	h.A = analyseReport(cycles, from, to, interval, loc)
	h.summarise()
	h.Chart = reportChart(h.A, cycles, parts, step, loc)

	// Alerts sent about the host: one line per message, however many
	// channels it went to. Reminders repeat a message and are left out.
	rows, err = a.db.Query(ctx, `
		SELECT extract(epoch FROM min(created_at))::bigint, event, message, count(*), count(*) FILTER (WHERE NOT ok)
		FROM notify_log
		WHERE org_id = $1 AND host_id = $2 AND created_at >= to_timestamp($3) AND created_at < to_timestamp($4)
		  AND event IN ('firing', 'resolved', 'flapping', 'flapping_end', 'acknowledged')
		GROUP BY rule_id, event, message, date_trunc('minute', created_at)
		ORDER BY 1 LIMIT $5`, orgID, hostID, from, to, reportMaxRows)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var al reportAlert
		if err := rows.Scan(&al.At, &al.Event, &al.Message, &al.Sent, &al.Failed); err != nil {
			rows.Close()
			return nil, err
		}
		h.Alerts = append(h.Alerts, al)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = a.db.Query(ctx, `
		SELECT m.name, COALESCE(n.name, ''), m.node_id IS NULL, extract(epoch FROM m.starts_at)::bigint,
		       extract(epoch FROM m.ends_at)::bigint, COALESCE(m.created_by, '')
		FROM maintenance_windows m LEFT JOIN nodes n ON n.id = m.node_id
		WHERE m.org_id = $1 AND (m.node_id IS NULL OR m.node_id = ANY($2))
		  AND m.starts_at < to_timestamp($4) AND m.ends_at > to_timestamp($3)
		ORDER BY m.starts_at LIMIT $5`, orgID, scope, from, to, reportMaxRows)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var mw reportWindow
		var all bool
		if err := rows.Scan(&mw.Name, &mw.Scope, &all, &mw.Start, &mw.End, &mw.By); err != nil {
			rows.Close()
			return nil, err
		}
		if all {
			mw.Scope = "all hosts"
		}
		h.Windows = append(h.Windows, mw)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// every trace kept for the host fits (trace.go keeps traceKeep of them)
	rows, err = a.db.Query(ctx, `
		SELECT extract(epoch FROM created_at)::bigint, reason, reached, hops FROM host_traces
		WHERE org_id = $1 AND host_id = $2 AND created_at >= to_timestamp($3) AND created_at < to_timestamp($4)
		ORDER BY created_at LIMIT $5`, orgID, hostID, from, to, traceKeep)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var tr reportTrace
		var reached bool
		var raw []byte
		if err := rows.Scan(&tr.At, &tr.Reason, &reached, &raw); err != nil {
			rows.Close()
			return nil, err
		}
		var hops []traceHop
		_ = json.Unmarshal(raw, &hops)
		tr.Summary = strings.TrimPrefix(traceSummary(hops, reached), "Route: ")
		tr.Reason = map[string]string{"alert": "an alert began", "recovery": "an alert ended", "manual": "on request"}[tr.Reason]
		h.Traces = append(h.Traces, tr)
	}
	rows.Close()
	return h, rows.Err()
}

// scanReport reads the cycles of [from, to): each one reduced for the
// analysis, and all of them pooled into step-wide columns for the chart.
func (a *App) scanReport(ctx context.Context, hostID, from, to, step int64) ([]reportCycle, []part, error) {
	rows, err := a.db.Query(ctx, `
		SELECT ts, sent, recv, rtts FROM samples
		WHERE host_id = $1 AND ts >= to_timestamp($2) AND ts < to_timestamp($3)
		ORDER BY ts`, hostID, from, to)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var cycles []reportCycle
	var parts []part
	var pl pooler
	var tmp []float64
	open := false
	for rows.Next() {
		var ts time.Time
		var sent, recv int
		var rtts []float64
		if err := rows.Scan(&ts, &sent, &recv, &rtts); err != nil {
			return nil, nil, err
		}
		c := reportCycle{ts: ts.Unix(), sent: toInt32(int64(sent)), recv: toInt32(int64(recv)),
			med: float32(math.NaN()), lo: float32(math.NaN()), hi: float32(math.NaN())}
		if len(rtts) > 0 {
			tmp = append(tmp[:0], rtts...)
			sort.Float64s(tmp)
			c.med, c.lo, c.hi = float32(pctlVal(tmp, 50)), float32(tmp[0]), float32(tmp[len(tmp)-1])
		}
		cycles = append(cycles, c)
		if b := alignDown(c.ts, step); !open || pl.p.TS != b {
			if open {
				parts = append(parts, pl.part())
			}
			pl.reset(b)
			open = true
		}
		pl.add(sent, recv, rtts)
	}
	if open {
		parts = append(parts, pl.part())
	}
	return cycles, parts, rows.Err()
}

// ----- the chart -----

// reportChart draws the period as one SVG picture: round-trip times on
// top, packet loss under them, and one lane for each kind of problem. It
// is made of numbers and of dates written here, nothing a user typed.
func reportChart(a *reportAnalysis, cycles []reportCycle, parts []part, step int64, loc *time.Location) template.HTML {
	if len(cycles) == 0 {
		return ""
	}
	const (
		W, left, right = 1000.0, 84.0, 12.0
		rttTop, rttH   = 14.0, 220.0
		lossTop, lossH = 262.0, 60.0
		laneTop, laneH = 346.0, 13.0
		H              = 440.0
	)
	plotW := W - left - right
	span := float64(a.To - a.From)
	x := func(ts float64) float64 { return left + (ts-float64(a.From))/span*plotW }
	f := func(v float64) string { return strconv.FormatFloat(math.Round(v*10)/10, 'f', -1, 64) }
	var b strings.Builder
	fmt.Fprintf(&b, `<svg viewBox="0 0 %g %g" role="img" aria-label="Round-trip time, packet loss and problems over the period">`, W, H)

	// vertical scale of the round-trip times: the highest median fits, and
	// so does the band of nearly all replies in all but the rarest columns.
	// A single slow reply does not set the scale: it would flatten the rest.
	var tops []float64
	rttMax := 0.0
	for _, p := range parts {
		if p.Pct != nil {
			tops = append(tops, p.Pct[7])
			rttMax = max(rttMax, p.Pct[4]*1.25)
		}
	}
	if len(tops) > 0 {
		sort.Float64s(tops)
		rttMax = max(rttMax, pctlVal(tops, 98))
	}
	rttMax, rttStep := niceScale(max(rttMax, 1))
	y := func(v float64) float64 { return rttTop + rttH - min(v, rttMax)/rttMax*rttH }
	label := func(v float64) string { return strconv.FormatFloat(math.Round(v*1000)/1000, 'f', -1, 64) }
	for v := 0.0; v <= rttMax+rttStep/2; v += rttStep {
		fmt.Fprintf(&b, `<line class="grid" x1="%s" x2="%s" y1="%s" y2="%s"/><text class="tick" x="%s" y="%s" text-anchor="end">%s</text>`,
			f(left), f(W-right), f(y(v)), f(y(v)), f(left-6), f(y(v)+3.5), label(v))
	}
	fmt.Fprintf(&b, `<text class="axis" x="%s" y="%s">Round-trip time, ms</text>`, f(left), f(rttTop-3))

	// bands and the median, drawn run by run: a column without replies
	// breaks them
	half := float64(step) / 2
	band := func(lo, hi int, class string) {
		for i := 0; i < len(parts); {
			if parts[i].Pct == nil {
				i++
				continue
			}
			j := i
			for j+1 < len(parts) && parts[j+1].Pct != nil && parts[j+1].TS-parts[j].TS == step {
				j++
			}
			fmt.Fprintf(&b, `<path class="%s" d="M`, class)
			for k := i; k <= j; k++ {
				fmt.Fprintf(&b, "%s,%s ", f(x(float64(parts[k].TS)+half)), f(y(parts[k].Pct[hi])))
			}
			if i == j { // a lone column still has a width
				fmt.Fprintf(&b, "%s,%s %s,%s ", f(x(float64(parts[i].TS)+half)+1), f(y(parts[i].Pct[hi])), f(x(float64(parts[i].TS)+half)+1), f(y(parts[i].Pct[lo])))
			}
			for k := j; k >= i; k-- {
				fmt.Fprintf(&b, "%s,%s ", f(x(float64(parts[k].TS)+half)), f(y(parts[k].Pct[lo])))
			}
			b.WriteString(`Z"/>`)
			i = j + 1
		}
	}
	band(1, 7, "b-range") // 2.5th to 97.5th percentile
	band(3, 5, "b-mid")   // 25th to 75th
	for i := 0; i < len(parts); {
		if parts[i].Pct == nil {
			i++
			continue
		}
		j := i
		for j+1 < len(parts) && parts[j+1].Pct != nil && parts[j+1].TS-parts[j].TS == step {
			j++
		}
		if i == j {
			fmt.Fprintf(&b, `<circle class="b-dot" cx="%s" cy="%s" r="1.3"/>`, f(x(float64(parts[i].TS)+half)), f(y(parts[i].Pct[4])))
		} else {
			b.WriteString(`<path class="b-med" d="M`)
			for k := i; k <= j; k++ {
				fmt.Fprintf(&b, "%s,%s ", f(x(float64(parts[k].TS)+half)), f(y(parts[k].Pct[4])))
			}
			b.WriteString(`"/>`)
		}
		i = j + 1
	}
	if !math.IsInf(a.SlowLimit, 0) && a.SlowLimit < rttMax {
		fmt.Fprintf(&b, `<line class="limit" x1="%s" x2="%s" y1="%s" y2="%s"/><text class="tick" x="%s" y="%s" text-anchor="end">high latency above %s</text>`,
			f(left), f(W-right), f(y(a.SlowLimit)), f(y(a.SlowLimit)), f(W-right-4), f(y(a.SlowLimit)-4), reportMs(a.SlowLimit))
	}

	// packet loss per column
	lossMax := 0.0
	for _, p := range parts {
		if p.Sent > 0 && p.Recv < p.Sent {
			lossMax = max(lossMax, float64(p.Sent-p.Recv)/float64(p.Sent)*100)
		}
	}
	lossMax, _ = niceScale(max(lossMax, 10))
	lossMax = min(lossMax, 100)
	for _, v := range []float64{0, lossMax / 2, lossMax} {
		yy := lossTop + lossH - v/lossMax*lossH
		fmt.Fprintf(&b, `<line class="grid" x1="%s" x2="%s" y1="%s" y2="%s"/><text class="tick" x="%s" y="%s" text-anchor="end">%s</text>`,
			f(left), f(W-right), f(yy), f(yy), f(left-6), f(yy+3.5), label(v))
	}
	fmt.Fprintf(&b, `<text class="axis" x="%s" y="%s">Packet loss, %%</text>`, f(left), f(lossTop-5))
	colW := max(plotW*float64(step)/span, 1)
	for _, p := range parts {
		if p.Sent <= 0 || p.Recv >= p.Sent {
			continue
		}
		hh := max(min(float64(p.Sent-p.Recv)/float64(p.Sent)*100, lossMax)/lossMax*lossH, 1)
		fmt.Fprintf(&b, `<rect class="b-loss" x="%s" y="%s" width="%s" height="%s"/>`, f(x(float64(p.TS))), f(lossTop+lossH-hh), f(colW), f(hh))
	}

	// lanes: where each kind of problem lies, painted column by column so
	// that the picture has a fixed size whatever the period holds
	const cols = 904 // plot width in whole units
	lanes := [4][]bool{make([]bool, cols), make([]bool, cols), make([]bool, cols), make([]bool, cols)}
	mark := func(lane int, s, e int64) {
		i0 := int(math.Floor((float64(s) - float64(a.From)) / span * cols))
		i1 := int(math.Ceil((float64(e)-float64(a.From))/span*cols)) - 1
		for i := max(i0, 0); i <= min(max(i1, i0), cols-1); i++ {
			lanes[lane][i] = true
		}
	}
	for i := range cycles {
		if k := int(a.kinds[i]); k != kindOK {
			mark(kindDown-k, cycles[i].ts, cycles[i].ts+int64(a.weight[i]))
		}
	}
	for _, g := range a.gaps {
		mark(3, g.Start, g.End)
	}
	for li, lane := range [...]struct{ label, class string }{{"Unreachable", "l-down"}, {"Packet loss", "l-loss"}, {"High latency", "l-slow"}, {"No data", "l-gap"}} {
		yy := laneTop + float64(li)*(laneH+4)
		fmt.Fprintf(&b, `<text class="tick" x="%s" y="%s" text-anchor="end">%s</text><rect class="lane" x="%s" y="%s" width="%s" height="%s"/>`,
			f(left-6), f(yy+laneH-3), lane.label, f(left), f(yy), f(plotW), f(laneH))
		for i := 0; i < cols; {
			if !lanes[li][i] {
				i++
				continue
			}
			j := i
			for j+1 < cols && lanes[li][j+1] {
				j++
			}
			fmt.Fprintf(&b, `<rect class="%s" x="%s" y="%s" width="%s" height="%s"/>`, lane.class,
				f(left+float64(i)/cols*plotW), f(yy), f(float64(j-i+1)/cols*plotW), f(laneH))
			i = j + 1
		}
	}

	// time axis
	axisY := laneTop + 4*(laneH+4) + 2
	for _, t := range reportTicks(a.From, a.To, loc) {
		fmt.Fprintf(&b, `<line class="grid" x1="%s" x2="%s" y1="%s" y2="%s"/><text class="tick" x="%s" y="%s" text-anchor="middle">%s</text>`,
			f(x(float64(t.ts))), f(x(float64(t.ts))), f(rttTop), f(axisY), f(x(float64(t.ts))), f(axisY+12), template.HTMLEscapeString(t.label))
	}
	b.WriteString(`</svg>`)
	return template.HTML(b.String()) // #nosec G203 -- numbers and dates formatted above, no user text
}

// niceScale rounds a maximum up to a round number (1, 2, 4, 5 or 8 times
// a power of ten) and returns it with the distance between its grid lines.
func niceScale(v float64) (top, step float64) {
	pow := math.Pow(10, math.Floor(math.Log10(v)))
	for _, m := range [][2]float64{{1, 0.2}, {2, 0.5}, {4, 1}, {5, 1}, {8, 2}} {
		if v <= m[0]*pow*(1+1e-9) {
			return m[0] * pow, m[1] * pow
		}
	}
	return 10 * pow, 2 * pow
}

type reportTick struct {
	ts    int64
	label string
}

// reportTicks picks up to ten round moments of the period, in its zone.
func reportTicks(from, to int64, loc *time.Location) []reportTick {
	span := to - from
	var out []reportTick
	for _, step := range []int64{300, 900, 1800, 3600, 2 * 3600, 3 * 3600, 6 * 3600, 12 * 3600} {
		if span/step > 9 {
			continue
		}
		_, off := time.Unix(from, 0).In(loc).Zone()
		first := from + (step-(from+int64(off))%step)%step
		for ts := first; ts < to; ts += step {
			t := time.Unix(ts, 0).In(loc)
			label := t.Format("15:04")
			if t.Hour() == 0 && t.Minute() == 0 || len(out) == 0 {
				label = t.Format("02 Jan 15:04")
			}
			out = append(out, reportTick{ts, label})
		}
		return out
	}
	days := 1
	for _, d := range []int{1, 2, 7, 14, 30, 61} {
		if days = d; span/(int64(d)*86400) <= 9 {
			break
		}
	}
	// Days are counted from the first one, not from the tick before (see
	// dayStart), and the loop has a bound of its own.
	t := time.Unix(from, 0).In(loc)
	last := from
	for i := 1; i <= reportMaxSpan/86400+2; i += days {
		d := dayStart(t.Year(), t.Month(), t.Day()+i, loc)
		if d.Unix() >= to {
			break
		}
		if d.Unix() <= last {
			continue
		}
		last = d.Unix()
		out = append(out, reportTick{d.Unix(), d.Format("02 Jan")})
	}
	return out
}
