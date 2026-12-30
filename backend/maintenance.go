package main

// Maintenance windows and acknowledgements: the two ways of telling the
// alerting that people already know.
//
// A maintenance window covers planned work. While it is active, the hosts
// in its scope are not evaluated at all: no alert fires, none recovers, no
// reminder is sent, and Zabbix gets no change. When the window ends the
// rules look at those hosts afresh, with their hold times starting over.
//
// An acknowledgement belongs to one alert that is firing: someone has taken
// it. The channels of the rule are told once, the reminders of that
// incident stop, and the acknowledgement goes away when the alert recovers.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	maintMaxDuration = 31 * 24 * time.Hour
	maintMaxPerOrg   = 500
)

type maintWindow struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	NodeID    *int64 `json:"node_id"`
	Node      string `json:"node"` // name of the scope, for display
	StartsAt  int64  `json:"starts_at"`
	EndsAt    int64  `json:"ends_at"`
	CreatedBy string `json:"created_by"`
	State     string `json:"state"` // scheduled | active | ended
}

type maintInput struct {
	Name     string `json:"name"`
	NodeID   *int64 `json:"node_id"`
	StartsAt int64  `json:"starts_at"`
	EndsAt   int64  `json:"ends_at"`
}

func (in *maintInput) validate() error {
	in.Name = cleanLabel(in.Name)
	if in.Name == "" || len(in.Name) > 100 {
		return errors.New("name is required (max 100 characters)")
	}
	// Compared as seconds, and within dates a calendar can show: a
	// product with a duration would wrap around for far-away years.
	const farthest = 4102444800 // 2100-01-01
	if in.StartsAt <= 0 || in.EndsAt <= in.StartsAt {
		return errors.New("the end must be after the start")
	}
	if in.EndsAt > farthest {
		return errors.New("the end must be before the year 2100")
	}
	if in.EndsAt-in.StartsAt > int64(maintMaxDuration/time.Second) {
		return errors.New("a maintenance window can last 31 days at most")
	}
	return nil
}

func maintState(starts, ends, now time.Time) string {
	switch {
	case now.Before(starts):
		return "scheduled"
	case now.Before(ends):
		return "active"
	}
	return "ended"
}

func (a *App) nodeInOrg(ctx context.Context, orgID int64, nodeID *int64) bool {
	if nodeID == nil {
		return true
	}
	var ok bool
	_ = a.db.QueryRow(ctx, `SELECT true FROM nodes WHERE id = $1 AND org_id = $2`, *nodeID, orgID).Scan(&ok)
	return ok
}

// handleListMaintenance returns the windows of the organization that are
// scheduled, active, or ended within the last 30 days, newest first.
func (a *App) handleListMaintenance(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	rows, err := a.db.Query(r.Context(), `
		SELECT m.id, m.name, m.node_id, COALESCE(n.name, ''), m.starts_at, m.ends_at, COALESCE(m.created_by, '')
		FROM maintenance_windows m LEFT JOIN nodes n ON n.id = m.node_id
		WHERE m.org_id = $1 AND m.ends_at > now() - interval '30 days'
		ORDER BY m.starts_at DESC, m.id DESC`, u.OrgID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	defer rows.Close()
	now := time.Now()
	out := []maintWindow{}
	for rows.Next() {
		var m maintWindow
		var starts, ends time.Time
		if rows.Scan(&m.ID, &m.Name, &m.NodeID, &m.Node, &starts, &ends, &m.CreatedBy) != nil {
			continue
		}
		m.StartsAt, m.EndsAt, m.State = starts.Unix(), ends.Unix(), maintState(starts, ends, now)
		out = append(out, m)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *App) handleCreateMaintenance(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(w, r, "notify.maintenance_create") {
		return
	}
	u := userFrom(r)
	var in maintInput
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	if err := in.validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.EndsAt <= time.Now().Unix() {
		writeErr(w, http.StatusBadRequest, "the end is in the past")
		return
	}
	ctx := r.Context()
	if !a.nodeInOrg(ctx, u.OrgID, in.NodeID) {
		writeErr(w, http.StatusBadRequest, "scope must be a folder or host of your organization")
		return
	}
	// counted and added one at a time per organization, so that requests
	// arriving together cannot each fit under the ceiling
	leave, err := a.creates.enter(r.Context(), u.OrgID)
	if err != nil {
		return
	}
	defer leave()
	var n int
	_ = a.db.QueryRow(ctx, `SELECT count(*) FROM maintenance_windows WHERE org_id = $1`, u.OrgID).Scan(&n)
	if n >= maintMaxPerOrg {
		writeErr(w, http.StatusConflict, "too many maintenance windows; delete old ones first")
		return
	}
	var id int64
	if err := a.db.QueryRow(ctx, `INSERT INTO maintenance_windows (org_id, node_id, name, starts_at, ends_at, created_by)
		VALUES ($1,$2,$3,to_timestamp($4),to_timestamp($5),$6) RETURNING id`,
		u.OrgID, in.NodeID, in.Name, in.StartsAt, in.EndsAt, u.Email).Scan(&id); err != nil {
		writeErr(w, http.StatusInternalServerError, "insert failed")
		return
	}
	a.audit(ctx, u, clientIP(r), "notify.maintenance_create", maintSummary(in))
	writeJSON(w, http.StatusOK, map[string]any{"id": id})
}

func maintSummary(in maintInput) string {
	const f = "2006-01-02 15:04 UTC"
	return in.Name + ": " + time.Unix(in.StartsAt, 0).UTC().Format(f) + " to " + time.Unix(in.EndsAt, 0).UTC().Format(f)
}

// handleUpdateMaintenance changes a window's name and times. Setting the
// end to now is how an active window is ended early.
func (a *App) handleUpdateMaintenance(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(w, r, "notify.maintenance_update") {
		return
	}
	u := userFrom(r)
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	var in maintInput
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	if err := in.validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	if !a.nodeInOrg(ctx, u.OrgID, in.NodeID) {
		writeErr(w, http.StatusBadRequest, "scope must be a folder or host of your organization")
		return
	}
	ct, err := a.db.Exec(ctx, `UPDATE maintenance_windows SET name = $1, node_id = $2, starts_at = to_timestamp($3), ends_at = to_timestamp($4)
		WHERE id = $5 AND org_id = $6`, in.Name, in.NodeID, in.StartsAt, in.EndsAt, id, u.OrgID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	if ct.RowsAffected() == 0 {
		writeErr(w, http.StatusNotFound, "maintenance window not found")
		return
	}
	a.audit(ctx, u, clientIP(r), "notify.maintenance_update", maintSummary(in))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleDeleteMaintenance(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(w, r, "notify.maintenance_delete") {
		return
	}
	u := userFrom(r)
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	ctx := r.Context()
	var name string
	if err := a.db.QueryRow(ctx, `DELETE FROM maintenance_windows WHERE id = $1 AND org_id = $2 RETURNING name`, id, u.OrgID).Scan(&name); err != nil {
		writeErr(w, http.StatusNotFound, "maintenance window not found")
		return
	}
	a.audit(ctx, u, clientIP(r), "notify.maintenance_delete", name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// maintenanceHosts returns the hosts that an active window covers at now,
// across all organizations (one query per evaluation pass).
func (a *App) maintenanceHosts(ctx context.Context, now time.Time) (map[int64]bool, error) {
	rows, err := a.db.Query(ctx, `
		WITH RECURSIVE scope AS (
			SELECT n.id FROM nodes n JOIN maintenance_windows m ON m.org_id = n.org_id
			 AND (m.node_id IS NULL AND n.parent_id IS NULL OR n.id = m.node_id)
			WHERE m.starts_at <= $1 AND m.ends_at > $1
			UNION
			SELECT n.id FROM nodes n JOIN scope s ON n.parent_id = s.id
		)
		SELECT n.id FROM nodes n WHERE n.kind = 'host' AND n.id IN (SELECT id FROM scope)`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			out[id] = true
		}
	}
	return out, rows.Err()
}

// ----- acknowledging an alert -----

// alertRef resolves the rule and host of the path for the caller's
// organization, and whether that alert is firing.
func (a *App) alertRef(r *http.Request) (rl *alertRule, h hostInfo, firing bool, err error) {
	u := userFrom(r)
	ruleID, err1 := pathID(r, "rule")
	hostID, err2 := pathID(r, "host")
	if err1 != nil || err2 != nil {
		return nil, h, false, errors.New("bad id")
	}
	ctx := r.Context()
	rl, err = scanRule(a.db.QueryRow(ctx, `SELECT `+ruleCols+` FROM alert_rules WHERE id = $1 AND org_id = $2`, ruleID, u.OrgID))
	if err != nil {
		return nil, h, false, errors.New("alert not found")
	}
	if err := a.db.QueryRow(ctx, `SELECT n.id, n.name, COALESCE(n.host, ''), s.firing OR s.flapping
		FROM alert_state s JOIN nodes n ON n.id = s.host_id
		WHERE s.rule_id = $1 AND s.host_id = $2 AND n.org_id = $3`, ruleID, hostID, u.OrgID).
		Scan(&h.id, &h.name, &h.addr, &firing); err != nil {
		return nil, h, false, errors.New("alert not found")
	}
	return rl, h, firing, nil
}

// handleAckAlert records that the caller has taken a firing alert and tells
// the rule's channels once.
func (a *App) handleAckAlert(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var in struct {
		Note string `json:"note"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	in.Note = strings.TrimSpace(in.Note)
	if len(in.Note) > 300 || strings.ContainsAny(in.Note, "\r\n") {
		writeErr(w, http.StatusBadRequest, "the note is one line of at most 300 characters")
		return
	}
	in.Note = cleanLabel(in.Note)
	rl, h, firing, err := a.alertRef(r)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if !firing {
		writeErr(w, http.StatusConflict, "this alert is not firing any more")
		return
	}
	ctx := r.Context()
	// announced: the channels were already told about an acknowledgement
	// of this incident. They are told once, however often it is taken
	// back and given again.
	var announced bool
	err = a.db.QueryRow(ctx, `
		UPDATE alert_state s SET acked_at = now(), acked_by = $1, ack_note = NULLIF($2, ''), ack_announced = true
		FROM (SELECT ack_announced FROM alert_state WHERE rule_id = $3 AND host_id = $4 FOR UPDATE) o
		WHERE s.rule_id = $3 AND s.host_id = $4 AND s.acked_at IS NULL
		RETURNING o.ack_announced`, u.Email, in.Note, rl.ID, h.id).Scan(&announced)
	if errors.Is(err, pgx.ErrNoRows) {
		writeErr(w, http.StatusConflict, "this alert is already acknowledged")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	detail := h.name + ", rule " + rl.Name
	if in.Note != "" {
		detail += ": " + in.Note
	}
	a.audit(ctx, u, clientIP(r), "alert.ack", detail)

	// Tell the people on the rule's channels, once. Zabbix follows the state
	// of the alert, which this does not change.
	host := h.name
	if h.addr != "" && h.addr != h.name {
		host += " (" + h.addr + ")"
	}
	m := alertMessage{Event: "acknowledged", Neutral: true, Link: a.appURL,
		Title: "[ACKNOWLEDGED] " + host + ": taken by " + u.Email,
		Lines: []string{"Rule: " + rl.Name}}
	if in.Note != "" {
		m.Lines = append([]string{"Note: " + in.Note}, m.Lines...)
	}
	for _, id := range rl.ChannelIDs {
		if announced {
			break
		}
		c, err := a.loadChannel(ctx, rl.orgID, id)
		if err != nil || !c.Enabled || c.Kind == "zabbix" {
			continue
		}
		go func(c *channel) {
			bg, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			derr := a.send(bg, c, m)
			a.logDelivery(bg, rl.orgID, rl.ID, h.id, c.ID, "acknowledged", m, derr)
		}(c)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleUnackAlert takes an acknowledgement back; reminders resume.
func (a *App) handleUnackAlert(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	rl, h, _, err := a.alertRef(r)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	ctx := r.Context()
	ct, err := a.db.Exec(ctx, `UPDATE alert_state SET acked_at = NULL, acked_by = NULL, ack_note = NULL
		WHERE rule_id = $1 AND host_id = $2 AND acked_at IS NOT NULL`, rl.ID, h.id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	if ct.RowsAffected() == 0 {
		writeErr(w, http.StatusConflict, "this alert is not acknowledged")
		return
	}
	a.audit(ctx, u, clientIP(r), "alert.unack", h.name+", rule "+rl.Name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
