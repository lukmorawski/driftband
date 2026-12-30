package main

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

const inviteTTL = 48 * time.Hour

func (a *App) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if !canManage(u.Role) {
		a.deny(w, r, "invite.create", "only owners and admins can invite")
		return
	}
	var in struct {
		Role string `json:"role"`
	}
	if err := readJSON(r, &in); err != nil || (in.Role != "admin" && in.Role != "member") {
		writeErr(w, http.StatusBadRequest, "role must be admin or member")
		return
	}

	// counted and added one at a time per organization, so that requests
	// arriving together cannot each fit under the ceiling
	leave, err := a.creates.enter(r.Context(), u.OrgID)
	if err != nil {
		return
	}
	defer leave()
	// Pending invitations have a ceiling: each is a way in for two days.
	var pending int
	if err := a.db.QueryRow(r.Context(), `SELECT count(*) FROM invites WHERE org_id = $1 AND used_at IS NULL AND expires_at > now()`,
		u.OrgID).Scan(&pending); err != nil {
		writeErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	if pending >= maxPendingInvites {
		writeErr(w, http.StatusConflict, "too many pending invitations; revoke some or wait until they expire")
		return
	}
	token := randomToken()
	expires := time.Now().Add(inviteTTL)
	var id int64
	err = a.db.QueryRow(r.Context(),
		`INSERT INTO invites (token, org_id, role, created_by, expires_at) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
		inviteKey(token), u.OrgID, in.Role, u.ID, expires).Scan(&id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not create invite")
		return
	}
	a.audit(r.Context(), u, clientIP(r), "invite.create", "role="+in.Role+", invitation "+strconv.FormatInt(id, 10))

	// The frontend turns this token into a full URL it can display/copy.
	writeJSON(w, http.StatusOK, map[string]any{
		"id":         id,
		"token":      token,
		"role":       in.Role,
		"expires_at": expires.Unix(),
	})
}

func (a *App) handleListInvites(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	// Who was invited as what is for the people who manage the team. The
	// link itself is shown once, when the invitation is created: only a
	// digest of its token is stored.
	if !canManage(u.Role) {
		a.deny(w, r, "invite.list", "only owners and admins can view invites")
		return
	}
	rows, err := a.db.Query(r.Context(), `
		SELECT i.id, i.role, i.expires_at, i.used_at IS NOT NULL, i.expires_at < now(), COALESCE(c.email, '')
		FROM invites i LEFT JOIN users c ON c.id = i.created_by
		WHERE i.org_id = $1 ORDER BY i.created_at DESC LIMIT 100`, u.OrgID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	defer rows.Close()

	type inv struct {
		ID      int64  `json:"id"`
		Role    string `json:"role"`
		Expires int64  `json:"expires_at"`
		Used    bool   `json:"used"`
		Expired bool   `json:"expired"`
		By      string `json:"created_by"`
	}
	out := []inv{}
	for rows.Next() {
		var v inv
		var exp time.Time
		if err := rows.Scan(&v.ID, &v.Role, &exp, &v.Used, &v.Expired, &v.By); err != nil {
			continue
		}
		v.Expires = exp.Unix()
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *App) handleRevokeInvite(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if !canManage(u.Role) {
		a.deny(w, r, "invite.revoke", "only owners and admins can revoke invites")
		return
	}
	// An invitation is named by its number: the token is a credential and
	// must not travel in an address, where logs would keep it.
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	var role string
	err = a.db.QueryRow(r.Context(),
		`DELETE FROM invites WHERE id = $1 AND org_id = $2 AND used_at IS NULL RETURNING role`, id, u.OrgID).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "invite not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, "delete failed")
		return
	}
	a.audit(r.Context(), u, clientIP(r), "invite.revoke", "role="+role+", invitation "+strconv.FormatInt(id, 10))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

const maxPendingInvites = 50

// inviteKey is what the invites table holds for an invitation's token: its
// SHA-256, like a session's (sessionKey).
func inviteKey(token string) string { return sessionKey(token) }

// dropInvitesOf removes the pending invitations a user created. It follows
// the user losing the right to invite: an invitation written before must
// not bring anybody in afterwards, the user themself included.
func (a *App) dropInvitesOf(ctx context.Context, userID int64) int64 {
	ct, err := a.db.Exec(ctx, `DELETE FROM invites WHERE created_by = $1 AND used_at IS NULL`, userID)
	if err != nil {
		return 0
	}
	return ct.RowsAffected()
}

func (a *App) handleListUsers(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	rows, err := a.db.Query(r.Context(), `
		SELECT u.id, u.email, u.first_name, u.last_name, u.role, u.created_at, u.last_login_at, u.totp_enabled,
		       COALESCE((SELECT array_agg(DISTINCT c.kind) FROM webauthn_credentials c WHERE c.user_id = u.id), '{}'),
		       COALESCE((SELECT av.etag FROM user_avatars av WHERE av.user_id = u.id), '')
		FROM users u WHERE u.org_id = $1 ORDER BY u.created_at`, u.OrgID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	defer rows.Close()

	// Sign-in details (last sign-in, second factors) are for the people who
	// manage the team, and for everyone about their own account.
	manages := canManage(u.Role)
	type usr struct {
		ID        int64     `json:"id"`
		Email     string    `json:"email"`
		FirstName string    `json:"first_name"`
		LastName  string    `json:"last_name"`
		Role      string    `json:"role"`
		Created   int64     `json:"created_at"`
		Self      bool      `json:"self"`
		Avatar    string    `json:"avatar"`
		LastLogin *int64    `json:"last_login,omitempty"`
		TwoFactor *[]string `json:"two_factor,omitempty"`
	}
	out := []usr{}
	for rows.Next() {
		var v usr
		var created time.Time
		var last *time.Time
		var totp bool
		var kinds []string
		if err := rows.Scan(&v.ID, &v.Email, &v.FirstName, &v.LastName, &v.Role, &created, &last, &totp, &kinds, &v.Avatar); err != nil {
			continue
		}
		v.Created = created.Unix()
		v.Self = v.ID == u.ID
		if manages || v.Self {
			if last != nil {
				t := last.Unix()
				v.LastLogin = &t
			}
			tf := twoFactorList(totp, kinds)
			v.TwoFactor = &tf
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

// handleRemoveUser removes a member from the organization. Owners can remove
// anyone but themselves; admins can remove members only. Sessions cascade.
func (a *App) handleRemoveUser(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if !canManage(u.Role) {
		a.deny(w, r, "user.remove", "only owners and admins can remove members")
		return
	}
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	if id == u.ID {
		writeErr(w, http.StatusBadRequest, "you cannot remove yourself")
		return
	}
	ctx := r.Context()
	var role, email string
	err = a.db.QueryRow(ctx,
		`SELECT role, email FROM users WHERE id = $1 AND org_id = $2`, id, u.OrgID).Scan(&role, &email)
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	if role == "owner" {
		a.deny(w, r, "user.remove", "the owner cannot be removed")
		return
	}
	if u.Role == "admin" && role != "member" {
		a.deny(w, r, "user.remove", "only the owner can remove admins")
		return
	}
	revoked := a.dropInvitesOf(ctx, id)
	if _, err := a.db.Exec(ctx, `DELETE FROM users WHERE id = $1 AND org_id = $2`, id, u.OrgID); err != nil {
		writeErr(w, http.StatusInternalServerError, "delete failed")
		return
	}
	detail := "removed " + email + " (" + role + ")"
	if revoked > 0 {
		detail += ", pending invitations revoked: " + strconv.FormatInt(revoked, 10)
	}
	a.audit(ctx, u, clientIP(r), "user.remove", detail)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleChangeRole switches a teammate between admin and member. Nobody
// changes their own role or the owner's, and the role of an admin is
// changed by the owner only, so that the rule on removing admins cannot be
// sidestepped. Ownership is never transferred here.
func (a *App) handleChangeRole(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if !canManage(u.Role) {
		a.deny(w, r, "user.role_change", "only owners and admins can change roles")
		return
	}
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	var in struct {
		Role string `json:"role"`
	}
	if err := readJSON(r, &in); err != nil || (in.Role != "admin" && in.Role != "member") {
		writeErr(w, http.StatusBadRequest, "role must be admin or member")
		return
	}
	if id == u.ID {
		writeErr(w, http.StatusBadRequest, "you cannot change your own role")
		return
	}
	ctx := r.Context()
	var role, email string
	if err := a.db.QueryRow(ctx, `SELECT role, email FROM users WHERE id = $1 AND org_id = $2`, id, u.OrgID).Scan(&role, &email); err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	if role == "owner" {
		a.deny(w, r, "user.role_change", "the owner's role cannot be changed")
		return
	}
	if u.Role != "owner" && role == "admin" {
		a.deny(w, r, "user.role_change", "only the owner can change the role of an admin")
		return
	}
	if role != in.Role {
		if _, err := a.db.Exec(ctx, `UPDATE users SET role = $1 WHERE id = $2 AND org_id = $3`, in.Role, id, u.OrgID); err != nil {
			writeErr(w, http.StatusInternalServerError, "update failed")
			return
		}
		if in.Role == "member" {
			a.dropInvitesOf(ctx, id)
		}
	}
	a.audit(ctx, u, clientIP(r), "user.role_change", email+": "+role+" -> "+in.Role)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "role": in.Role})
}
