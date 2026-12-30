package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

// userPrefs is how a user likes the interface: the layout of the host menu
// on the dashboard and the order its entries start in. Stored with the
// account, so it follows the user to every browser.
type userPrefs struct {
	MenuStyle string `json:"menu_style"` // tree | accordion | list
	MenuSort  string `json:"menu_sort"`  // manual | name | name_desc | health | address
}

var (
	menuStyles = map[string]bool{"tree": true, "accordion": true, "list": true}
	menuSorts  = map[string]bool{"manual": true, "name": true, "name_desc": true, "health": true, "address": true}
)

// parsePrefs reads stored preferences; anything missing or unknown becomes
// the default.
func parsePrefs(raw []byte) userPrefs {
	var p userPrefs
	_ = json.Unmarshal(raw, &p)
	if !menuStyles[p.MenuStyle] {
		p.MenuStyle = "tree"
	}
	if !menuSorts[p.MenuSort] {
		p.MenuSort = "manual"
	}
	return p
}

// handleSetPrefs stores the user's interface preferences.
func (a *App) handleSetPrefs(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var in userPrefs
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	if !menuStyles[in.MenuStyle] {
		writeErr(w, http.StatusBadRequest, "menu_style must be tree, accordion or list")
		return
	}
	if !menuSorts[in.MenuSort] {
		writeErr(w, http.StatusBadRequest, "menu_sort must be manual, name, name_desc, health or address")
		return
	}
	j, _ := json.Marshal(in)
	if _, err := a.db.Exec(r.Context(), `UPDATE users SET prefs = $1 WHERE id = $2`, j, u.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	a.audit(r.Context(), u, clientIP(r), "account.prefs_change", "menu "+in.MenuStyle+", sorted by "+in.MenuSort)
	writeJSON(w, http.StatusOK, in)
}

// handleUpdateName sets the user's display name shown to teammates.
func (a *App) handleUpdateName(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var in struct {
		FirstName string `json:"first_name"`
		LastName  string `json:"last_name"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	in.FirstName = cleanLabel(in.FirstName)
	in.LastName = cleanLabel(in.LastName)
	if len(in.FirstName) > 100 || len(in.LastName) > 100 {
		writeErr(w, http.StatusBadRequest, "name too long")
		return
	}
	if _, err := a.db.Exec(r.Context(),
		`UPDATE users SET first_name = $1, last_name = $2 WHERE id = $3`,
		in.FirstName, in.LastName, u.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	a.audit(r.Context(), u, clientIP(r), "account.name_change", strings.TrimSpace(in.FirstName+" "+in.LastName))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
		Confirm string `json:"confirm"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	if !validPassword(in.New) {
		writeErr(w, http.StatusBadRequest, "the new password must have 8 to 200 characters")
		return
	}
	if weakPassword(in.New, u.Email) {
		writeErr(w, http.StatusBadRequest, weakPasswordMsg)
		return
	}
	if in.New != in.Confirm {
		writeErr(w, http.StatusBadRequest, "new passwords do not match")
		return
	}

	ctx := r.Context()
	if !a.checkPassword(w, r, u, in.Current, "account.password_change", "current password is incorrect") {
		return
	}
	nph, err := hashPassword(ctx, in.New)
	if err != nil {
		writeBusy(w)
		return
	}
	if _, err := a.db.Exec(ctx, `UPDATE users SET password_hash = $1, must_change_password = false, temp_password_expires = NULL WHERE id = $2`, nph, u.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	// Other sessions end; this one stays.
	a.endOtherSessions(r, u.ID)
	a.audit(ctx, u, clientIP(r), "account.password_change", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleChangeEmail(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if !validEmail(in.Email) {
		writeErr(w, http.StatusBadRequest, "invalid email")
		return
	}

	ctx := r.Context()
	if !a.checkPassword(w, r, u, in.Password, "account.email_change", "password is incorrect") {
		return
	}
	// Every change counts, also one refused with "already in use": the
	// answer says whether an address has an account.
	if !a.limiter.take(budget{"email-change:" + strconv.FormatInt(u.ID, 10), maxEmailChanges}) {
		if a.limiter.first("email-change-note:" + strconv.FormatInt(u.ID, 10)) {
			a.audit(ctx, u, clientIP(r), "denied.account.email_change", "too many changes")
		}
		writeErr(w, http.StatusTooManyRequests, "too many changes, try again later")
		return
	}
	if _, err := a.db.Exec(ctx, `UPDATE users SET email = $1 WHERE id = $2`, in.Email, u.ID); err != nil {
		if isUniqueViolation(err) {
			writeErr(w, http.StatusConflict, "email already in use")
			return
		}
		writeErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	a.endOtherSessions(r, u.ID)
	a.audit(ctx, u, clientIP(r), "account.email_change", u.Email+" -> "+in.Email)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleEndOtherSessions signs the user out everywhere but here.
func (a *App) handleEndOtherSessions(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	n := a.endOtherSessions(r, u.ID)
	a.audit(r.Context(), u, clientIP(r), "account.sessions_end", strconv.FormatInt(n, 10)+" other sessions ended")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ended": n})
}

// checkPassword re-verifies the signed-in user's password before a sensitive
// change, with the same guessing limit as login. On failure it has already
// written the response (and audited the refusal).
func (a *App) checkPassword(w http.ResponseWriter, r *http.Request, u *currentUser, pw, action, msg string) bool {
	key := "pw-user:" + strconv.FormatInt(u.ID, 10)
	if len(pw) > 200 {
		// No stored password is this long: refused without a look.
		writeErr(w, http.StatusForbidden, msg)
		return false
	}
	// Reserved before the check and given back when the password is right
	// (see handleLogin).
	if !a.limiter.take(budget{key, maxFailsPerAccount}) {
		if a.limiter.first("pw-user-note:" + strconv.FormatInt(u.ID, 10)) {
			a.audit(r.Context(), u, clientIP(r), "denied."+action, "too many failed password attempts")
		}
		writeErr(w, http.StatusTooManyRequests, "too many failed attempts, try again later")
		return false
	}
	var ph string
	if err := a.db.QueryRow(r.Context(), `SELECT password_hash FROM users WHERE id = $1`, u.ID).Scan(&ph); err != nil {
		a.limiter.refund(key)
		writeErr(w, http.StatusInternalServerError, "db error")
		return false
	}
	ok, err := verifyPassword(r.Context(), pw, ph)
	if err != nil {
		a.limiter.refund(key)
		writeBusy(w)
		return false
	}
	if !ok {
		a.deny(w, r, action, msg)
		return false
	}
	a.limiter.clear(key)
	return true
}

// handleSetRetention sets how many years of history the housekeeper keeps.
func (a *App) handleSetRetention(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if !canManage(u.Role) {
		a.deny(w, r, "org.retention_change", "only owners and admins can change retention")
		return
	}
	var in struct {
		Years int `json:"years"`
	}
	if err := readJSON(r, &in); err != nil || in.Years < 1 || in.Years > 3 {
		writeErr(w, http.StatusBadRequest, "years must be 1, 2 or 3")
		return
	}
	if _, err := a.db.Exec(r.Context(),
		`UPDATE organizations SET retention_years = $1 WHERE id = $2`, in.Years, u.OrgID); err != nil {
		writeErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	a.audit(r.Context(), u, clientIP(r), "org.retention_change", strconv.Itoa(in.Years)+" years")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
