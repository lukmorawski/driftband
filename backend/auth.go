package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/argon2"
)

// ----- password hashing (Argon2id) -----

const (
	argonTime    = 1
	argonMemory  = 64 * 1024 // 64 MB
	argonThreads = 4
	argonKeyLen  = 32
	argonSaltLen = 16
)

// hashSlots bounds how many passwords are hashed at once: every hash takes
// argonMemory, and sign-in and registration are open to anyone. Requests
// beyond that wait in line, but only maxHashWaiting of them: the rest are
// turned away at once, and a request whose client went away leaves the line.
var (
	hashSlots   = make(chan struct{}, 4)
	hashWaiting atomic.Int32
)

const maxHashWaiting = 32

// errBusy: too many passwords are waiting to be checked.
var errBusy = errors.New("too many sign-ins in progress")

func argonKey(ctx context.Context, pw string, salt []byte, time, memory uint32, threads uint8, keyLen uint32) ([]byte, error) {
	if hashWaiting.Add(1) > maxHashWaiting {
		hashWaiting.Add(-1)
		return nil, errBusy
	}
	select {
	case hashSlots <- struct{}{}:
		hashWaiting.Add(-1)
	case <-ctx.Done():
		hashWaiting.Add(-1)
		return nil, ctx.Err()
	}
	defer func() { <-hashSlots }()
	return argon2.IDKey([]byte(pw), salt, time, memory, threads, keyLen), nil
}

// writeBusy answers a request whose password could not be hashed: the line
// was full, or the client is gone.
func writeBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	writeErr(w, http.StatusServiceUnavailable, "the server is busy; try again in a moment")
}

func hashPassword(ctx context.Context, pw string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := argonKey(ctx, pw, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// verifyPassword reports whether pw matches the stored hash. The error is
// errBusy or the context's: the password was not checked.
func verifyPassword(ctx context.Context, pw, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, nil
	}
	var mem uint32
	var t, p uint32
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &t, &p); err != nil {
		return false, nil
	}
	// Parameters come from our own hashes; anything else is not one.
	if mem > argonMemory || t > 8 || p == 0 || p > 16 {
		return false, nil
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, nil
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 || len(want) > 64 {
		return false, nil
	}
	got, err := argonKey(ctx, pw, salt, t, mem, uint8(p), uint32(len(want)))
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// dummyHash is verified against when the email is unknown, so failed logins
// take the same time whether or not the account exists.
var dummyHash, _ = hashPassword(context.Background(), "driftband-timing-equaliser")

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ----- validation -----

// validEmail accepts something@something of a sane length without spaces
// or control characters. Whether the address exists is not checked.
func validEmail(s string) bool {
	s = strings.TrimSpace(s)
	at := strings.IndexByte(s, '@')
	if at <= 0 || at >= len(s)-1 || len(s) > maxEmailLen {
		return false
	}
	// Nothing invisible: spaces, control and formatting characters would
	// make two addresses that look the same.
	return !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) })
}

func validPassword(s string) bool { return len(s) >= 8 && len(s) <= 200 }

// commonPasswords are the choices every guessing list starts with.
var commonPasswords = func() map[string]bool {
	m := map[string]bool{}
	for _, p := range strings.Fields(`password password1 password12 password123 password1234 passw0rd p@ssw0rd p@ssword
		12345678 123456789 1234567890 0123456789 87654321 0987654321 11111111 00000000 12341234 123123123 1q2w3e4r
		1q2w3e4r5t 1qaz2wsx 1qazxsw2 qwertyui qwertyuiop qwerty123 qwerty12 qwerty1234 asdfghjk asdfghjkl zxcvbnm1
		iloveyou iloveyou1 sunshine princess football baseball superman starwars trustno1 welcome1 welcome123
		letmein1 letmein123 admin123 admin1234 administrator changeme changeme1 changeme123 abcd1234 abc12345
		abcdefgh a1b2c3d4 monkey123 dragon123 master123 michael1 computer internet whatever freedom1 driftband
		driftband1 driftband123 test1234 testtest secret123 default1 haslo123 zaq12wsx zaq1@wsx polska123`) {
		m[p] = true
	}
	return m
}()

// weakPassword reports a password that would be among the first guesses:
// a well-known one, one character repeated, or the account's own address.
func weakPassword(pw, email string) bool {
	l := strings.ToLower(pw)
	if commonPasswords[l] {
		return true
	}
	if email != "" {
		local, _, _ := strings.Cut(email, "@")
		if l == email || l == local {
			return true
		}
	}
	first, _ := utf8.DecodeRuneInString(pw)
	for _, c := range pw {
		if c != first {
			return false
		}
	}
	return true
}

const weakPasswordMsg = "this password is among the first anyone would guess; choose another"

const (
	maxEmailLen   = 254
	maxOrgNameLen = 100
	passwordRule  = "a password of 8 to 200 characters"
)

// ----- session creation -----

// sessionKey is what the sessions table holds for a session token: its
// SHA-256, so a copy of the database does not contain usable sessions.
// The token is 32 random bytes; a plain digest is enough.
func sessionKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (a *App) createSession(ctx context.Context, w http.ResponseWriter, r *http.Request, userID int64) error {
	token := randomToken()
	expires := time.Now().Add(30 * 24 * time.Hour)
	_, err := a.db.Exec(ctx,
		`INSERT INTO sessions (token, user_id, expires_at) VALUES ($1,$2,$3)`,
		sessionKey(token), userID, expires)
	if err != nil {
		return err
	}
	// A user keeps the newest maxSessions sessions.
	_, _ = a.db.Exec(ctx, `
		DELETE FROM sessions WHERE user_id = $1 AND token NOT IN (
			SELECT token FROM sessions WHERE user_id = $1 ORDER BY expires_at DESC LIMIT $2)`, userID, maxSessions)
	_, _ = a.db.Exec(ctx, `UPDATE users SET last_login_at = now() WHERE id = $1`, userID)
	setSessionCookie(w, token, expires, a.isHTTPS(r))
	return nil
}

const maxSessions = 20

// endOtherSessions signs the user out everywhere but in the browser that
// made this request. It follows every change of how the account is signed
// in to, and returns how many sessions ended.
func (a *App) endOtherSessions(r *http.Request, userID int64) int64 {
	ct, err := a.db.Exec(r.Context(), `DELETE FROM sessions WHERE user_id = $1 AND token <> $2`,
		userID, sessionKey(a.sessionToken(r)))
	if err != nil {
		return 0
	}
	return ct.RowsAffected()
}

// ----- handlers -----

func (a *App) handleRegisterOrg(w http.ResponseWriter, r *http.Request) {
	var in struct {
		OrgName        string `json:"org_name"`
		Email          string `json:"email"`
		Password       string `json:"password"`
		TurnstileToken string `json:"turnstile_token"`
	}
	if err := readJSONLimit(r, &in, authBodyLimit); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	in.OrgName = cleanLabel(in.OrgName)
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if len(in.Email) > maxEmailLen {
		in.Email = "" // not an address; keeps it out of the logs below
	}
	ip := clientIP(r)
	// A platform administrator can close the instance to new organizations;
	// people then join only through invitations.
	if !a.registrationOpen(r.Context()) {
		a.auditSystem(r.Context(), in.Email, ip, "denied.org.create", "creating organizations is turned off")
		writeErr(w, http.StatusForbidden, "creating organizations is turned off on this instance")
		return
	}
	// Every attempt counts, also one that ends with "email already in use":
	// the form must not be a quick way to learn who has an account, nor to
	// fill the instance with organizations.
	regKey := "register-ip:" + rateAddr(ip)
	if a.registrationLimit > 0 && a.limiter.blocked(regKey, a.registrationLimit) {
		if a.limiter.first("register-note:" + rateAddr(ip)) {
			a.auditSystem(r.Context(), in.Email, ip, "denied.org.create", "too many new organizations from this address")
		}
		writeErr(w, http.StatusTooManyRequests, "too many new organizations from this address, try again later")
		return
	}
	if !a.checkCaptcha(w, r, in.TurnstileToken, "", in.Email) {
		return
	}
	if in.OrgName == "" || len(in.OrgName) > maxOrgNameLen || !validEmail(in.Email) || !validPassword(in.Password) {
		writeErr(w, http.StatusBadRequest, "an organization name (up to 100 characters), a valid email address and "+passwordRule+" are required")
		return
	}
	if weakPassword(in.Password, in.Email) {
		writeErr(w, http.StatusBadRequest, weakPasswordMsg)
		return
	}
	if a.registrationLimit > 0 {
		// Reserved here, not read above: requests arriving together must
		// not all fit under the limit.
		if !a.limiter.take(budget{regKey, a.registrationLimit}) {
			writeErr(w, http.StatusTooManyRequests, "too many new organizations from this address, try again later")
			return
		}
	}
	ph, err := hashPassword(r.Context(), in.Password)
	if err != nil {
		writeBusy(w)
		return
	}

	ctx := r.Context()
	tx, err := a.db.Begin(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	defer tx.Rollback(ctx)

	var orgID int64
	if err := tx.QueryRow(ctx,
		`INSERT INTO organizations (name) VALUES ($1) RETURNING id`, in.OrgName).Scan(&orgID); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not create organization")
		return
	}
	var userID int64
	err = tx.QueryRow(ctx,
		`INSERT INTO users (org_id, email, password_hash, role) VALUES ($1,$2,$3,'owner') RETURNING id`,
		orgID, in.Email, ph).Scan(&userID)
	if err != nil {
		if isUniqueViolation(err) {
			writeErr(w, http.StatusConflict, "email already in use")
			return
		}
		writeErr(w, http.StatusInternalServerError, "could not create user")
		return
	}
	for _, p := range defaultProfiles {
		// On a test instance, presets outside its limits are left out.
		if validateProfile(profile{Name: p.Name, IntervalS: p.IntervalS, PingCount: p.PingCount, PacketSize: p.PacketSize}, a.testMode) != nil {
			continue
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO probe_profiles (org_id, name, interval_s, ping_count, packet_size, is_default)
			 VALUES ($1,$2,$3,$4,$5,$6)`,
			orgID, p.Name, p.IntervalS, p.PingCount, p.PacketSize, p.Default); err != nil {
			writeErr(w, http.StatusInternalServerError, "could not seed profiles")
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		writeErr(w, http.StatusInternalServerError, "commit failed")
		return
	}

	a.auditAnon(ctx, orgID, in.Email, ip, "org.create", "organization "+in.OrgName)
	if err := a.createSession(ctx, w, r, userID); err != nil {
		writeErr(w, http.StatusInternalServerError, "session failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		secondFactorInput
		// Turnstile (when enabled): the widget's token, or on the request
		// that brings the second factor the pass issued with the first answer.
		TurnstileToken string `json:"turnstile_token"`
		CaptchaPass    string `json:"captcha_pass"`
	}
	if err := readJSONLimit(r, &in, authBodyLimit); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if len(in.Email) > maxEmailLen || len(in.Password) > 200 {
		// Not an account's address or password; nothing is looked up or logged.
		writeErr(w, http.StatusUnauthorized, "invalid email or password")
		return
	}

	ctx := r.Context()
	ip := clientIP(r)
	keys := loginKeysFor(ip, in.Email)
	// Every attempt is reserved before anything is checked and given back
	// when it turns out right, so attempts arriving together count like
	// attempts made one after another.
	if !a.limiter.take(keys.budgets()...) {
		a.loginBlocked(ctx, in.Email, ip)
		writeErr(w, http.StatusTooManyRequests, "too many failed attempts, try again later")
		return
	}
	// No password is checked for a request that did not pass the challenge.
	if !a.checkCaptcha(w, r, in.TurnstileToken, in.CaptchaPass, in.Email) {
		a.limiter.refund(keys.all()...) // counted by the challenge's own budget
		return
	}

	acct := account{email: in.Email}
	var ph string
	var blocked, expired bool
	err := a.db.QueryRow(ctx,
		`SELECT u.id, u.org_id, u.password_hash, u.totp_enabled, u.totp_secret, u.totp_last_step,
		        u.disabled OR o.disabled, COALESCE(u.temp_password_expires < now(), false)
		 FROM users u JOIN organizations o ON o.id = u.org_id WHERE u.email = $1`, in.Email).
		Scan(&acct.userID, &acct.orgID, &ph, &acct.totpEnabled, &acct.totpSecret, &acct.totpLastStep, &blocked, &expired)
	if err != nil {
		// Unknown email: still pay for one hash so response time does not
		// reveal which emails have accounts. No org to file it under, so it
		// goes to the system log.
		if _, err := verifyPassword(ctx, in.Password, dummyHash); err != nil {
			a.limiter.refund(keys.all()...)
			writeBusy(w)
			return
		}
		a.auditSystem(ctx, in.Email, ip, "auth.login_failed", "unknown email")
		writeErr(w, http.StatusUnauthorized, "invalid email or password")
		return
	}
	userID, orgID := acct.userID, acct.orgID
	if ok, err := verifyPassword(ctx, in.Password, ph); err != nil {
		a.limiter.refund(keys.all()...)
		writeBusy(w)
		return
	} else if !ok {
		a.auditAnon(ctx, orgID, in.Email, ip, "auth.login_failed", "wrong password")
		writeErr(w, http.StatusUnauthorized, "invalid email or password")
		return
	}
	// Checked only after the password, so guessers learn nothing about it.
	if blocked {
		a.limiter.refund(keys.all()...)
		a.auditAnon(ctx, orgID, in.Email, ip, "auth.login_disabled", "account or organization is blocked")
		writeErr(w, http.StatusForbidden, "this account is blocked; contact the administrator")
		return
	}
	if expired {
		a.limiter.refund(keys.all()...)
		a.auditAnon(ctx, orgID, in.Email, ip, "auth.login_failed", "the temporary password has expired")
		writeErr(w, http.StatusForbidden, "this temporary password has expired; ask the administrator for a new one")
		return
	}
	// The password was right: the attempt is given back, and the second
	// factor draws on its own budgets.
	a.limiter.refund(keys.all()...)
	used, ok := a.secondFactor(w, r, acct, in.secondFactorInput, func(out map[string]any) {
		if a.captcha != nil {
			// The password was right: the request with the second factor
			// presents this, once, instead of solving the challenge again.
			out["captcha_pass"] = a.captcha.issue(in.Email)
		}
	})
	if !ok {
		return
	}
	if err := a.createSession(ctx, w, r, userID); err != nil {
		writeErr(w, http.StatusInternalServerError, "session failed")
		return
	}
	a.limiter.clear(keys.pair)
	detail := ""
	if used != "" {
		detail = "with two-factor (" + used + ")"
	}
	a.auditAnon(ctx, orgID, in.Email, ip, "auth.login", detail)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// authBodyLimit bounds the body of the public sign-in requests: they wait
// for a password hash while holding it. A passkey answer fits several times.
const authBodyLimit = 64 << 10

// loginKeys are the budgets of one sign-in attempt: the client network
// across all accounts, the account from that network, and the account from
// everywhere. The last one is wide, so that somebody guessing at an account
// from one place does not lock its owner out from another.
type loginKeys struct{ ip, pair, email string }

func loginKeysFor(ip, email string) loginKeys {
	addr := rateAddr(ip)
	return loginKeys{ip: "login-ip:" + addr, pair: "login-pair:" + addr + " " + email, email: "login-email:" + email}
}

func (k loginKeys) budgets() []budget {
	return []budget{{k.ip, maxFailsPerIP}, {k.pair, maxFailsPerAccount}, {k.email, maxFailsPerEmail}}
}

func (k loginKeys) all() []string { return []string{k.ip, k.pair, k.email} }

// loginBlocked notes a refused sign-in attempt: once per window and account,
// from wherever the attempts come, so that repeating it does not fill the
// account's log.
func (a *App) loginBlocked(ctx context.Context, email, ip string) {
	if !a.limiter.first("login-blocked-note:" + email) {
		return
	}
	log.Printf("auth: sign-in rate-limited for %q from %s", email, ip)
	var orgID int64
	if a.db.QueryRow(ctx, `SELECT org_id FROM users WHERE email = $1`, email).Scan(&orgID) == nil {
		a.auditAnon(ctx, orgID, email, ip, "auth.login_blocked", "too many failed attempts")
	}
}

// account is what a sign-in needs to know about a user once the first
// factor (the password, or single sign-on) was accepted.
type account struct {
	userID, orgID int64
	email         string
	totpEnabled   bool
	totpSecret    *string
	totpLastStep  int64
}

// secondFactorInput is the part of a sign-in request that answers the
// second factor.
type secondFactorInput struct {
	Code string `json:"code"` // TOTP code, when that is the second factor used
	// Answer of a security key or passkey to the challenge issued after
	// the first factor was accepted (see webauthn.go).
	WebauthnToken string          `json:"webauthn_token"`
	Credential    json.RawMessage `json:"credential"`
}

// secondFactor checks the account's second factor: a TOTP code, or a
// security key / passkey. An account without one passes. With none supplied
// the answer lists what the account accepts (and a fresh challenge for its
// keys); the frontend then retries with one of them. It returns what was
// used; when ok is false the response has been written. decorate may add
// to the answer that asks for the factor.
func (a *App) secondFactor(w http.ResponseWriter, r *http.Request, acct account, in secondFactorInput, decorate func(map[string]any)) (used string, ok bool) {
	ctx := r.Context()
	ip := clientIP(r)
	// The second factor has its own budget for the account, from all
	// networks together: whoever is asked for it already has the password.
	sf := []budget{{"login-ip:" + rateAddr(ip), maxFailsPerIP}, {"login-2fa:" + acct.email, maxFailsPerAccount}}
	sfKeys := []string{sf[0].key, sf[1].key}
	wu, err := a.webauthnUser(ctx, acct.userID, acct.email)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return "", false
	}
	hasTotp := acct.totpEnabled && acct.totpSecret != nil
	if !hasTotp && len(wu.creds) == 0 && wu.broken == 0 {
		return "", true
	}
	need := func(msg string) {
		out := map[string]any{"error": msg, "two_factor_required": true, "totp_required": hasTotp}
		methods := []string{}
		if hasTotp {
			methods = append(methods, "totp")
		}
		if len(wu.creds) > 0 {
			if opts, err := a.webauthnLoginOptions(r, wu); err == nil {
				methods = append(methods, "webauthn")
				out["webauthn"] = opts
			} else {
				log.Printf("auth: security key challenge for user %d: %v", acct.userID, err)
				if !hasTotp {
					out["error"] = "security keys cannot be used right now; try again in a moment"
				}
			}
		}
		if len(methods) == 0 && wu.broken > 0 {
			// The account is protected by keys this server can no longer
			// read. The first factor alone must not be enough: an
			// administrator resets the two-factor instead.
			out["error"] = "your security keys cannot be used on this server; ask an administrator to reset your two-factor authentication"
		}
		out["methods"] = methods
		if decorate != nil {
			decorate(out)
		}
		writeJSON(w, http.StatusUnauthorized, out)
	}
	code := strings.TrimSpace(in.Code)
	answered := (len(in.Credential) > 0 && len(wu.creds) > 0) || (code != "" && hasTotp)
	if answered && !a.limiter.take(sf...) {
		a.loginBlocked(ctx, acct.email, ip)
		writeErr(w, http.StatusTooManyRequests, "too many failed attempts, try again later")
		return "", false
	}
	switch {
	case len(in.Credential) > 0 && len(wu.creds) > 0:
		c, err := a.webauthnLogin(r, wu, in.WebauthnToken, in.Credential)
		if err != nil {
			a.auditAnon(ctx, acct.orgID, acct.email, ip, "auth.login_failed", "security key or passkey not accepted: "+err.Error())
			need("the security key or passkey was not accepted")
			return "", false
		}
		a.limiter.refund(sfKeys...)
		a.limiter.clear(sf[1].key)
		return kindLabel(c.Kind), true
	case code != "" && hasTotp:
		// A stored secret that does not open accepts no code at all.
		var step int64
		valid := false
		if secret, err := a.openTotp(acct.userID, *acct.totpSecret); err == nil {
			step, valid = verifyTotp(secret, code, acct.totpLastStep)
		}
		if valid {
			// A code signs in once: the step is taken in one statement, so
			// of several requests carrying the same code one wins.
			ct, err := a.db.Exec(ctx, `UPDATE users SET totp_last_step = $1 WHERE id = $2 AND totp_last_step < $1`, step, acct.userID)
			valid = err == nil && ct.RowsAffected() == 1
		}
		if !valid {
			a.auditAnon(ctx, acct.orgID, acct.email, ip, "auth.login_failed", "wrong two-factor code")
			need("invalid two-factor code")
			return "", false
		}
		a.limiter.refund(sfKeys...)
		a.limiter.clear(sf[1].key)
		return "TOTP code", true
	}
	// The first factor was correct; the frontend asks for the second.
	need("two-factor authentication required")
	return "", false
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	if t := a.sessionToken(r); t != "" {
		_, _ = a.db.Exec(r.Context(), `DELETE FROM sessions WHERE token = $1`, sessionKey(t))
	}
	a.audit(r.Context(), userFrom(r), clientIP(r), "auth.logout", "")
	clearSessionCookie(w, a.isHTTPS(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleMe(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var orgName string
	var retention int
	_ = a.db.QueryRow(r.Context(),
		`SELECT name, retention_years FROM organizations WHERE id = $1`, u.OrgID).
		Scan(&orgName, &retention)
	var firstName, lastName, avatar string
	var totpEnabled bool
	var kinds []string
	var prefs []byte
	_ = a.db.QueryRow(r.Context(), `
		SELECT u.first_name, u.last_name, u.totp_enabled,
		       COALESCE((SELECT array_agg(DISTINCT c.kind) FROM webauthn_credentials c WHERE c.user_id = u.id), '{}'),
		       COALESCE((SELECT av.etag FROM user_avatars av WHERE av.user_id = u.id), ''),
		       u.prefs
		FROM users u WHERE u.id = $1`, u.ID).
		Scan(&firstName, &lastName, &totpEnabled, &kinds, &avatar, &prefs)
	writeJSON(w, http.StatusOK, map[string]any{
		"id": u.ID, "email": u.Email, "role": u.Role, "is_superadmin": u.Superadmin, "version": version,
		"must_change_password": u.MustChangePassword,
		"first_name":           firstName, "last_name": lastName, "totp_enabled": totpEnabled,
		"two_factor": twoFactorList(totpEnabled, kinds), "avatar": avatar,
		"prefs":  parsePrefs(prefs),
		"org":    map[string]any{"id": u.OrgID, "name": orgName, "retention_years": retention},
		"limits": a.instanceInfo(r.Context(), u.OrgID),
	})
}

func (a *App) handleAcceptInvite(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token          string `json:"token"`
		Email          string `json:"email"`
		Password       string `json:"password"`
		TurnstileToken string `json:"turnstile_token"`
	}
	if err := readJSONLimit(r, &in, authBodyLimit); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if len(in.Email) > maxEmailLen {
		in.Email = "" // not an address; keeps it out of the logs below
	}
	if !a.checkCaptcha(w, r, in.TurnstileToken, "", in.Email) {
		return
	}
	if !validEmail(in.Email) || !validPassword(in.Password) || len(in.Token) > 128 {
		writeErr(w, http.StatusBadRequest, "a valid email address and "+passwordRule+" are required")
		return
	}
	if weakPassword(in.Password, in.Email) {
		writeErr(w, http.StatusBadRequest, weakPasswordMsg)
		return
	}
	// Every invitation presented counts: the answer says whether an address
	// has an account, and each one costs a password hash.
	if !a.limiter.take(budget{"invite-ip:" + rateAddr(clientIP(r)), maxInviteAttempts}) {
		writeErr(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}

	ctx := r.Context()
	key := inviteKey(in.Token)
	gone := func() {
		log.Printf("auth: rejected invite token from %s", clientIP(r))
		writeErr(w, http.StatusGone, "invite invalid, used, or expired")
	}
	// A look before the work: no hash for a token that opens nothing.
	var pending bool
	if err := a.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM invites WHERE token = $1 AND used_at IS NULL AND expires_at > now())`,
		key).Scan(&pending); err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	} else if !pending {
		gone()
		return
	}
	// Hashed before the transaction: the invitation's row is locked for as
	// long as the transaction lasts, and a hash may wait in line.
	ph, err := hashPassword(ctx, in.Password)
	if err != nil {
		writeBusy(w)
		return
	}

	tx, err := a.db.Begin(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	defer tx.Rollback(ctx)

	// The invitation is taken in one statement; of several requests with
	// the same one, one gets the row.
	var orgID int64
	var role string
	err = tx.QueryRow(ctx, `
		UPDATE invites SET used_at = now()
		WHERE token = $1 AND used_at IS NULL AND expires_at > now()
		RETURNING org_id, role`, key).Scan(&orgID, &role)
	if errors.Is(err, pgx.ErrNoRows) {
		gone()
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	var userID int64
	err = tx.QueryRow(ctx,
		`INSERT INTO users (org_id, email, password_hash, role) VALUES ($1,$2,$3,$4) RETURNING id`,
		orgID, in.Email, ph, role).Scan(&userID)
	if err != nil {
		if isUniqueViolation(err) {
			writeErr(w, http.StatusConflict, "email already in use")
			return
		}
		writeErr(w, http.StatusInternalServerError, "could not create user")
		return
	}
	if err := tx.Commit(ctx); err != nil {
		writeErr(w, http.StatusInternalServerError, "commit failed")
		return
	}

	a.limiter.refund("invite-ip:" + rateAddr(clientIP(r))) // attempts that fail are the ones counted
	a.auditAnon(ctx, orgID, in.Email, clientIP(r), "user.join", "accepted invite, role="+role)
	if err := a.createSession(ctx, w, r, userID); err != nil {
		writeErr(w, http.StatusInternalServerError, "session failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleInviteInfo lets the accept page show which organization and role an
// invite is for. The token comes in the body: it is a credential, and an
// address would leave it in logs.
func (a *App) handleInviteInfo(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
	}
	if err := readJSONLimit(r, &in, authBodyLimit); err != nil || len(in.Token) > 128 {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	var orgName, role string
	err := a.db.QueryRow(r.Context(), `
		SELECT o.name, i.role FROM invites i JOIN organizations o ON o.id = i.org_id
		WHERE i.token = $1 AND i.used_at IS NULL AND i.expires_at > now()`, inviteKey(in.Token)).
		Scan(&orgName, &role)
	if err != nil {
		writeErr(w, http.StatusGone, "invite invalid, used, or expired")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"org": orgName, "role": role})
}
