package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// App holds shared dependencies for HTTP handlers and background workers.
type App struct {
	db      *pgxpool.Pool
	pm      *proberMgr
	limiter *rateLimiter
	scans   *orgGate     // chart series read at the same time, per organization
	creates *orgGate     // objects with a ceiling are counted and added one at a time per organization
	trusted []*net.IPNet // proxies whose X-Forwarded-* headers are believed

	// notifications
	sealer              *sealer
	appURL              string        // public URL linked from notifications (APP_URL)
	telegramAPI         string        // Telegram Bot API base URL
	allowPrivateTargets bool          // tests only: allow webhooks on private addresses, also over http
	privateTargets      bool          // NOTIFY_PRIVATE_TARGETS: channels (webhooks, Zabbix, mail servers) may reach private addresses
	retryDelay          time.Duration // base delay between delivery retries

	testMode bool // TEST_INSTANCE: public test-instance limits (see limits.go)
	// PROBE_PRIVATE_TARGETS: hosts may have private addresses (targets.go);
	// on unless this is a test instance.
	probePrivate bool

	// REGISTRATION_LIMIT: new organizations per client address in one
	// rate-limit window; 0 = no limit.
	registrationLimit int

	captcha *turnstile // Cloudflare Turnstile on the public forms; nil = off
	sso     *sso       // single sign-on providers (sso.go); nil = none configured
	tracer  *tracer    // route tracing (trace.go); nil = turned off or not installed
}

func newApp(db *pgxpool.Pool, pm *proberMgr) *App {
	s, err := newSealer(context.Background(), db)
	if err != nil {
		log.Fatalf("secrets: %v", err)
	}
	appURL := strings.TrimRight(os.Getenv("APP_URL"), "/")
	probePrivate := probePrivateFromEnv(parseBoolEnv(os.Getenv("TEST_INSTANCE")))
	if pm != nil {
		pm.probePrivate = probePrivate
	}
	return &App{probePrivate: probePrivate, db: db, pm: pm, limiter: newRateLimiter(), scans: newOrgGate(3), creates: newOrgGate(1), trusted: parseTrustedProxies(os.Getenv("TRUSTED_PROXIES")),
		sealer: s, appURL: appURL, telegramAPI: "https://api.telegram.org",
		retryDelay: 5 * time.Second, testMode: parseBoolEnv(os.Getenv("TEST_INSTANCE")),
		captcha: turnstileFromEnv(), sso: ssoFromEnv(appURL),
		privateTargets: parseBoolEnv(os.Getenv("NOTIFY_PRIVATE_TARGETS")), tracer: tracerFromEnv(),
		registrationLimit: registrationLimitFromEnv()}
}

const defaultRegistrationLimit = 10

// registrationLimitFromEnv reads REGISTRATION_LIMIT: a number of new
// organizations per client address and window, 0 for no limit.
func registrationLimitFromEnv() int {
	v := strings.TrimSpace(os.Getenv("REGISTRATION_LIMIT"))
	if v == "" {
		return defaultRegistrationLimit
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		log.Printf("REGISTRATION_LIMIT: ignoring %q (not a number of 0 or more), using %d", v, defaultRegistrationLimit)
		return defaultRegistrationLimit
	}
	return n
}

// parseTrustedProxies reads a comma-separated list of CIDRs or addresses.
// Default: loopback and private ranges, i.e. a reverse proxy / tunnel on the
// same host or LAN. A client connecting directly from the internet can then
// not spoof its IP. Every trusted proxy must append the address it received
// the request from to X-Forwarded-For (nginx $proxy_add_x_forwarded_for,
// HAProxy "option forwardfor", CDNs such as Cloudflare); behind a CDN, list
// its ranges as well.
func parseTrustedProxies(s string) []*net.IPNet {
	if strings.TrimSpace(s) == "" {
		s = "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"
	}
	var out []*net.IPNet
	for _, c := range strings.Split(s, ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if ip := net.ParseIP(c); ip != nil {
			bits := 8 * len(ip)
			if ip4 := ip.To4(); ip4 != nil {
				ip, bits = ip4, 32
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		} else if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		} else {
			log.Printf("TRUSTED_PROXIES: ignoring %q (not an address or CIDR)", c)
		}
	}
	return out
}

func (a *App) fromTrustedProxy(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return a.trustedIP(net.ParseIP(host))
}

func (a *App) trustedIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range a.trusted {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// isHTTPS reports whether the client reached us over TLS (directly or via a
// trusted proxy), which decides the session cookie's Secure flag.
func (a *App) isHTTPS(r *http.Request) bool {
	return r.TLS != nil || (a.fromTrustedProxy(r) && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"))
}

// Current user resolved from the session cookie.
type currentUser struct {
	ID         int64
	OrgID      int64
	Email      string
	Role       string
	Superadmin bool
	// MustChangePassword: signed in with a temporary password; only the
	// routes that lead to a new one are open (passwordChangeRoutes).
	MustChangePassword bool
}

// passwordChangeRoutes is what a session may do while its user still has
// the temporary password a platform administrator set.
var passwordChangeRoutes = map[string]bool{
	"GET /api/me": true, "POST /api/auth/logout": true, "POST /api/account/password": true,
}

type ctxKey int

const userKey ctxKey = 1

// The session cookie. Over TLS it carries the __Host- prefix: browsers then
// accept it only from this very host, with Secure and Path=/, so a sibling
// host of the same site cannot plant one. Over plain HTTP (a private network
// without TLS) the prefix is not available.
const (
	sessionCookie    = "dband_session"
	sessionCookieTLS = "__Host-dband_session"
)

// sessionToken returns the session token the request carries, or "".
func (a *App) sessionToken(r *http.Request) string {
	name := sessionCookie
	if a.isHTTPS(r) {
		name = sessionCookieTLS
	}
	if c, err := r.Cookie(name); err == nil {
		return c.Value
	}
	return ""
}

// apiGuard refuses requests to the API that a page of another origin made
// a browser send. A request that changes something must come from this
// origin (Sec-Fetch-Site, or Origin where a browser does not send it) and
// carry JSON: the content types a plain HTML form can send are not accepted.
// Clients that are not browsers send none of these headers and pass.
func (a *App) apiGuard(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") || r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			h.ServeHTTP(w, r)
			return
		}
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
			if site != "same-origin" && site != "none" {
				writeErr(w, http.StatusForbidden, "requests from other sites are not accepted")
				return
			}
		} else if origin := r.Header.Get("Origin"); origin != "" && !a.ownOrigin(origin, r) {
			writeErr(w, http.StatusForbidden, "requests from other sites are not accepted")
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "" {
			if mt, _, _ := strings.Cut(ct, ";"); !strings.EqualFold(strings.TrimSpace(mt), "application/json") {
				writeErr(w, http.StatusUnsupportedMediaType, "the request body must be application/json")
				return
			}
		} else if r.ContentLength != 0 {
			writeErr(w, http.StatusUnsupportedMediaType, "the request body must be application/json")
			return
		}
		h.ServeHTTP(w, r)
	})
}

// ownOrigin reports whether an Origin header names this application: the
// host the request was sent to, the one a trusted proxy says it received,
// or APP_URL.
func (a *App) ownOrigin(origin string, r *http.Request) bool {
	o, err := url.Parse(origin)
	if err != nil || o.Host == "" {
		return false
	}
	if strings.EqualFold(o.Host, r.Host) {
		return true
	}
	if a.fromTrustedProxy(r) && strings.EqualFold(o.Host, r.Header.Get("X-Forwarded-Host")) {
		return true
	}
	if app, err := url.Parse(a.appURL); err == nil && app.Host != "" {
		return strings.EqualFold(o.Host, app.Host) && o.Scheme == app.Scheme
	}
	return false
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// writeJSONGz is writeJSON with gzip when the client accepts it; used for the
// larger chart payloads (JSON floats compress ~4x).
func writeJSONGz(w http.ResponseWriter, r *http.Request, v any) {
	if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		writeJSON(w, http.StatusOK, v)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Encoding", "gzip")
	w.Header().Add("Vary", "Accept-Encoding")
	gz, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
	_ = json.NewEncoder(gz).Encode(v)
	_ = gz.Close()
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func readJSON(r *http.Request, dst any) error { return readJSONLimit(r, dst, 1<<20) }

// readJSONLimit decodes a JSON body of at most limit bytes, rejecting
// unknown fields. A NUL character (the JSON escape \u0000) is refused up
// front: it is never meaningful in a name or address, and PostgreSQL
// rejects it in text columns, which would turn into a server error.
func readJSONLimit(r *http.Request, dst any, limit int64) error {
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, limit))
	if err != nil {
		return err
	}
	if bytes.Contains(body, []byte(`\u0000`)) {
		return errors.New("NUL characters are not allowed")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

// pageSizeDefault and pageSizeMax bound the paged lists (audit logs,
// notification history): the UI offers 10, 20, 50, 100 and 200 rows.
const (
	pageSizeDefault = 10
	pageSizeMax     = 200
)

// pageParams reads limit (1-200, default 10) and offset (>= 0) of a paged
// list from the query string; anything else falls back to the bounds.
func pageParams(r *http.Request) (limit, offset int) {
	q := r.URL.Query()
	limit = int(min(max(parseInt64(q.Get("limit"), pageSizeDefault), 1), pageSizeMax))
	offset = int(min(max(parseInt64(q.Get("offset"), 0), 0), 1<<31-1))
	return limit, offset
}

// clientIPKey carries the resolved client IP through the request context.
const clientIPKey ctxKey = 2

// clientIP is the address recorded in the audit log and used for rate limits.
// X-Forwarded-For is honoured only from trusted proxies (see withClientIP).
func clientIP(r *http.Request) string {
	if ip, ok := r.Context().Value(clientIPKey).(string); ok {
		return ip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// withClientIP resolves the client address once per request. X-Forwarded-For
// is read only on connections from a trusted proxy, and from the right: each
// proxy appends the address it received the request from, so the rightmost
// entry that is not a trusted proxy is the client. Entries further left were
// sent by the client itself and are ignored.
func (a *App) withClientIP(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			ip = r.RemoteAddr
		}
		if a.fromTrustedProxy(r) {
			if v := a.forwardedClient(r.Header.Values("X-Forwarded-For")); v != "" {
				ip = v
			}
		}
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientIPKey, ip)))
	})
}

// forwardedClient walks the X-Forwarded-For chain (all header lines, in
// order) from the right and returns the first address that is not a trusted
// proxy, or the leftmost one when every hop is trusted. It stops at an entry
// that is not an address; "" means the chain gave nothing usable.
func (a *App) forwardedClient(lines []string) string {
	var hops []string
	for _, l := range lines {
		hops = append(hops, strings.Split(l, ",")...)
	}
	client := ""
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		ip := net.ParseIP(hop)
		if ip == nil {
			// Some proxies write the port as well: 192.0.2.1:4711, [2001:db8::1]:4711.
			if h, _, err := net.SplitHostPort(hop); err == nil {
				ip = net.ParseIP(h)
			}
		}
		if ip == nil {
			break
		}
		client = ip.String()
		if !a.trustedIP(ip) {
			break
		}
	}
	return client
}

// Content Security Policy. The application never uses inline scripts or
// inline styles (styles are set through the CSSOM), so both are refused.
// The website under /main is static HTML with inline style attributes, so
// it keeps 'unsafe-inline' for styles only.
const (
	cspApp = "default-src 'self'; script-src 'self'; style-src 'self'; " +
		"img-src 'self' data:; connect-src 'self'; font-src 'self' data:; object-src 'none'; base-uri 'none'; " +
		"form-action 'self'; frame-ancestors 'none'"
	// With Turnstile on, its script and its frame (and nothing else) may
	// come from Cloudflare.
	cspAppTurnstile = "default-src 'self'; script-src 'self' " + turnstileOrigin + "; style-src 'self'; " +
		"img-src 'self' data:; connect-src 'self'; font-src 'self' data:; frame-src " + turnstileOrigin + "; " +
		"object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
	cspSite = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
		"img-src 'self' data:; connect-src 'self'; font-src 'self' data:; object-src 'none'; base-uri 'none'; " +
		"form-action 'self'; frame-ancestors 'none'"
)

// securityHeaders sets defensive headers on every response.
func (a *App) securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		switch {
		case r.URL.Path == "/main" || strings.HasPrefix(r.URL.Path, "/main/"):
			hd.Set("Content-Security-Policy", cspSite)
		case a.captcha != nil:
			hd.Set("Content-Security-Policy", cspAppTurnstile)
		default:
			hd.Set("Content-Security-Policy", cspApp)
		}
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		// Cross-origin isolation: no other origin may open, embed or read
		// this origin's documents and resources.
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		hd.Set("Cross-Origin-Embedder-Policy", "require-corp")
		hd.Set("Cross-Origin-Resource-Policy", "same-origin")
		// A browser that reached this host over TLS keeps to it.
		if a.isHTTPS(r) {
			hd.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			hd.Set("Cache-Control", "no-store")
		}
		h.ServeHTTP(w, r)
	})
}

func userFrom(r *http.Request) *currentUser {
	u, _ := r.Context().Value(userKey).(*currentUser)
	return u
}

// authed wraps a handler so only requests with a valid session reach it.
func (a *App) authed(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := a.sessionToken(r)
		if token == "" {
			writeErr(w, http.StatusUnauthorized, "not authenticated")
			return
		}
		var u currentUser
		// Blocked users and users of blocked organizations have no valid
		// session (blocking also deletes their sessions; this is the backstop).
		err := a.db.QueryRow(r.Context(), `
			SELECT u.id, u.org_id, u.email, u.role, u.is_superadmin, u.must_change_password
			FROM sessions s
			JOIN users u ON u.id = s.user_id
			JOIN organizations o ON o.id = u.org_id
			WHERE s.token = $1 AND s.expires_at > now() AND NOT u.disabled AND NOT o.disabled`, sessionKey(token)).
			Scan(&u.ID, &u.OrgID, &u.Email, &u.Role, &u.Superadmin, &u.MustChangePassword)
		if err != nil {
			clearSessionCookie(w, a.isHTTPS(r))
			writeErr(w, http.StatusUnauthorized, "session expired")
			return
		}
		if u.MustChangePassword && !passwordChangeRoutes[r.Method+" "+r.URL.Path] {
			writeJSON(w, http.StatusForbidden, map[string]any{"password_change_required": true,
				"error": "set your own password first: the one you signed in with is temporary"})
			return
		}
		ctx := context.WithValue(r.Context(), userKey, &u)
		h(w, r.WithContext(ctx))
	}
}

func setSessionCookie(w http.ResponseWriter, token string, expires time.Time, secure bool) {
	name := sessionCookie
	if secure {
		name = sessionCookieTLS
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    token,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// clearSessionCookie expires the session cookie with the same attributes it
// was set with, so browsers match and remove it.
func clearSessionCookie(w http.ResponseWriter, secure bool) {
	names := []string{sessionCookie}
	if secure {
		// also the cookie of releases that did not use the prefix yet
		names = []string{sessionCookieTLS, sessionCookie}
	}
	for _, name := range names {
		http.SetCookie(w, &http.Cookie{
			Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
			Secure: secure, SameSite: http.SameSiteLaxMode,
		})
	}
}

// superadmin wraps an authed handler so only platform administrators reach it.
func (a *App) superadmin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if u := userFrom(r); u == nil || !u.Superadmin {
			a.deny(w, r, "admin", "platform administrators only")
			return
		}
		h(w, r)
	}
}

// deny answers 403 and records the refused attempt in the audit log.
func (a *App) deny(w http.ResponseWriter, r *http.Request, action, msg string) {
	// Refusals are written down up to a number per user and window: a
	// member repeating a request must not fill the organization's log.
	if u := userFrom(r); u != nil && a.limiter.take(budget{"denied-note:" + strconv.FormatInt(u.ID, 10), maxDeniedNotes}) {
		a.audit(r.Context(), u, clientIP(r), "denied."+action, msg)
	}
	writeErr(w, http.StatusForbidden, msg)
}

func pathID(r *http.Request, name string) (int64, error) {
	return strconv.ParseInt(r.PathValue(name), 10, 64)
}
