// Driftband - modern smoke-graph latency monitor.
// Copyright (C) 2026 Łukasz Morawski
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Backend: Postgres-backed multi-tenant API (organizations, users, invites,
// audit log), a host tree with probe profiles, an fping scheduler, a retention
// housekeeper, and the static SPA.
package main

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// version is set at build time (-ldflags "-X main.version=1.2.3").
var version = "dev"

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "-version") {
		fmt.Println("driftband", version)
		return
	}
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("DATABASE_URL is required")
	}
	listen := envOr("LISTEN", ":8080")
	webDir := envOr("WEB_DIR", "web")
	// A static website can be served next to the application, under /main:
	// LANDING_DIR names its directory. Without it /main does not exist.
	landingDir := os.Getenv("LANDING_DIR")
	if landingDir != "" {
		if st, err := os.Stat(landingDir); err != nil || !st.IsDir() {
			log.Printf("LANDING_DIR %q is not a directory; /main is disabled", landingDir)
			landingDir = ""
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	db, err := openDB(ctx, dsn)
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer db.Close()

	app := newApp(db, newProberMgr(db))
	app.pm.testMode = app.testMode
	app.migrateChannelSecrets(ctx)
	app.migrateTotpSecrets(ctx)
	if app.captcha != nil {
		log.Print("TURNSTILE_ENABLE: sign-in, organization and invitation forms require a Cloudflare Turnstile check")
	}
	if app.privateTargets {
		log.Print("NOTIFY_PRIVATE_TARGETS: notification channels may reach private addresses")
	}
	if !app.probePrivate {
		log.Print("PROBE_PRIVATE_TARGETS: hosts must have public addresses")
	}
	if app.tracer == nil {
		log.Print("route tracing is off (TRACEROUTE=no, or traceroute is not installed)")
	} else if app.tracer.firstHop > 1 {
		log.Printf("TRACE_FIRST_HOP: route traces start at hop %d", app.tracer.firstHop)
	}
	if app.sso != nil {
		for _, p := range app.sso.providers {
			log.Printf("single sign-on: %s is on (redirect URI %s%s)", p.name, app.appURL, ssoCallbackPath)
		}
	}
	if app.testMode {
		log.Printf("TEST_INSTANCE: test-instance limits are on (hosts %d/org by default, interval >= %ds, packet <= %d B)", testHostLimit, testMinInterval, testMaxPacket)
	}

	auditSystemDB(ctx, db, "", "", "system.start", "listening on "+listen)
	go app.pm.Run(ctx)
	go newHousekeeper(db).Run(ctx)
	go newRollupWorker(db).Run(ctx)
	go alertEvaluator{app}.Run(ctx)

	srv := &http.Server{
		Addr:              listen,
		Handler:           app.routes(webDir, landingDir),
		ReadHeaderTimeout: 10 * time.Second,
		// A request must arrive, and its answer be taken, in bounded time:
		// connections that send or read nothing do not stay for ever.
		ReadTimeout:    30 * time.Second,
		WriteTimeout:   3 * time.Minute,
		IdleTimeout:    2 * time.Minute,
		MaxHeaderBytes: 64 << 10,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	log.Printf("driftband %s listening on %s (web=%s)", version, listen, webDir)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

// apiRoute is one API endpoint. public routes skip the session check; super
// routes are for platform administrators only. Every route must have an entry
// in the security test suite (securityMatrix in security_test.go);
// TestEveryRouteIsCovered enforces it.
type apiRoute struct {
	pattern string
	public  bool
	handler http.HandlerFunc
	super   bool
}

func (a *App) apiRoutes() []apiRoute {
	return []apiRoute{
		{"POST /api/auth/register-org", true, a.handleRegisterOrg, false},
		{"POST /api/auth/login", true, a.handleLogin, false},
		{"POST /api/auth/accept-invite", true, a.handleAcceptInvite, false},
		{"POST /api/auth/invite-info", true, a.handleInviteInfo, false},
		{"GET /api/auth/config", true, a.handleAuthConfig, false},
		{"GET /api/health", true, a.handleHealth, false},
		{"GET /api/auth/sso/{provider}/start", true, a.handleSSOStart, false},
		{"POST /api/auth/sso/finish", true, a.handleSSOFinish, false},
		{"POST /api/auth/logout", false, a.handleLogout, false},
		{"GET /api/me", false, a.handleMe, false},
		{"POST /api/account/password", false, a.handleChangePassword, false},
		{"POST /api/account/sessions/end-others", false, a.handleEndOtherSessions, false},
		{"POST /api/account/email", false, a.handleChangeEmail, false},
		{"POST /api/account/name", false, a.handleUpdateName, false},
		{"POST /api/account/prefs", false, a.handleSetPrefs, false},
		{"POST /api/account/2fa/setup", false, a.handleTotpSetup, false},
		{"POST /api/account/2fa/enable", false, a.handleTotpEnable, false},
		{"POST /api/account/2fa/disable", false, a.handleTotpDisable, false},
		{"GET /api/account/webauthn", false, a.handleWebauthnList, false},
		{"POST /api/account/webauthn/register/begin", false, a.handleWebauthnRegisterBegin, false},
		{"POST /api/account/webauthn/register/finish", false, a.handleWebauthnRegisterFinish, false},
		{"POST /api/account/webauthn/{id}/delete", false, a.handleWebauthnDelete, false},
		{"GET /api/account/sso", false, a.handleSSOList, false},
		{"POST /api/account/sso/link", false, a.handleSSOLink, false},
		{"POST /api/account/sso/finish", false, a.handleSSOLinkFinish, false},
		{"POST /api/account/sso/{provider}/unlink", false, a.handleSSOUnlink, false},
		{"POST /api/account/avatar", false, a.handleAvatarSet, false},
		{"DELETE /api/account/avatar", false, a.handleAvatarRemove, false},
		{"GET /api/users/{id}/avatar", false, a.handleAvatarGet, false},
		{"GET /api/users", false, a.handleListUsers, false},
		{"DELETE /api/users/{id}", false, a.handleRemoveUser, false},
		{"POST /api/invites", false, a.handleCreateInvite, false},
		{"GET /api/invites", false, a.handleListInvites, false},
		{"DELETE /api/invites/{id}", false, a.handleRevokeInvite, false},
		{"GET /api/profiles", false, a.handleListProfiles, false},
		{"POST /api/profiles", false, a.handleCreateProfile, false},
		{"PATCH /api/profiles/{id}", false, a.handleUpdateProfile, false},
		{"DELETE /api/profiles/{id}", false, a.handleDeleteProfile, false},
		{"GET /api/tree", false, a.handleTree, false},
		{"POST /api/nodes", false, a.handleCreateNode, false},
		{"PATCH /api/nodes/{id}", false, a.handleUpdateNode, false},
		{"POST /api/nodes/{id}/move", false, a.handleMoveNode, false},
		{"DELETE /api/nodes/{id}", false, a.handleDeleteNode, false},
		{"POST /api/import/smokeping", false, a.handleImportSmokeping, false},
		{"GET /api/series", false, a.handleSeries, false},
		{"GET /api/status", false, a.handleStatus, false},
		{"GET /api/usage", false, a.handleUsage, false},
		{"GET /api/audit", false, a.handleAuditList, false},
		{"POST /api/settings/retention", false, a.handleSetRetention, false},
		{"PATCH /api/users/{id}/role", false, a.handleChangeRole, false},

		// notifications (reading: any member; channels, rules and maintenance
		// windows: owners and admins; acknowledging and tracing: any member)
		{"GET /api/notify/channels", false, a.handleListChannels, false},
		{"POST /api/notify/channels", false, a.handleCreateChannel, false},
		{"PATCH /api/notify/channels/{id}", false, a.handleUpdateChannel, false},
		{"DELETE /api/notify/channels/{id}", false, a.handleDeleteChannel, false},
		{"POST /api/notify/channels/{id}/test", false, a.handleTestChannel, false},
		{"GET /api/notify/rules", false, a.handleListRules, false},
		{"POST /api/notify/rules", false, a.handleCreateRule, false},
		{"PATCH /api/notify/rules/{id}", false, a.handleUpdateRule, false},
		{"DELETE /api/notify/rules/{id}", false, a.handleDeleteRule, false},
		{"GET /api/notify/events", false, a.handleNotifyEvents, false},
		{"GET /api/notify/maintenance", false, a.handleListMaintenance, false},
		{"POST /api/notify/maintenance", false, a.handleCreateMaintenance, false},
		{"PATCH /api/notify/maintenance/{id}", false, a.handleUpdateMaintenance, false},
		{"DELETE /api/notify/maintenance/{id}", false, a.handleDeleteMaintenance, false},
		{"POST /api/notify/alerts/{rule}/{host}/ack", false, a.handleAckAlert, false},
		{"DELETE /api/notify/alerts/{rule}/{host}/ack", false, a.handleUnackAlert, false},
		{"GET /api/nodes/{id}/traces", false, a.handleListTraces, false},
		{"POST /api/nodes/{id}/trace", false, a.handleTraceNow, false},
		{"POST /api/nodes/{id}/report", false, a.handleHostReport, false},

		// platform administration
		{"GET /api/admin/orgs", false, a.handleAdminOrgs, true},
		{"GET /api/admin/orgs/{id}/users", false, a.handleAdminOrgUsers, true},
		{"POST /api/admin/orgs/{id}/block", false, a.handleAdminBlockOrg, true},
		{"PATCH /api/admin/orgs/{id}/limits", false, a.handleAdminSetLimits, true},
		{"GET /api/admin/orgs/{id}/hosts", false, a.handleAdminOrgHosts, true},
		{"POST /api/admin/orgs/{id}/delete", false, a.handleAdminDeleteOrg, true},
		{"POST /api/admin/users/{id}/block", false, a.handleAdminBlockUser, true},
		{"POST /api/admin/users/{id}/reset-password", false, a.handleAdminResetPassword, true},
		{"DELETE /api/admin/users/{id}", false, a.handleAdminDeleteUser, true},
		{"GET /api/admin/stats", false, a.handleAdminStats, true},
		{"GET /api/admin/settings", false, a.handleAdminGetSettings, true},
		{"PATCH /api/admin/settings", false, a.handleAdminSetSettings, true},
		{"GET /api/admin/audit", false, a.handleAdminAudit, true},
	}
}

func (a *App) routes(webDir, landingDir string) http.Handler {
	mux := http.NewServeMux()
	for _, rt := range a.apiRoutes() {
		h := rt.handler
		if rt.super {
			h = a.superadmin(h)
		}
		if !rt.public {
			h = a.authed(h)
		}
		mux.HandleFunc(rt.pattern, h)
	}

	// --- static website (only when LANDING_DIR is set) ---
	if landingDir != "" {
		mux.Handle("/main/", http.StripPrefix("/main", landingHandler(landingDir)))
		mux.Handle("/main", http.RedirectHandler("/main/", http.StatusMovedPermanently))
	}

	// --- static SPA ---
	mux.HandleFunc("/", spaHandler(webDir))
	return a.withClientIP(a.securityHeaders(logRequests(a.apiGuard(mux))))
}

// landingHandler serves the static website. Directories are served only
// through their index.html (no listings); assets may be cached for a day;
// unknown paths get the site's own 404.html with a 404 status.
func landingHandler(dir string) http.Handler {
	root := indexOnlyFS{http.Dir(dir)}
	fs := http.FileServer(root)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/assets/") {
			w.Header().Set("Cache-Control", "public, max-age=86400")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		if f, err := root.Open(path.Clean("/" + r.URL.Path)); err != nil {
			serveLanding404(w, dir)
			return
		} else {
			f.Close()
		}
		if compressible(r.URL.Path) && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			r.Header.Del("Range") // byte ranges of the uncompressed file would be wrong
			gz, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
			defer gz.Close()
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Add("Vary", "Accept-Encoding")
			w = gzipResponseWriter{ResponseWriter: w, gz: gz}
		}
		fs.ServeHTTP(w, r)
	})
}

func serveLanding404(w http.ResponseWriter, dir string) {
	page, err := os.ReadFile(filepath.Join(dir, "404.html")) // #nosec G304 -- dir is the configured LANDING_DIR, not request input
	if err != nil {
		http.Error(w, "404 page not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write(page)
}

// compressible reports whether a landing file is text worth gzipping
// (images and fonts are already compressed).
func compressible(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case "", ".html", ".css", ".js", ".svg", ".xml", ".txt", ".json", ".webmanifest", ".ico":
		return true
	}
	return false
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz *gzip.Writer
}

func (g gzipResponseWriter) WriteHeader(code int) {
	g.Header().Del("Content-Length")
	g.ResponseWriter.WriteHeader(code)
}

func (g gzipResponseWriter) Write(b []byte) (int, error) {
	g.Header().Del("Content-Length")
	return g.gz.Write(b)
}

// indexOnlyFS refuses to open directories that have no index.html, so the
// file server never renders a directory listing.
type indexOnlyFS struct{ fs http.FileSystem }

func (f indexOnlyFS) Open(name string) (http.File, error) {
	file, err := f.fs.Open(name)
	if err != nil {
		return nil, err
	}
	if st, err := file.Stat(); err == nil && st.IsDir() {
		idx, err := f.fs.Open(strings.TrimSuffix(name, "/") + "/index.html")
		if err != nil {
			file.Close()
			return nil, os.ErrNotExist
		}
		idx.Close()
	}
	return file, nil
}

// spaHandler serves static files and falls back to index.html for client routes.
func spaHandler(dir string) http.HandlerFunc {
	fs := http.FileServer(http.Dir(dir))
	index := filepath.Join(dir, "index.html")
	return func(w http.ResponseWriter, r *http.Request) {
		// Unknown API paths (or wrong methods on known ones) must not fall
		// through to the SPA with a 200.
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		// The image build references every asset with ?v=<content hash>
		// (scripts/web-version.sh): such URLs change with the content, so they
		// are cached for a year. Everything else (the page itself, unstamped
		// files during development) is cached for a minute.
		// The stamp counts only on a file that exists, and only when it is
		// that file's hash: the page served in place of an unknown path, or
		// a file under a made-up stamp, must not be kept for a year by
		// whatever cache stands in front.
		w.Header().Set("Cache-Control", "public, max-age=60")
		if r.URL.Path != "/" {
			p := filepath.Join(dir, filepath.Clean(r.URL.Path))
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				if v := r.URL.Query().Get("v"); v != "" && p != index && v == stamps.of(p, st) {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				fs.ServeHTTP(w, r)
				return
			}
		}
		// /.well-known/ holds files other programs look for (security.txt
		// and the like): one that is not there is missing, not the page.
		if strings.HasPrefix(r.URL.Path, "/.well-known/") {
			http.Error(w, "404 page not found", http.StatusNotFound)
			return
		}
		http.ServeFile(w, r, index)
	}
}

// stamps remembers the content stamp of the application's files: the first
// ten hex digits of a file's SHA-256, as scripts/web-version.sh writes them
// into the references of the image.
var stamps = &stampCache{m: map[string]stampEntry{}}

type stampCache struct {
	mu sync.Mutex
	m  map[string]stampEntry
}

type stampEntry struct {
	mod   time.Time
	size  int64
	stamp string
}

func (c *stampCache) of(p string, st os.FileInfo) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[p]; ok && e.mod.Equal(st.ModTime()) && e.size == st.Size() {
		return e.stamp
	}
	f, err := os.Open(p) // #nosec G304 -- p is a file under the web directory that exists (checked by the caller)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	e := stampEntry{mod: st.ModTime(), size: st.Size(), stamp: hex.EncodeToString(h.Sum(nil))[:10]}
	if len(c.m) < 4096 {
		c.m[p] = e
	}
	return e.stamp
}

func logRequests(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// health checks arrive every few seconds and are not worth a line each;
		// the query string is left out, it is where a value not meant for a
		// log would be
		if strings.HasPrefix(r.URL.Path, "/api") && r.URL.Path != "/api/health" {
			log.Printf("%s %s", r.Method, logSafe(r.URL.Path))
		}
		h.ServeHTTP(w, r)
	})
}

// logSafe makes a value from a request fit for one line of the log: control
// characters (a line break above all) are replaced, and it is cut to a
// sensible length.
func logSafe(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return '?'
		}
		return r
	}, s)
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}
