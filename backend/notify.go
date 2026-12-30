package main

// Notification channels: where alerts are delivered (Telegram, Slack,
// Microsoft Teams, email over SMTP with password or OAuth 2.0, Zabbix). A
// channel's settings and secrets are sealed at rest (only its name and kind
// are stored in clear) and the secrets are never returned by the API.
// Webhook-style targets must be HTTPS on public addresses (checked on every
// connection, so DNS rebinding cannot reach internal services); the operator
// can allow private addresses for an instance whose organizations are all
// trusted (NOTIFY_PRIVATE_TARGETS).

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var channelKinds = map[string]bool{"telegram": true, "slack": true, "teams": true, "email": true, "zabbix": true}

// channelConfig is the part of a channel the API shows to the organization
// (stored sealed, together with the secrets).
type channelConfig struct {
	ChatID string `json:"chat_id,omitempty"` // telegram

	Host          string   `json:"host,omitempty"` // email
	Port          int      `json:"port,omitempty"`
	Security      string   `json:"security,omitempty"` // starttls | tls | none
	From          string   `json:"from,omitempty"`
	To            []string `json:"to,omitempty"`
	Auth          string   `json:"auth,omitempty"` // none | password | oauth2
	Username      string   `json:"username,omitempty"`
	OAuthProvider string   `json:"oauth_provider,omitempty"` // microsoft | custom
	TenantID      string   `json:"tenant_id,omitempty"`
	ClientID      string   `json:"client_id,omitempty"`
	TokenURL      string   `json:"token_url,omitempty"`
	Scope         string   `json:"scope,omitempty"`

	ZabbixURL  string `json:"zabbix_url,omitempty"`  // zabbix: the API endpoint
	ZabbixHost string `json:"zabbix_host,omitempty"` // technical name of the host that has the item
}

// channelSecrets is never returned by the API.
type channelSecrets struct {
	BotToken     string `json:"bot_token,omitempty"`
	WebhookURL   string `json:"webhook_url,omitempty"`
	Password     string `json:"password,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"`
	APIToken     string `json:"api_token,omitempty"`
}

type channel struct {
	ID      int64
	OrgID   int64
	Name    string
	Kind    string
	Enabled bool
	Config  channelConfig
	Secrets channelSecrets
}

var (
	telegramTokenRe = regexp.MustCompile(`^\d{3,15}:[A-Za-z0-9_-]{20,100}$`)
	telegramChatRe  = regexp.MustCompile(`^(-?\d{1,20}|@[A-Za-z0-9_]{4,64})$`)
	hostnameRe      = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
	tenantRe        = regexp.MustCompile(`^[A-Za-z0-9.-]{1,100}$`)
)

// validateChannel checks a channel, merging secrets left empty from prev
// (an update that does not resend a secret keeps the stored one).
func (a *App) validateChannel(c *channel, prev *channelSecrets) error {
	c.Name = cleanLabel(c.Name)
	if c.Name == "" || len(c.Name) > 100 {
		return errors.New("name is required (max 100 characters)")
	}
	if !channelKinds[c.Kind] {
		return errors.New("kind must be telegram, slack, teams, email or zabbix")
	}
	keep := func(cur *string, old string) {
		if strings.TrimSpace(*cur) == "" {
			*cur = old
		}
		*cur = strings.TrimSpace(*cur)
	}
	if prev == nil {
		prev = &channelSecrets{}
	}
	keep(&c.Secrets.BotToken, prev.BotToken)
	keep(&c.Secrets.WebhookURL, prev.WebhookURL)
	keep(&c.Secrets.Password, prev.Password)
	keep(&c.Secrets.ClientSecret, prev.ClientSecret)
	keep(&c.Secrets.APIToken, prev.APIToken)
	cfg := &c.Config
	switch c.Kind {
	case "zabbix":
		api, err := zabbixAPIURL(cfg.ZabbixURL)
		if err == nil {
			err = a.checkPublicURL(api)
		}
		if err != nil {
			return fmt.Errorf("Zabbix URL: %w", err)
		}
		host := strings.TrimSpace(cfg.ZabbixHost)
		if !zabbixHostRe.MatchString(host) {
			return errors.New("host must be the technical name of the host in Zabbix (letters, digits, spaces, dots, dashes and underscores)")
		}
		if !zabbixTokenRe.MatchString(c.Secrets.APIToken) {
			return errors.New("API token is required (created in Zabbix under Users, API tokens)")
		}
		*c = channel{ID: c.ID, OrgID: c.OrgID, Name: c.Name, Kind: c.Kind, Enabled: c.Enabled,
			Config: channelConfig{ZabbixURL: api, ZabbixHost: host}, Secrets: channelSecrets{APIToken: c.Secrets.APIToken}}
	case "telegram":
		cfg.ChatID = strings.TrimSpace(cfg.ChatID)
		if !telegramTokenRe.MatchString(c.Secrets.BotToken) {
			return errors.New("bot token looks invalid (expected 123456789:ABC...)")
		}
		if !telegramChatRe.MatchString(cfg.ChatID) {
			return errors.New("chat id must be numeric (e.g. -1001234567890) or @channelname")
		}
		*c = channel{ID: c.ID, OrgID: c.OrgID, Name: c.Name, Kind: c.Kind, Enabled: c.Enabled,
			Config: channelConfig{ChatID: cfg.ChatID}, Secrets: channelSecrets{BotToken: c.Secrets.BotToken}}
	case "slack", "teams":
		if err := a.checkPublicURL(c.Secrets.WebhookURL); err != nil {
			return fmt.Errorf("webhook URL: %w", err)
		}
		*c = channel{ID: c.ID, OrgID: c.OrgID, Name: c.Name, Kind: c.Kind, Enabled: c.Enabled,
			Secrets: channelSecrets{WebhookURL: c.Secrets.WebhookURL}}
	case "email":
		cfg.Host = strings.TrimSpace(cfg.Host)
		if !hostnameRe.MatchString(cfg.Host) {
			return errors.New("SMTP host is required")
		}
		if err := a.checkPublicHost(cfg.Host); err != nil {
			return fmt.Errorf("SMTP host: %w", err)
		}
		if cfg.Port == 0 {
			cfg.Port = 587
		}
		if cfg.Port < 1 || cfg.Port > 65535 {
			return errors.New("SMTP port must be 1-65535")
		}
		if cfg.Security == "" {
			cfg.Security = "starttls"
		}
		if cfg.Security != "starttls" && cfg.Security != "tls" && cfg.Security != "none" {
			return errors.New("security must be starttls, tls or none")
		}
		if _, err := mail.ParseAddress(cfg.From); err != nil {
			return errors.New("from must be a valid email address")
		}
		var to []string
		for _, t := range cfg.To {
			if t = strings.TrimSpace(t); t == "" {
				continue
			}
			if _, err := mail.ParseAddress(t); err != nil || strings.ContainsAny(t, "\r\n") {
				return fmt.Errorf("invalid recipient %q", t)
			}
			to = append(to, t)
		}
		if len(to) == 0 || len(to) > 20 {
			return errors.New("1 to 20 recipients are required")
		}
		cfg.To = to
		cfg.Username = strings.TrimSpace(cfg.Username)
		switch cfg.Auth {
		case "", "none":
			cfg.Auth = "none"
			cfg.Username, c.Secrets.Password, c.Secrets.ClientSecret = "", "", ""
		case "password":
			if cfg.Username == "" || c.Secrets.Password == "" {
				return errors.New("username and password are required")
			}
			if cfg.Security == "none" {
				return errors.New("password authentication requires TLS or STARTTLS")
			}
			c.Secrets.ClientSecret = ""
		case "oauth2":
			if cfg.Username == "" || cfg.ClientID == "" || c.Secrets.ClientSecret == "" {
				return errors.New("username (mailbox), client id and client secret are required")
			}
			if cfg.Security == "none" {
				return errors.New("OAuth 2.0 requires TLS or STARTTLS")
			}
			switch cfg.OAuthProvider {
			case "", "microsoft":
				cfg.OAuthProvider = "microsoft"
				if !tenantRe.MatchString(cfg.TenantID) {
					return errors.New("tenant id is required for Microsoft 365")
				}
				cfg.TokenURL = "https://login.microsoftonline.com/" + cfg.TenantID + "/oauth2/v2.0/token"
				if cfg.Scope == "" {
					cfg.Scope = "https://outlook.office365.com/.default"
				}
			case "custom":
				if err := a.checkPublicURL(cfg.TokenURL); err != nil {
					return fmt.Errorf("token URL: %w", err)
				}
			default:
				return errors.New("oauth provider must be microsoft or custom")
			}
			c.Secrets.Password = ""
		default:
			return errors.New("auth must be none, password or oauth2")
		}
		if cfg.Auth != "oauth2" {
			cfg.OAuthProvider, cfg.TenantID, cfg.ClientID, cfg.TokenURL, cfg.Scope = "", "", "", "", ""
		}
		if a.mailNeedsAuth(*cfg) {
			return errMailNeedsAuth
		}
		cfg.ChatID, cfg.ZabbixURL, cfg.ZabbixHost = "", "", ""
		c.Secrets.BotToken, c.Secrets.WebhookURL, c.Secrets.APIToken = "", "", ""
	}
	return nil
}

// ----- outbound HTTP with SSRF protection -----

// checkPublicURL accepts https URLs whose host resolves only to public
// addresses (connections are checked again when dialing). With
// NOTIFY_PRIVATE_TARGETS the address may be private; https stays required.
func (a *App) checkPublicURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return errors.New("not a valid URL")
	}
	if u.Scheme != "https" && !(a.allowPrivateTargets && u.Scheme == "http") {
		return errors.New("must use https")
	}
	if u.User != nil {
		return errors.New("must not contain credentials")
	}
	if a.allowPrivateTargets || a.privateTargets {
		return nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(context.Background(), u.Hostname())
	if err != nil || len(ips) == 0 {
		return errors.New("host does not resolve")
	}
	for _, ip := range ips {
		if !isPublicIP(ip.IP) {
			return errors.New("host resolves to a private or reserved address")
		}
	}
	return nil
}

// checkPublicHost refuses a mail server whose name or address is private.
// A name that does not resolve right now is accepted: the connection is
// checked again when it is made.
func (a *App) checkPublicHost(host string) error {
	if a.allowPrivateTargets || a.privateTargets {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if !isPublicIP(ip) {
			return errors.New("is a private or reserved address")
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, _ := net.DefaultResolver.LookupIPAddr(ctx, host)
	for _, ip := range ips {
		if !isPublicIP(ip.IP) {
			return errors.New("resolves to a private or reserved address")
		}
	}
	return nil
}

func isPublicIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return false
	}
	// Shared and reserved ranges, and the ranges that carry an IPv4 address
	// inside an IPv6 one (NAT64, 6to4, Teredo).
	for _, c := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4",
		"64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32"} {
		if _, n, _ := net.ParseCIDR(c); n.Contains(ip) {
			return false
		}
	}
	return true
}

var errPrivateTarget = errors.New("refusing to connect to a private address")

// dialer makes the outbound connections of notification channels
// (webhooks, the Zabbix API, OAuth token endpoints, SMTP). Unless private
// targets are allowed, an address that is not public is refused before the
// connection is attempted, whatever the name resolved to at that moment.
func (a *App) dialer(timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	if a.allowPrivateTargets || a.privateTargets {
		return d
	}
	d.Control = func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil || !isPublicIP(net.ParseIP(host)) {
			return errPrivateTarget
		}
		return nil
	}
	return d
}

func (a *App) httpClient() *http.Client {
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           a.dialer(8 * time.Second).DialContext,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		// One request per client: nothing is kept open afterwards.
		DisableKeepAlives: true,
	}
	return &http.Client{Transport: tr, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirects are not followed") }}
}

// postJSON posts body to target. Its errors are shown to the people who
// manage the channel, so they are fixed texts and the status code: what
// answered at an address somebody typed in is not passed on. echo adds the
// first line of a refusal; it is for the services whose address is known
// (Telegram, Slack), where that line says what is wrong with the channel.
func (a *App) postJSON(ctx context.Context, target string, body any, echo bool) error {
	j, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, "POST", target, bytes.NewReader(j))
	if err != nil {
		return errors.New("not a valid address")
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := a.httpClient().Do(req)
	if err != nil {
		return httpError(err)
	}
	defer res.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(res.Body, 512))
	if res.StatusCode >= 300 {
		if echo {
			if line := strings.ToValidUTF8(firstLine(strings.TrimSpace(string(msg))), ""); line != "" {
				return fmt.Errorf("HTTP %d: %s", res.StatusCode, clip(line, 200))
			}
		}
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	return nil
}

// httpError names what went wrong with an outbound request without the
// details of the connection (addresses, ports, the target of a redirect).
func httpError(err error) error {
	var cert *tls.CertificateVerificationError
	var nerr net.Error
	switch {
	case errors.Is(err, errPrivateTarget):
		return errPrivateTarget
	case errors.As(err, &cert):
		return errors.New("TLS certificate not accepted")
	case strings.Contains(err.Error(), "redirects are not followed"):
		return errors.New("the address answered with a redirect, which is not followed")
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &nerr) && nerr.Timeout()):
		return errors.New("no answer in time")
	case errors.Is(err, context.Canceled):
		return errors.New("cancelled")
	}
	return errors.New("could not connect")
}

// ----- messages and delivery -----

// alertMessage is one notification, rendered per channel.
type alertMessage struct {
	Event   string // firing | resolved | reminder | flapping | flapping_end | test
	Title   string // one line, plain text
	Lines   []string
	Link    string
	Firing  bool // colour hint
	Neutral bool
	Alert   *alertData // the alert behind the message; nil for a test
}

// alertData is the alert itself, for channels that take it as data.
type alertData struct {
	RuleID, HostID                   int64
	Rule, Host, Address, Org, Metric string
	Value, Threshold                 float64
	Route                            string // where the route to the host ends, when it was traced
}

func (m alertMessage) text() string {
	s := m.Title + "\n" + strings.Join(m.Lines, "\n")
	if m.Link != "" {
		s += "\n" + m.Link
	}
	return s
}

func (a *App) deliver(ctx context.Context, c *channel, m alertMessage) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	switch c.Kind {
	case "telegram":
		var b strings.Builder
		b.WriteString("<b>" + html.EscapeString(m.Title) + "</b>")
		for _, l := range m.Lines {
			b.WriteString("\n" + html.EscapeString(l))
		}
		if m.Link != "" {
			b.WriteString("\n" + html.EscapeString(m.Link))
		}
		target := a.telegramAPI + "/bot" + c.Secrets.BotToken + "/sendMessage"
		err := a.postJSON(ctx, target, map[string]any{
			"chat_id": c.Config.ChatID, "text": b.String(), "parse_mode": "HTML", "disable_web_page_preview": true,
		}, true)
		if err != nil {
			return errors.New(strings.ReplaceAll(err.Error(), c.Secrets.BotToken, "<token>"))
		}
		return nil
	case "slack":
		text := "*" + slackEscape(m.Title) + "*"
		for _, l := range m.Lines {
			text += "\n" + slackEscape(l)
		}
		if m.Link != "" {
			text += "\n<" + m.Link + "|Open in Driftband>"
		}
		u, _ := url.Parse(c.Secrets.WebhookURL)
		return a.postJSON(ctx, c.Secrets.WebhookURL, map[string]any{"text": text}, u != nil && u.Hostname() == "hooks.slack.com")
	case "teams":
		return a.postJSON(ctx, c.Secrets.WebhookURL, teamsCard(m), false)
	case "email":
		return a.sendMail(ctx, c, m)
	case "zabbix":
		return a.pushZabbix(ctx, c, m)
	}
	return fmt.Errorf("unknown channel kind %q", c.Kind)
}

func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// teamsCard is an Adaptive Card message, the payload Microsoft Teams
// "Workflows" webhooks (Post to a channel when a webhook request is received)
// expect.
func teamsCard(m alertMessage) map[string]any {
	color := "Good"
	if m.Firing {
		color = "Attention"
	} else if m.Neutral {
		color = "Warning"
	}
	body := []any{map[string]any{"type": "TextBlock", "text": teamsEscape(m.Title), "weight": "Bolder", "size": "Medium", "color": color, "wrap": true}}
	for _, l := range m.Lines {
		body = append(body, map[string]any{"type": "TextBlock", "text": teamsEscape(l), "wrap": true, "spacing": "Small"})
	}
	card := map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body}
	if m.Link != "" {
		card["actions"] = []any{map[string]any{"type": "Action.OpenUrl", "title": "Open in Driftband", "url": m.Link}}
	}
	return map[string]any{"type": "message", "attachments": []any{map[string]any{
		"contentType": "application/vnd.microsoft.card.adaptive", "content": card}}}
}

// teamsEscape keeps the text of a card text: a TextBlock reads a subset of
// Markdown, and names and notes written by people must not turn into links
// or formatting.
var teamsEscaper = strings.NewReplacer(`\`, `\\`, "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "(", `\(`, ")", `\)`, "#", `\#`, "`", "\\`")

func teamsEscape(s string) string { return teamsEscaper.Replace(s) }

// ----- email -----

// smtpReadLimit is how much a mail server may send during one delivery,
// TLS handshake included. A session is a few short replies; a server that
// keeps sending is cut off instead of being read into memory.
const smtpReadLimit = 256 << 10

var errSMTPTooMuch = errors.New("the mail server sent more than a mail server would")

// cappedConn fails reads once more than left bytes have arrived.
type cappedConn struct {
	net.Conn
	left int64
}

func (c *cappedConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errSMTPTooMuch
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Read(p)
	c.left -= int64(n)
	return n, err
}

// errMailNeedsAuth: see validateChannel.
var errMailNeedsAuth = errors.New("a mail server on the internet must be signed in to (password or OAuth 2.0) on port 465 or 587")

// mailNeedsAuth reports an email channel that would hand messages to a
// public mail server without signing in. Delivery without signing in is
// for a relay on the operator's own network (NOTIFY_PRIVATE_TARGETS).
func (a *App) mailNeedsAuth(cfg channelConfig) bool {
	if a.allowPrivateTargets || a.privateTargets {
		return false
	}
	return cfg.Auth == "none" || cfg.Auth == "" || (cfg.Port != 465 && cfg.Port != 587)
}

// sendMail delivers one message. Its errors are shown to the people who
// manage the channel, so they carry the mail server's own replies and
// otherwise fixed texts: never bytes of whatever else answered on that port.
func (a *App) sendMail(ctx context.Context, c *channel, m alertMessage) error {
	cfg := c.Config
	if a.mailNeedsAuth(cfg) {
		return errMailNeedsAuth
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	deadline, _ := ctx.Deadline()
	raw, err := a.dialer(10*time.Second).DialContext(ctx, "tcp", addr)
	if err != nil {
		if errors.Is(err, errPrivateTarget) {
			return errPrivateTarget
		}
		return errors.New("could not connect to the mail server")
	}
	_ = raw.SetDeadline(deadline)
	var conn net.Conn = &cappedConn{Conn: raw, left: smtpReadLimit}
	tlsCfg := &tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12}
	if cfg.Security == "tls" {
		tc := tls.Client(conn, tlsCfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return tlsError(err)
		}
		conn = tc
	}
	cl, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		conn.Close()
		return errors.New("the server did not answer as a mail server")
	}
	defer cl.Close()
	if err := cl.Hello("driftband"); err != nil {
		return smtpError("greeting", err)
	}
	if cfg.Security == "starttls" {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return errors.New("server does not offer STARTTLS")
		}
		if err := cl.StartTLS(tlsCfg); err != nil {
			var reply *textproto.Error
			if errors.As(err, &reply) {
				return smtpError("STARTTLS", err)
			}
			return tlsError(err)
		}
	}
	switch cfg.Auth {
	case "password":
		if err := cl.Auth(loginOrPlainAuth{user: cfg.Username, pass: c.Secrets.Password}); err != nil {
			return smtpError("authentication", err)
		}
	case "oauth2":
		tok, err := a.oauthToken(ctx, cfg, c.Secrets.ClientSecret)
		if err != nil {
			return fmt.Errorf("oauth2 token: %w", err)
		}
		if err := cl.Auth(xoauth2{user: cfg.Username, token: tok}); err != nil {
			return smtpError("authentication", err)
		}
	}
	from, _ := mail.ParseAddress(cfg.From)
	if err := cl.Mail(from.Address); err != nil {
		return smtpError("sender", err)
	}
	for _, t := range cfg.To {
		addr, _ := mail.ParseAddress(t)
		if err := cl.Rcpt(addr.Address); err != nil {
			return smtpError("recipient", err)
		}
	}
	w, err := cl.Data()
	if err != nil {
		return smtpError("message", err)
	}
	var msg bytes.Buffer
	subject := strings.NewReplacer("\r", " ", "\n", " ").Replace(m.Title)
	fmt.Fprintf(&msg, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\nAuto-Submitted: auto-generated\r\n\r\n",
		from.String(), strings.Join(cfg.To, ", "), mime(subject), time.Now().Format(time.RFC1123Z))
	msg.WriteString(strings.ReplaceAll(m.text(), "\n", "\r\n") + "\r\n") // the DATA writer dot-stuffs
	if _, err := w.Write(msg.Bytes()); err != nil {
		return smtpError("message", err)
	}
	if err := w.Close(); err != nil {
		return smtpError("message", err)
	}
	if err := cl.Quit(); err != nil {
		return smtpError("closing", err)
	}
	return nil
}

// smtpError keeps the reply of the mail server (a relay that refuses the
// sender, a rejected sign-in) and names only the step for anything else.
func smtpError(step string, err error) error {
	var reply *textproto.Error
	if errors.As(err, &reply) {
		return fmt.Errorf("%s: %d %s", step, reply.Code, firstLine(reply.Msg))
	}
	return errors.New(step + " failed")
}

// tlsError tells a certificate that was not accepted from any other
// failure of the handshake.
func tlsError(err error) error {
	var cert *tls.CertificateVerificationError
	if errors.As(err, &cert) {
		return fmt.Errorf("TLS certificate not accepted: %v", cert.Err)
	}
	return errors.New("TLS handshake failed")
}

// mime encodes a header value as RFC 2047 when it is not plain ASCII.
func mime(s string) string {
	for _, r := range s {
		if r > 126 {
			return "=?utf-8?B?" + b64(s) + "?="
		}
	}
	return s
}

// loginOrPlainAuth uses PLAIN, falling back to LOGIN for servers (like some
// Exchange setups) that only offer it. Only used over TLS.
type loginOrPlainAuth struct{ user, pass string }

func (a loginOrPlainAuth) Start(si *smtp.ServerInfo) (string, []byte, error) {
	for _, m := range si.Auth {
		if m == "PLAIN" {
			return "PLAIN", []byte("\x00" + a.user + "\x00" + a.pass), nil
		}
	}
	return "LOGIN", nil, nil
}

func (a loginOrPlainAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimSpace(string(fromServer))) {
	case "username:":
		return []byte(a.user), nil
	case "password:":
		return []byte(a.pass), nil
	}
	return nil, fmt.Errorf("unexpected server challenge")
}

// xoauth2 is the SASL XOAUTH2 mechanism used by Microsoft 365 and Gmail.
type xoauth2 struct{ user, token string }

func (a xoauth2) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "XOAUTH2", []byte("user=" + a.user + "\x01auth=Bearer " + a.token + "\x01\x01"), nil
}

func (a xoauth2) Next(fromServer []byte, more bool) ([]byte, error) {
	if more {
		return []byte{}, nil // server sent an error challenge; finish to get the failure
	}
	return nil, nil
}

// oauthToken runs the OAuth 2.0 client-credentials grant.
func (a *App) oauthToken(ctx context.Context, cfg channelConfig, secret string) (string, error) {
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {cfg.ClientID}, "client_secret": {secret}, "scope": {cfg.Scope}}
	req, err := http.NewRequestWithContext(ctx, "POST", cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := a.httpClient().Do(req)
	if err != nil {
		return "", httpError(err)
	}
	defer res.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&out)
	if res.StatusCode != 200 || out.AccessToken == "" {
		if out.Error != "" {
			return "", fmt.Errorf("%s: %s", out.Error, firstLine(out.Description))
		}
		return "", fmt.Errorf("HTTP %d", res.StatusCode)
	}
	return out.AccessToken, nil
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

// ----- storage -----

// channelPayload is everything about a channel that is stored sealed: the
// settings (addresses, account names, recipients) and the secrets.
type channelPayload struct {
	Config  channelConfig  `json:"config"`
	Secrets channelSecrets `json:"secrets"`
}

// channelContext binds a sealed channel to its organization.
func channelContext(orgID int64) string {
	return "notify_channel:org:" + strconv.FormatInt(orgID, 10)
}

func (a *App) loadChannel(ctx context.Context, orgID, id int64) (*channel, error) {
	var c channel
	var cfg, sealed []byte
	var ver int
	err := a.db.QueryRow(ctx, `SELECT id, org_id, name, kind, enabled, config, secret, enc_version FROM notify_channels WHERE id = $1 AND org_id = $2`, id, orgID).
		Scan(&c.ID, &c.OrgID, &c.Name, &c.Kind, &c.Enabled, &cfg, &sealed, &ver)
	if err != nil {
		return nil, err
	}
	if err := a.openChannel(&c, cfg, sealed, ver); err != nil {
		return nil, err
	}
	return &c, nil
}

// openChannel fills c.Config and c.Secrets from the stored row. Version 2
// rows hold both sealed in secret; older rows have the settings in clear in
// config and only the secrets sealed (see migrateChannelSecrets).
func (a *App) openChannel(c *channel, cfg, sealed []byte, ver int) error {
	errKey := errors.New("cannot decrypt the channel (was SECRET_KEY changed?)")
	if ver >= 2 {
		plain, err := a.sealer.openFor(channelContext(c.OrgID), sealed)
		if err != nil {
			return errKey
		}
		var p channelPayload
		if err := json.Unmarshal(plain, &p); err != nil {
			return errKey
		}
		c.Config, c.Secrets = p.Config, p.Secrets
		return nil
	}
	_ = json.Unmarshal(cfg, &c.Config)
	if len(sealed) > 0 {
		plain, err := a.sealer.open(sealed)
		if err != nil {
			return errKey
		}
		_ = json.Unmarshal(plain, &c.Secrets)
	}
	return nil
}

// sealChannel encrypts a channel's settings and secrets for storage.
func (a *App) sealChannel(c *channel) ([]byte, error) {
	j, _ := json.Marshal(channelPayload{Config: c.Config, Secrets: c.Secrets}) // #nosec G117 -- sealed with AES-256-GCM on the next line, never stored or returned in clear
	return a.sealer.sealFor(channelContext(c.OrgID), j)
}

// migrateChannelSecrets brings channels stored in an earlier format
// (enc_version below 2) to the current one. A row that cannot be opened
// (SECRET_KEY changed) is left as it is and reported.
func (a *App) migrateChannelSecrets(ctx context.Context) {
	rows, err := a.db.Query(ctx, `SELECT id, org_id, config, secret, enc_version FROM notify_channels WHERE enc_version < 2`)
	if err != nil {
		log.Printf("secrets: cannot list channels to re-seal: %v", err)
		return
	}
	type old struct {
		c           channel
		cfg, sealed []byte
		ver         int
	}
	var todo []old
	for rows.Next() {
		var o old
		if rows.Scan(&o.c.ID, &o.c.OrgID, &o.cfg, &o.sealed, &o.ver) == nil {
			todo = append(todo, o)
		}
	}
	rows.Close()
	done := 0
	for _, o := range todo {
		if err := a.openChannel(&o.c, o.cfg, o.sealed, o.ver); err != nil {
			log.Printf("secrets: channel %d left as it is: %v", o.c.ID, err)
			continue
		}
		sealed, err := a.sealChannel(&o.c)
		if err != nil {
			continue
		}
		if _, err := a.db.Exec(ctx, `UPDATE notify_channels SET config = '{}', secret = $1, enc_version = 2 WHERE id = $2 AND enc_version < 2`,
			sealed, o.c.ID); err == nil {
			done++
		}
	}
	if done > 0 {
		log.Printf("secrets: re-sealed %d notification channel(s) with salted encryption", done)
	}
}

// channelView is what the API returns: config plus which secrets are set.
func channelView(c *channel) map[string]any {
	set := map[string]bool{}
	if c.Secrets.BotToken != "" {
		set["bot_token"] = true
	}
	if c.Secrets.WebhookURL != "" {
		set["webhook_url"] = true
	}
	if c.Secrets.Password != "" {
		set["password"] = true
	}
	if c.Secrets.ClientSecret != "" {
		set["client_secret"] = true
	}
	if c.Secrets.APIToken != "" {
		set["api_token"] = true
	}
	return map[string]any{"id": c.ID, "name": c.Name, "kind": c.Kind, "enabled": c.Enabled, "config": c.Config, "secrets_set": set}
}

// ----- handlers -----

type channelInput struct {
	Name    string         `json:"name"`
	Kind    string         `json:"kind"`
	Enabled *bool          `json:"enabled"`
	Config  channelConfig  `json:"config"`
	Secrets channelSecrets `json:"secrets"`
}

func (a *App) requireAdmin(w http.ResponseWriter, r *http.Request, action string) bool {
	if u := userFrom(r); !canManage(u.Role) {
		a.deny(w, r, action, "only owners and admins can manage notifications")
		return false
	}
	return true
}

func (a *App) handleListChannels(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	rows, err := a.db.Query(r.Context(), `SELECT id FROM notify_channels WHERE org_id = $1 ORDER BY name, id`, u.OrgID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	out := []map[string]any{}
	for _, id := range ids {
		if c, err := a.loadChannel(r.Context(), u.OrgID, id); err == nil {
			out = append(out, channelView(c))
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *App) handleCreateChannel(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(w, r, "notify.channel_create") {
		return
	}
	u := userFrom(r)
	var in channelInput
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	if !a.channelSaveAllowed(w, r) {
		return
	}
	// counted and added one at a time per organization, so that requests
	// arriving together cannot each fit under the ceiling
	leave, err := a.creates.enter(r.Context(), u.OrgID)
	if err != nil {
		return
	}
	defer leave()
	if !a.underQuota(w, r, "notify_channels", maxChannelsPerOrg, "notification channels") {
		return
	}
	c := &channel{OrgID: u.OrgID, Name: in.Name, Kind: in.Kind, Enabled: in.Enabled == nil || *in.Enabled, Config: in.Config, Secrets: in.Secrets}
	if err := a.validateChannel(c, nil); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	sealed, err := a.sealChannel(c)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "encrypt failed")
		return
	}
	ctx := r.Context()
	if err := a.db.QueryRow(ctx, `INSERT INTO notify_channels (org_id, name, kind, secret, enc_version, enabled) VALUES ($1,$2,$3,$4,2,$5) RETURNING id`,
		u.OrgID, c.Name, c.Kind, sealed, c.Enabled).Scan(&c.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, "insert failed")
		return
	}
	a.audit(ctx, u, clientIP(r), "notify.channel_create", c.Kind+" "+c.Name)
	writeJSON(w, http.StatusOK, channelView(c))
}

func (a *App) handleUpdateChannel(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(w, r, "notify.channel_update") {
		return
	}
	u := userFrom(r)
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	var in channelInput
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	ctx := r.Context()
	prev, err := a.loadChannel(ctx, u.OrgID, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "channel not found")
		return
	}
	enabled := prev.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	c := &channel{ID: id, OrgID: u.OrgID, Name: in.Name, Kind: prev.Kind, Enabled: enabled, Config: in.Config, Secrets: in.Secrets}
	if in.Kind != "" && in.Kind != prev.Kind {
		writeErr(w, http.StatusBadRequest, "the kind of a channel cannot be changed")
		return
	}
	if !a.channelSaveAllowed(w, r) {
		return
	}
	given := in.Secrets
	if err := a.validateChannel(c, &prev.Secrets); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// A stored secret stays with the place it was entered for: when the
	// server it is sent to changes, it has to be typed again.
	if what := secretNeededAgain(prev, c, given); what != "" {
		writeErr(w, http.StatusBadRequest, "enter the "+what+" again: the server it is sent to has changed")
		return
	}
	sealed, err := a.sealChannel(c)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "encrypt failed")
		return
	}
	if _, err := a.db.Exec(ctx, `UPDATE notify_channels SET name=$1, config='{}', secret=$2, enc_version=2, enabled=$3 WHERE id=$4 AND org_id=$5`,
		c.Name, sealed, c.Enabled, id, u.OrgID); err != nil {
		writeErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	a.audit(ctx, u, clientIP(r), "notify.channel_update", c.Kind+" "+c.Name+map[bool]string{true: "", false: " (disabled)"}[c.Enabled])
	writeJSON(w, http.StatusOK, channelView(c))
}

// secretNeededAgain names the stored secret an update would send to another
// server than the one it was saved for, or "" when there is none.
func secretNeededAgain(prev, next *channel, given channelSecrets) string {
	blank := func(s string) bool { return strings.TrimSpace(s) == "" }
	switch next.Kind {
	case "email":
		moved := !strings.EqualFold(prev.Config.Host, next.Config.Host) || prev.Config.Port != next.Config.Port
		if next.Config.Auth == "password" && prev.Config.Auth == "password" && moved && blank(given.Password) {
			return "password"
		}
		if next.Config.Auth == "oauth2" && prev.Config.Auth == "oauth2" && blank(given.ClientSecret) &&
			(prev.Config.TokenURL != next.Config.TokenURL || moved) {
			return "client secret"
		}
	case "zabbix":
		if prev.Config.ZabbixURL != next.Config.ZabbixURL && blank(given.APIToken) {
			return "API token"
		}
	}
	return ""
}

// What one organization can hold. The numbers are far above what a team
// uses; they are there because each of these is stored, listed or evaluated
// on behalf of whoever created it.
const (
	maxChannelsPerOrg = 100
	maxRulesPerOrg    = 500
	maxFoldersPerOrg  = 2000
	maxProfilesPerOrg = 100
)

// quotaTables are the tables underQuota may count.
var quotaTables = map[string]bool{"notify_channels": true, "alert_rules": true, "probe_profiles": true}

// underQuota writes a 409 when the organization already has limit rows in
// table. Callers hold the organization's create gate, so requests
// arriving together are counted one after another.
func (a *App) underQuota(w http.ResponseWriter, r *http.Request, table string, limit int, what string) bool {
	if !quotaTables[table] {
		panic("underQuota: " + table)
	}
	var n int
	if err := a.db.QueryRow(r.Context(), `SELECT count(*) FROM `+table+` WHERE org_id = $1`, userFrom(r).OrgID).Scan(&n); err != nil {
		writeErr(w, http.StatusInternalServerError, "query failed")
		return false
	}
	if n >= limit {
		writeErr(w, http.StatusConflict, fmt.Sprintf("an organization can have %d %s", limit, what))
		return false
	}
	return true
}

// channelSaveAllowed draws on the organization's budget of channel saves:
// checking a channel makes this server look names up.
func (a *App) channelSaveAllowed(w http.ResponseWriter, r *http.Request) bool {
	u := userFrom(r)
	if !a.limiter.take(budget{"notify-save:" + strconv.FormatInt(u.OrgID, 10), maxChannelSaves}) {
		writeErr(w, http.StatusTooManyRequests, "too many changes to channels, try again later")
		return false
	}
	return true
}

// deliverSlots bounds the notifications on their way at the same time,
// whatever number of alerts fired together.
var deliverSlots = make(chan struct{}, 32)

var errDeliveryBudget = errors.New("not sent: this organization has sent as many notifications as a test instance allows for now")

// send delivers an alert's message to a channel for the organization: in
// its turn, within the organization's budget where there is one (a test
// instance), with retries. A failure inside a delivery stays inside it.
func (a *App) send(ctx context.Context, c *channel, m alertMessage) (err error) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("notify: delivery to channel %d failed unexpectedly: %v", c.ID, p)
			err = errors.New("delivery failed")
		}
	}()
	if a.strict(ctx, c.OrgID) {
		cost := 1
		if c.Kind == "email" {
			cost = max(len(c.Config.To), 1)
		}
		if !a.limiter.takeN("notify-sent:"+strconv.FormatInt(c.OrgID, 10), maxTestDeliveries, cost) {
			return errDeliveryBudget
		}
	}
	select {
	case deliverSlots <- struct{}{}:
		defer func() { <-deliverSlots }()
	case <-ctx.Done():
		return ctx.Err()
	}
	return a.deliverWithRetry(ctx, c, m)
}

func (a *App) handleDeleteChannel(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(w, r, "notify.channel_delete") {
		return
	}
	u := userFrom(r)
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	ctx := r.Context()
	var name, kind string
	if err := a.db.QueryRow(ctx, `DELETE FROM notify_channels WHERE id=$1 AND org_id=$2 RETURNING name, kind`, id, u.OrgID).Scan(&name, &kind); err != nil {
		writeErr(w, http.StatusNotFound, "channel not found")
		return
	}
	_, _ = a.db.Exec(ctx, `UPDATE alert_rules SET channel_ids = array_remove(channel_ids, $1) WHERE org_id = $2`, id, u.OrgID)
	a.audit(ctx, u, clientIP(r), "notify.channel_delete", kind+" "+name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleTestChannel(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(w, r, "notify.channel_test") {
		return
	}
	u := userFrom(r)
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	ctx := r.Context()
	c, err := a.loadChannel(ctx, u.OrgID, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "channel not found")
		return
	}
	// A test makes this server connect and send on request, so an
	// organization gets a budget of them.
	testKey := "notify-test:" + strconv.FormatInt(u.OrgID, 10)
	if !a.limiter.take(budget{testKey, maxChannelTests}) {
		if a.limiter.first(testKey + " note") {
			a.audit(ctx, u, clientIP(r), "denied.notify.channel_test", "too many test messages")
		}
		writeErr(w, http.StatusTooManyRequests, "too many test messages, try again later")
		return
	}
	m := alertMessage{Event: "test", Title: "Driftband test notification", Neutral: true,
		Lines: []string{"Channel \"" + c.Name + "\" works.", "Sent by " + u.Email + "."}, Link: a.appURL}
	derr := a.deliver(ctx, c, m)
	a.logDelivery(ctx, u.OrgID, 0, 0, c.ID, "test", m, derr)
	a.audit(ctx, u, clientIP(r), "notify.channel_test", c.Kind+" "+c.Name+map[bool]string{true: ", delivered", false: ", failed"}[derr == nil])
	if derr != nil {
		writeErr(w, http.StatusBadGateway, "delivery failed: "+derr.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) logDelivery(ctx context.Context, orgID, ruleID, hostID, channelID int64, event string, m alertMessage, derr error) {
	var errText *string
	if derr != nil {
		s := derr.Error()
		if len(s) > 500 {
			s = s[:500]
		}
		errText = &s
	}
	nz := func(v int64) any {
		if v == 0 {
			return nil
		}
		return v
	}
	_, _ = a.db.Exec(ctx, `INSERT INTO notify_log (org_id, rule_id, host_id, channel_id, event, message, ok, error) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		orgID, nz(ruleID), nz(hostID), nz(channelID), event, m.Title, derr == nil, errText)
}
