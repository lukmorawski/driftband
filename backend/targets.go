package main

// What may be probed. On an instance open to people the operator does not
// know (a test instance, or PROBE_PRIVATE_TARGETS=no) hosts must have public
// addresses: otherwise the charts and traces of the application would show
// what is reachable on the operator's own network. Everywhere else the
// network of the operator is exactly what is monitored, and nothing here
// applies.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// probePrivateFromEnv reads PROBE_PRIVATE_TARGETS; when it is not set,
// private addresses are probed unless this is a test instance.
func probePrivateFromEnv(testMode bool) bool {
	if v := strings.TrimSpace(os.Getenv("PROBE_PRIVATE_TARGETS")); v != "" {
		return parseBoolEnv(v)
	}
	return !testMode
}

// publicTargetsOnly reports whether the hosts of an organization must have
// public addresses. An organization exempt from the limits of a test
// instance is exempt from this one as well.
func publicTargetsOnly(probePrivate, testMode, exempt bool) bool {
	return !probePrivate && !(testMode && exempt)
}

func (a *App) publicTargetsOnly(ctx context.Context, orgID int64) bool {
	if a.probePrivate {
		return false
	}
	var exempt bool
	_ = a.db.QueryRow(ctx, `SELECT exempt_limits FROM organizations WHERE id = $1`, orgID).Scan(&exempt)
	return publicTargetsOnly(a.probePrivate, a.testMode, exempt)
}

var errPrivateProbe = errors.New("this instance monitors hosts with public addresses only")

// lookupHost resolves a host name; tests replace it.
var lookupHost = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

// publicAddress returns the address to probe for host where only public
// ones are allowed: host itself when it is a public address, otherwise what
// its name resolves to, provided every address it resolves to is public.
// The caller probes the returned address, not the name, so that the name
// cannot point somewhere else a moment later. known is false when the name
// did not resolve.
func publicAddress(ctx context.Context, host string) (addr string, known bool, err error) {
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		if !isPublicIP(ip) {
			return "", true, errPrivateProbe
		}
		return ip.String(), true, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, lerr := lookupHost(ctx, host)
	if lerr != nil || len(ips) == 0 {
		return "", false, nil
	}
	for _, ip := range ips {
		if !isPublicIP(ip.IP) {
			return "", true, errPrivateProbe
		}
	}
	for _, ip := range ips {
		if ip.IP.To4() != nil {
			return ip.IP.String(), true, nil
		}
	}
	return ips[0].IP.String(), true, nil
}

// checkProbeTarget refuses a host address an organization may not monitor.
// A name that does not resolve right now is accepted: every probe checks
// again.
func (a *App) checkProbeTarget(ctx context.Context, orgID int64, host string) error {
	if !a.publicTargetsOnly(ctx, orgID) {
		return nil
	}
	_, _, err := publicAddress(ctx, host)
	return err
}

// ----- changes to an organization's tree -----

// querier is what both the pool and a transaction offer.
type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// refusal is a request turned down inside treeTx: the answer to write once
// the transaction is over. deny names the action when the refusal belongs
// in the audit log.
type refusal struct {
	code int
	msg  string
	deny string
}

func (r *refusal) Error() string { return r.msg }

// treeTx runs fn in a transaction that holds the organization's tree lock.
// Everything that reads the tree to decide whether a change is allowed
// (limits, depth, cycles) and then makes the change does both in here:
// decided outside, two requests arriving together would each see the tree
// without the other's change.
func (a *App) treeTx(ctx context.Context, orgID int64, fn func(tx pgx.Tx) error) error {
	tx, err := a.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7262, $1::int)`, int32(orgID&0x7fffffff)); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// writeTreeErr answers a request whose treeTx failed; what is the plain
// description of the failed step.
func (a *App) writeTreeErr(w http.ResponseWriter, r *http.Request, err error, what string) {
	var ref *refusal
	switch {
	case errors.As(err, &ref) && ref.deny != "":
		a.deny(w, r, ref.deny, ref.msg)
	case errors.As(err, &ref):
		writeErr(w, ref.code, ref.msg)
	default:
		writeErr(w, http.StatusInternalServerError, what)
	}
}
