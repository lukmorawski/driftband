package main

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"
)

const maxTreeDepth = 3

type node struct {
	ID          int64   `json:"id"`
	ParentID    *int64  `json:"parent_id"`
	Kind        string  `json:"kind"` // folder | host
	Name        string  `json:"name"`
	Host        string  `json:"host,omitempty"`
	Description string  `json:"description,omitempty"`
	ProfileID   *int64  `json:"profile_id"`
	Position    int     `json:"position"`
	Children    []*node `json:"children,omitempty"`
}

// handleTree returns the org's full node tree, nested.
func (a *App) handleTree(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	rows, err := a.db.Query(r.Context(), `
		SELECT id, parent_id, kind, name, COALESCE(host,''), COALESCE(description,''), profile_id, position
		FROM nodes WHERE org_id = $1 ORDER BY position, name`, u.OrgID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "query failed")
		return
	}
	defer rows.Close()

	byID := map[int64]*node{}
	var all []*node
	for rows.Next() {
		n := &node{}
		if err := rows.Scan(&n.ID, &n.ParentID, &n.Kind, &n.Name, &n.Host, &n.Description, &n.ProfileID, &n.Position); err != nil {
			continue
		}
		byID[n.ID] = n
		all = append(all, n)
	}

	roots := []*node{}
	for _, n := range all {
		if n.ParentID == nil {
			roots = append(roots, n)
		} else if p, ok := byID[*n.ParentID]; ok {
			p.Children = append(p.Children, n)
		} else {
			roots = append(roots, n)
		}
	}
	writeJSON(w, http.StatusOK, roots)
}

func (a *App) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var in node
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	in.Name = cleanLabel(in.Name)
	in.Description = cleanLabel(in.Description)
	in.Host = strings.TrimSpace(in.Host)
	if in.Name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	if in.Kind != "folder" && in.Kind != "host" {
		writeErr(w, http.StatusBadRequest, "kind must be folder or host")
		return
	}
	if in.Kind == "host" && !validHostAddr(in.Host) {
		writeErr(w, http.StatusBadRequest, "host address must be an IP address or a host name")
		return
	}
	if in.Kind == "folder" {
		in.Host = "" // a folder has no address
	}
	if len(in.Name) > 200 || len(in.Description) > 500 {
		writeErr(w, http.StatusBadRequest, "name or description too long")
		return
	}
	ctx := r.Context()
	if in.Kind == "host" {
		if err := a.checkProbeTarget(ctx, u.OrgID, in.Host); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	// The limits are checked and the node is added under the tree lock, so
	// that requests arriving together cannot each fit under a limit.
	var id int64
	err := a.treeTx(ctx, u.OrgID, func(tx pgx.Tx) error {
		if in.Kind == "host" {
			if msg := a.hostQuotaMsg(ctx, tx, u.OrgID, 1); msg != "" {
				return &refusal{deny: "host.limit", msg: msg}
			}
		} else if err := folderQuota(ctx, tx, u.OrgID, 1); err != nil {
			return err
		}
		if !a.parentValid(ctx, tx, u.OrgID, in.ParentID) {
			return &refusal{code: http.StatusBadRequest, msg: "invalid parent"}
		}
		if in.ParentID != nil && a.nodeDepth(ctx, tx, u.OrgID, *in.ParentID) >= maxTreeDepth {
			return &refusal{code: http.StatusBadRequest, msg: "maximum nesting depth is 3"}
		}
		profileID := a.resolveProfile(ctx, tx, u.OrgID, in.Kind, in.ProfileID)
		return insertNode(ctx, tx, u.OrgID, in.ParentID, in.Kind, in.Name, in.Host, in.Description, profileID, &id)
	})
	if err != nil {
		a.writeTreeErr(w, r, err, "insert failed")
		return
	}
	a.audit(ctx, u, clientIP(r), in.Kind+".create", in.Name+kvHost(in.Host))
	a.pm.kick()
	writeJSON(w, http.StatusOK, map[string]any{"id": id})
}

// folderQuota refuses more folders than an organization can have.
func folderQuota(ctx context.Context, q querier, orgID int64, n int) error {
	var have int
	if err := q.QueryRow(ctx, `SELECT count(*) FROM nodes WHERE org_id = $1 AND kind = 'folder'`, orgID).Scan(&have); err != nil {
		return err
	}
	if have+n > maxFoldersPerOrg {
		return &refusal{code: http.StatusConflict, msg: "an organization can have " + strconv.Itoa(maxFoldersPerOrg) + " folders"}
	}
	return nil
}

// cleanLabel prepares a name or description written by a person: trimmed,
// and without the characters that are not text (control characters, and
// the invisible ones that reorder or hide what follows them).
func cleanLabel(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 {
			return -1
		}
		return r
	}, s))
}

func (a *App) handleUpdateNode(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	var in node
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	in.Name = cleanLabel(in.Name)
	in.Description = cleanLabel(in.Description)
	in.Host = strings.TrimSpace(in.Host)
	if in.Name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}

	ctx := r.Context()
	var kind string
	if err := a.db.QueryRow(ctx, `SELECT kind FROM nodes WHERE id=$1 AND org_id=$2`, id, u.OrgID).Scan(&kind); err != nil {
		writeErr(w, http.StatusNotFound, "node not found")
		return
	}
	if kind == "host" && !validHostAddr(in.Host) {
		writeErr(w, http.StatusBadRequest, "host address must be an IP address or a host name")
		return
	}
	if kind == "folder" {
		in.Host = "" // a folder has no address
	}
	if len(in.Name) > 200 || len(in.Description) > 500 {
		writeErr(w, http.StatusBadRequest, "name or description too long")
		return
	}
	if kind == "host" {
		if err := a.checkProbeTarget(ctx, u.OrgID, in.Host); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	profileID := a.resolveProfile(ctx, a.db, u.OrgID, kind, in.ProfileID)

	ct, err := a.db.Exec(ctx, `
		UPDATE nodes SET name=$1, host=NULLIF($2,''), description=NULLIF($3,''), profile_id=$4
		WHERE id=$5 AND org_id=$6`,
		in.Name, in.Host, in.Description, profileID, id, u.OrgID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	if ct.RowsAffected() == 0 {
		writeErr(w, http.StatusNotFound, "node not found")
		return
	}
	a.audit(ctx, u, clientIP(r), kind+".update", in.Name+kvHost(in.Host))
	a.pm.kick()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	// Deleting takes the measurements along and cannot be undone: it is
	// for the people who manage the organization.
	if !canManage(u.Role) {
		a.deny(w, r, "node.delete", "only owners and admins can delete hosts and folders")
		return
	}
	ctx := r.Context()
	var name, kind string
	var hosts int
	if err := a.db.QueryRow(ctx, `
		WITH RECURSIVE d AS (
			SELECT id, kind FROM nodes WHERE id=$1 AND org_id=$2
			UNION SELECT n.id, n.kind FROM nodes n JOIN d ON n.parent_id = d.id
		)
		SELECT n.name, n.kind, (SELECT count(*) FROM d WHERE kind = 'host') FROM nodes n WHERE n.id=$1 AND n.org_id=$2`, id, u.OrgID).
		Scan(&name, &kind, &hosts); err != nil {
		writeErr(w, http.StatusNotFound, "node not found")
		return
	}
	// ON DELETE CASCADE removes descendants and their samples.
	if _, err := longExec(ctx, a.db, `DELETE FROM nodes WHERE id=$1 AND org_id=$2`, id, u.OrgID); err != nil {
		writeErr(w, http.StatusInternalServerError, "delete failed")
		return
	}
	if kind == "folder" {
		name += " (with " + strconv.Itoa(hosts) + " hosts)"
	}
	a.audit(ctx, u, clientIP(r), kind+".delete", name)
	a.pm.kick()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleMoveNode reparents/reorders a node (drag-and-drop), validating that the
// move does not create a cycle and keeps the tree within maxTreeDepth levels.
func (a *App) handleMoveNode(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	var in struct {
		ParentID *int64 `json:"parent_id"`
		Position int    `json:"position"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	ctx := r.Context()

	// The checks (cycle, depth) and the move run under the tree lock:
	// two moves arriving together must not each be valid on its own and
	// make a loop together.
	var kind, name string
	dest := "top level"
	err = a.treeTx(ctx, u.OrgID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT kind, name FROM nodes WHERE id=$1 AND org_id=$2`, id, u.OrgID).Scan(&kind, &name); err != nil {
			return &refusal{code: http.StatusNotFound, msg: "node not found"}
		}
		bad := func(msg string) error { return &refusal{code: http.StatusBadRequest, msg: msg} }
		if in.ParentID != nil {
			if *in.ParentID == id {
				return bad("cannot move into itself")
			}
			var pkind string
			if err := tx.QueryRow(ctx, `SELECT kind FROM nodes WHERE id=$1 AND org_id=$2`, *in.ParentID, u.OrgID).Scan(&pkind); err != nil {
				return bad("invalid parent")
			}
			dest = "folder " + strconv.FormatInt(*in.ParentID, 10)
			if pkind != "folder" {
				return bad("parent must be a folder")
			}
			// cycle: the new parent must not be a descendant of the node
			var cyc bool
			_ = tx.QueryRow(ctx, `
				WITH RECURSIVE d AS (
					SELECT id FROM nodes WHERE id=$1
					UNION SELECT n.id FROM nodes n JOIN d ON n.parent_id=d.id
				) SELECT true FROM d WHERE id=$2`, id, *in.ParentID).Scan(&cyc)
			if cyc {
				return bad("cannot move a node into its own descendant")
			}
			// depth: parentDepth + subtree height must stay within the limit
			var height int
			_ = tx.QueryRow(ctx, `
				WITH RECURSIVE d AS (
					SELECT id, 1 AS lvl FROM nodes WHERE id=$1
					UNION ALL SELECT n.id, d.lvl+1 FROM nodes n JOIN d ON n.parent_id=d.id WHERE d.lvl < $2
				) SELECT COALESCE(MAX(lvl),1) FROM d`, id, treeWalkLimit).Scan(&height)
			if a.nodeDepth(ctx, tx, u.OrgID, *in.ParentID)+height > maxTreeDepth {
				return bad("move would exceed 3 levels")
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE nodes SET parent_id=$1 WHERE id=$2 AND org_id=$3`, in.ParentID, id, u.OrgID); err != nil {
			return err
		}
		// collect siblings in order, move the node to the requested index, renumber
		rows, err := tx.Query(ctx,
			`SELECT id FROM nodes WHERE org_id=$1 AND parent_id IS NOT DISTINCT FROM $2 ORDER BY position, id`, u.OrgID, in.ParentID)
		if err != nil {
			return err
		}
		var ids []int64
		for rows.Next() {
			var sid int64
			if rows.Scan(&sid) == nil {
				ids = append(ids, sid)
			}
		}
		rows.Close()

		ordered := make([]int64, 0, len(ids))
		for _, sid := range ids {
			if sid != id {
				ordered = append(ordered, sid)
			}
		}
		pos := min(max(in.Position, 0), len(ordered))
		ordered = append(ordered[:pos], append([]int64{id}, ordered[pos:]...)...)
		// one statement for the whole order
		_, err = tx.Exec(ctx, `UPDATE nodes n SET position = o.ord - 1
			FROM unnest($1::bigint[]) WITH ORDINALITY AS o(id, ord) WHERE n.id = o.id AND n.org_id = $2`, ordered, u.OrgID)
		return err
	})
	if err != nil {
		a.writeTreeErr(w, r, err, "move failed")
		return
	}
	a.audit(ctx, u, clientIP(r), kind+".move", name+" -> "+dest+", position "+strconv.Itoa(in.Position))
	a.pm.kick()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// treeWalkLimit bounds the recursive queries that walk the tree and carry a
// depth or a path (the others use UNION): none of them may run for ever,
// whatever the rows say about who is whose parent.
const treeWalkLimit = 16

// nodeDepth returns the depth of a node (root = 1) by walking ancestors.
func (a *App) nodeDepth(ctx context.Context, q querier, orgID, id int64) int {
	var d int
	_ = q.QueryRow(ctx, `
		WITH RECURSIVE anc AS (
			SELECT id, parent_id, 1 AS d FROM nodes WHERE id = $1 AND org_id = $2
			UNION ALL
			SELECT n.id, n.parent_id, a.d + 1 FROM nodes n JOIN anc a ON n.id = a.parent_id WHERE a.d < $3
		) SELECT COALESCE(MAX(d), 0) FROM anc`, id, orgID, treeWalkLimit).Scan(&d)
	return d
}

func (a *App) parentValid(ctx context.Context, q querier, orgID int64, parentID *int64) bool {
	if parentID == nil {
		return true
	}
	var kind string
	if err := q.QueryRow(ctx, `SELECT kind FROM nodes WHERE id=$1 AND org_id=$2`, *parentID, orgID).Scan(&kind); err != nil {
		return false
	}
	return kind == "folder" // hosts cannot contain children
}

// resolveProfile picks the host's profile: explicit if valid, else org default.
func (a *App) resolveProfile(ctx context.Context, q querier, orgID int64, kind string, want *int64) *int64 {
	if kind != "host" {
		return nil
	}
	if want != nil {
		var ok bool
		_ = q.QueryRow(ctx, `SELECT true FROM probe_profiles WHERE id=$1 AND org_id=$2`, *want, orgID).Scan(&ok)
		if ok {
			return want
		}
	}
	var id int64
	if err := q.QueryRow(ctx,
		`SELECT id FROM probe_profiles WHERE org_id=$1 ORDER BY is_default DESC, id LIMIT 1`, orgID).Scan(&id); err != nil {
		return nil
	}
	return &id
}

func kvHost(h string) string {
	if h == "" {
		return ""
	}
	return " (" + h + ")"
}
