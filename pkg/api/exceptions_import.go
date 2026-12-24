package api

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"fides/pkg/db"

	"go.yaml.in/yaml/v3"
)

const snykMaxBytes = 1 << 20

type snykRow struct {
	ID, Path, Reason string
	Expires          time.Time
}

type snykSkip struct {
	ID     string `json:"id"`
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// parseSnykIgnores turns the ignore block of a .snyk file into one acceptance
// per id and path. Nothing is invented: an ignore without a future expiry or a
// reason is skipped.
func parseSnykIgnores(body []byte, now time.Time) (rows []snykRow, skipped []snykSkip, warnings []string, err error) {
	var doc struct {
		Ignore map[string][]map[string]struct {
			Reason  string `yaml:"reason"`
			Expires string `yaml:"expires"`
		} `yaml:"ignore"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil, nil, nil, err
	}
	skipped, warnings = []snykSkip{}, []string{}
	for _, id := range slices.Sorted(maps.Keys(doc.Ignore)) {
		for _, paths := range doc.Ignore[id] {
			for _, path := range slices.Sorted(maps.Keys(paths)) {
				e := paths[path]
				expires, perr := time.Parse(time.RFC3339, e.Expires)
				why := ""
				switch {
				case strings.ContainsRune(id+path+e.Reason, 0):
					why = "contains a NUL byte"
				case id == "" || len(id) > maxVulnIDBytes:
					why = "id must be 1 to 128 bytes"
				case e.Expires == "":
					why = "no expires"
				case perr != nil:
					why = "expires is not RFC3339"
				case !expires.After(now):
					why = "expires is not in the future"
				case strings.TrimSpace(e.Reason) == "":
					why = "no reason"
				}
				if why != "" {
					skipped = append(skipped, snykSkip{ID: id, Path: path, Reason: why})
					continue
				}
				reason := e.Reason
				if path != "*" {
					reason = "[path: " + path + "] " + reason
					warnings = append(warnings, fmt.Sprintf("%s: the ignore for path %q is accepted for every package with this id", id, path))
				}
				rows = append(rows, snykRow{ID: id, Path: path, Reason: reason, Expires: expires})
			}
		}
	}
	return rows, skipped, warnings, nil
}

// handleImportSnykIgnores records the ignores of a .snyk file as vulnerability
// acceptances, all or nothing.
// POST /api/v1/exceptions/import/snyk?approved_by=&reason_prefix=
func (s *Server) handleImportSnykIgnores(w http.ResponseWriter, r *http.Request) {
	orgID, ok := principalOrg(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	approvedBy := strings.TrimSpace(r.URL.Query().Get("approved_by"))
	prefix := strings.TrimSpace(r.URL.Query().Get("reason_prefix"))
	if approvedBy == "" {
		http.Error(w, "approved_by is required", http.StatusBadRequest)
		return
	}
	if len(approvedBy) > 255 || strings.ContainsRune(approvedBy+prefix, 0) {
		http.Error(w, "approved_by is at most 255 bytes and neither parameter may hold a NUL byte", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, snykMaxBytes))
	var rows []snykRow
	var skipped []snykSkip
	var warnings []string
	if err == nil {
		rows, skipped, warnings, err = parseSnykIgnores(body, time.Now())
	}
	if err != nil {
		http.Error(w, "body must be a .snyk YAML file of at most 1 MiB", http.StatusBadRequest)
		return
	}
	tx, err := db.BeginTx(r.Context(), s.DB, nil)
	if err != nil {
		internalError(w, err)
		return
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(r.Context(), "SELECT set_config('app.current_org', $1, true)", orgID.String()); err != nil {
		internalError(w, err)
		return
	}
	imported := 0
	for _, row := range rows {
		reason := row.Reason
		if prefix != "" {
			reason = prefix + " " + reason
		}
		// Revoked rows count too, so a re-import does not undo a revoke (D11).
		// shortcut: no unique index, so two concurrent imports can both insert.
		res, err := tx.ExecContext(r.Context(),
			`INSERT INTO control_exceptions (org_id, control_key, reason, approved_by, expires_at, vuln_id)
			 SELECT $1::uuid, $2::varchar, $3::text, $4::varchar, $5::timestamptz, $6::varchar
			 WHERE NOT EXISTS (SELECT 1 FROM control_exceptions WHERE org_id = $1::uuid AND vuln_id = $6::varchar
			   AND reason = $3::text AND expires_at = $5::timestamptz AND package_purl = '' AND environment_id IS NULL)`,
			orgID, vulnControlKey, reason, approvedBy, row.Expires, row.ID)
		if err != nil {
			internalError(w, err)
			return
		}
		n, err := res.RowsAffected()
		if err != nil {
			internalError(w, err)
			return
		}
		if n == 0 {
			skipped = append(skipped, snykSkip{ID: row.ID, Path: row.Path, Reason: "already imported"})
		}
		imported += int(n)
	}
	if err := tx.Commit(); err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, map[string]any{"imported": imported, "skipped": skipped, "warnings": warnings})
}
