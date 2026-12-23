package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"fides/pkg/db"

	"github.com/google/uuid"
)

// vexPurlMatch is true when the statement's subcomponent names the purl in
// column p: exactly, without qualifiers and subpath, or also without @version.
func vexPurlMatch(p string) string {
	base := `regexp_replace(` + p + `, '[?#].*$', '')`
	return `vx.subcomponent IN (` + p + `, ` + base + `, regexp_replace(` + base + `, '@[^@/]*$', ''))`
}

// vexSBOM is true when the SBOM of row x's artifact holds a matching component.
func vexSBOM(x string) string {
	return `EXISTS (SELECT 1 FROM sbom_components sc
		WHERE sc.org_id = ` + x + `.org_id AND sc.artifact_sha256 = ` + x + `.artifact_sha256
		  AND sc.purl <> '' AND ` + vexPurlMatch("sc.purl") + `)`
}

// vexWinner picks the one statement among those matching cond that decides:
// artifact over org, component over whole artifact, newest, and on a tie the
// one that shows. It returns a row when that statement suppresses.
func vexWinner(cond string) string {
	return `SELECT 1 FROM (SELECT vx.status FROM vex_statements vx WHERE ` + cond + `
		ORDER BY (vx.product <> '') DESC, (vx.subcomponent <> '') DESC,
			vx.created_at DESC, (vx.status IN ('not_affected','fixed')), vx.id DESC
		LIMIT 1) w WHERE w.status IN ('not_affected','fixed')`
}

// vexSuppressesFinding uses the vulnerability_findings alias vf.
var vexSuppressesFinding = vexWinner(`vx.org_id = vf.org_id
	AND (vx.cve_id = vf.vuln_id OR vx.cve_id = ANY(vf.aliases))
	AND vx.product IN ('', vf.artifact_sha256)
	AND (vx.subcomponent = ''
		OR (vf.package_purl <> '' AND ` + vexPurlMatch("vf.package_purl") + `)
		OR (vf.package_purl = '' AND ` + vexSBOM("vf") + `))`)

// vexSuppressesArtifactV2 uses the artifact_vulnerabilities alias av. Such a row
// has no package, so it stays while any of its packaged findings is unsuppressed.
var vexSuppressesArtifactV2 = `SELECT 1 WHERE EXISTS (` + vexWinner(`vx.org_id = av.org_id AND vx.cve_id = av.cve_id
		AND vx.product IN ('', av.artifact_sha256)
		AND (vx.subcomponent = '' OR `+vexSBOM("av")+`)`) + `)
	AND NOT EXISTS (SELECT 1 FROM vulnerability_findings vf
		WHERE vf.org_id = av.org_id AND vf.artifact_sha256 = av.artifact_sha256
		  AND (vf.vuln_id = av.cve_id OR av.cve_id = ANY(vf.aliases))
		  AND vf.package_purl <> '' AND vf.status = 'open'
		  AND NOT EXISTS (` + vexSuppressesFinding + `))`

// vexSuppressesArtifactV1 is the rule from before #587 (alias av), reading
// component purls from subcomponent.
const vexSuppressesArtifactV1 = `SELECT 1 FROM vex_statements vx
	WHERE vx.org_id = av.org_id AND vx.cve_id = av.cve_id AND vx.status = 'not_affected'
	  AND vx.product IN ('', av.artifact_sha256)
	  AND (vx.subcomponent = '' OR EXISTS (SELECT 1 FROM sbom_components sc
	       WHERE sc.org_id = av.org_id AND sc.artifact_sha256 = av.artifact_sha256
	         AND sc.purl <> '' AND sc.purl = vx.subcomponent))`

func vexV2() bool { return os.Getenv("FIDES_VEX_V2_ENABLED") == "true" }

// vexSuppresses is the predicate every artifact_vulnerabilities reader uses.
func vexSuppresses() string {
	if vexV2() {
		return vexSuppressesArtifactV2
	}
	return vexSuppressesArtifactV1
}

// vexPreview counts the distinct values of column whose answer v2 would change.
// column and where are SQL written by the caller, never input.
func (s *Server) vexPreview(ctx context.Context, column, where string, args ...any) (map[string]int, error) {
	v1, v2 := `EXISTS (`+vexSuppressesArtifactV1+`)`, `EXISTS (`+vexSuppressesArtifactV2+`)`
	var hide, show int
	err := s.q(ctx).QueryRowContext(ctx,
		`SELECT count(DISTINCT `+column+`) FILTER (WHERE `+v2+` AND NOT `+v1+`),
		        count(DISTINCT `+column+`) FILTER (WHERE `+v1+` AND NOT `+v2+`)
		 FROM artifact_vulnerabilities av WHERE `+where, args...).Scan(&hide, &show)
	return map[string]int{"would_hide": hide, "would_show": show}, err
}

const (
	openVEXMaxBytes = 5 << 20
	openVEXMaxRows  = 10000
)

var openVEXDigestRE = regexp.MustCompile(`(?i)@sha256(?::|%3a)([0-9a-f]{64})(?:[?#]|$)`)

// openVEXDigest returns the lower-cased sha256 digest in a product identifier,
// or "" when it has none.
func openVEXDigest(id string) string {
	m := openVEXDigestRE.FindStringSubmatch(id)
	if m == nil {
		return ""
	}
	return strings.ToLower(m[1])
}

type openVEXComponent struct {
	ID          string `json:"@id"`
	Identifiers struct {
		PURL string `json:"purl"`
	} `json:"identifiers"`
}

func (c openVEXComponent) id() string {
	if id := strings.TrimSpace(c.ID); id != "" {
		return id
	}
	return strings.TrimSpace(c.Identifiers.PURL)
}

type openVEXDocument struct {
	Timestamp  *time.Time `json:"timestamp"`
	Statements []struct {
		Vulnerability struct {
			Name string `json:"name"`
		} `json:"vulnerability"`
		Products []struct {
			openVEXComponent
			Subcomponents []openVEXComponent `json:"subcomponents"`
		} `json:"products"`
		Status          string     `json:"status"`
		Justification   string     `json:"justification"`
		ImpactStatement string     `json:"impact_statement"`
		Timestamp       *time.Time `json:"timestamp"`
	} `json:"statements"`
}

type openVEXRow struct {
	cve, product, sub, status, justification string
	createdAt                                time.Time
}

// openVEXRows validates the whole document before anything is stored. It never
// widens: a product without a digest is skipped, a missing identifier refuses
// the document. Errors and warnings name positions, not document content.
func openVEXRows(doc openVEXDocument, now time.Time) ([]openVEXRow, []string, error) {
	rows, warnings := []openVEXRow{}, []string{}
	if len(doc.Statements) == 0 {
		return nil, nil, fmt.Errorf("document has no statements")
	}
	for i, st := range doc.Statements {
		n := i + 1
		cve := strings.TrimSpace(st.Vulnerability.Name)
		if cve == "" || len(cve) > 64 {
			return nil, nil, fmt.Errorf("statement %d: vulnerability name must be 1 to 64 bytes", n)
		}
		switch st.Status {
		case "not_affected", "affected", "fixed", "under_investigation":
		default:
			return nil, nil, fmt.Errorf("statement %d: unknown status", n)
		}
		if len(st.Products) == 0 {
			return nil, nil, fmt.Errorf("statement %d: no products", n)
		}
		justification := st.Justification
		if justification == "" {
			justification = st.ImpactStatement
		}
		at := now
		if st.Timestamp != nil {
			at = *st.Timestamp
		} else if doc.Timestamp != nil {
			at = *doc.Timestamp
		}
		if at.After(now) {
			at = now
			warnings = append(warnings, fmt.Sprintf("statement %d: timestamp is in the future, using now", n))
		}
		for j, product := range st.Products {
			id := product.id()
			if id == "" {
				return nil, nil, fmt.Errorf("statement %d product %d: no identifier", n, j+1)
			}
			subs := make([]string, 0, len(product.Subcomponents))
			for _, c := range product.Subcomponents {
				sub := c.id()
				if sub == "" || len(sub) > 512 {
					return nil, nil, fmt.Errorf("statement %d product %d: subcomponent identifier must be 1 to 512 bytes", n, j+1)
				}
				subs = append(subs, sub)
			}
			digest := openVEXDigest(id)
			if digest == "" {
				warnings = append(warnings, fmt.Sprintf("statement %d product %d: no sha256 digest, skipped", n, j+1))
				continue
			}
			if len(subs) == 0 {
				subs = []string{""} // the whole artifact
			}
			for _, sub := range subs {
				rows = append(rows, openVEXRow{cve, digest, sub, st.Status, justification, at})
			}
			if len(rows) > openVEXMaxRows {
				return nil, nil, fmt.Errorf("document expands to more than %d statements", openVEXMaxRows)
			}
		}
	}
	return rows, warnings, nil
}

// handleImportOpenVEX stores an OpenVEX document as VEX statements, all or
// nothing. Admin-scoped.
// POST /api/v1/vex/openvex
func (s *Server) handleImportOpenVEX(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, openVEXMaxBytes))
	var doc openVEXDocument
	if err == nil {
		err = json.Unmarshal(body, &doc)
	}
	if err != nil {
		http.Error(w, "body must be an OpenVEX JSON document of at most 5 MiB", http.StatusBadRequest)
		return
	}
	rows, warnings, err := openVEXRows(doc, time.Now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	tx, err := db.BeginTx(r.Context(), s.DB, nil)
	if err != nil {
		internalError(w, err)
		return
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(r.Context(), "SELECT set_config('app.current_org', $1, true)", p.OrgID.String()); err != nil {
		internalError(w, err)
		return
	}
	for _, row := range rows {
		if _, err := tx.ExecContext(r.Context(),
			`INSERT INTO vex_statements (id, org_id, cve_id, product, subcomponent, status, justification, source, created_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,'openvex',$8)`,
			uuid.New(), p.OrgID, row.cve, row.product, row.sub, row.status, row.justification, row.createdAt); err != nil {
			internalError(w, err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, map[string]any{"imported": len(rows), "warnings": warnings})
}
