package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"fides/pkg/vulnfeed"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/package-url/packageurl-go"
	"golang.org/x/mod/semver"
)

type exposureEntry struct {
	EnvironmentID string     `json:"environment_id"`
	Environment   string     `json:"environment"`
	Tier          string     `json:"tier"`
	Service       string     `json:"service"`
	OpenedAt      *time.Time `json:"opened_at"`
	ClosedAt      *time.Time `json:"closed_at"`
	Running       bool       `json:"running"`
	Accepted      bool       `json:"accepted"`
	// SLA is null when no SLA applies, which is not the same as within SLA.
	SLA *exposureSLA `json:"sla"`
}

type exposureSLA struct {
	Days        int        `json:"days"`
	PublishedAt *time.Time `json:"published_at"`
	FirstKnown  time.Time  `json:"first_known"`
	ClockStart  time.Time  `json:"clock_start"`
	DueAt       time.Time  `json:"due_at"`
	State       string     `json:"state"`
}

type exposureItem struct {
	ArtifactSHA256  string            `json:"artifact_sha256"`
	ArtifactName    string            `json:"artifact_name"`
	PackageName     string            `json:"package_name"`
	VulnID          string            `json:"vuln_id"`
	Aliases         []string          `json:"aliases"`
	Severity        string            `json:"severity"`
	MaxSeverity     string            `json:"max_severity"`
	SeveritySources map[string]string `json:"severity_sources"`
	Installed       string            `json:"installed"`
	Fixed           string            `json:"fixed"`
	Purl            string            `json:"purl"`
	CVSS            *float64          `json:"cvss"`
	EPSS            *float64          `json:"epss"`
	KEV             bool              `json:"kev"`
	FirstSeenAt     time.Time         `json:"first_seen_at"`
	Exposures       []exposureEntry   `json:"exposures"`
	Accepted        bool              `json:"accepted"`
	AcceptedBy      []string          `json:"accepted_by"`
}

type exposureFeed struct {
	Feed       string    `json:"feed"`
	Revision   string    `json:"revision"`
	ImportedAt time.Time `json:"imported_at"`
}

type exposureCoverage struct {
	RunningDigests        int            `json:"running_digests"`
	WithSBOM              int            `json:"with_sbom"`
	WithoutSBOM           int            `json:"without_sbom"`
	ThirdParty            int            `json:"third_party"`
	UnsupportedComponents int            `json:"unsupported_components"`
	Feeds                 []exposureFeed `json:"feeds"`
	LastMatchAt           *time.Time     `json:"last_match_at"`
}

type packageComponent struct {
	Purl    string `json:"purl"`
	Version string `json:"version"`
}

type packageRunning struct {
	EnvironmentID string `json:"environment_id"`
	Environment   string `json:"environment"`
	Tier          string `json:"tier"`
	Service       string `json:"service"`
}

type packageRan struct {
	EnvironmentID string    `json:"environment_id"`
	Environment   string    `json:"environment"`
	Tier          string    `json:"tier"`
	FirstSeenAt   time.Time `json:"first_seen_at"`
	LastSeenAt    time.Time `json:"last_seen_at"`
}

type packageArtifact struct {
	ArtifactSHA256 string             `json:"artifact_sha256"`
	ArtifactName   string             `json:"artifact_name"`
	Components     []packageComponent `json:"components"`
	RunningNow     []packageRunning   `json:"running_now"`
	EverRan        []packageRan       `json:"ever_ran"`
}

type packageExposure struct {
	Purl      string            `json:"purl"`
	Artifacts []packageArtifact `json:"artifacts"`
	Warnings  []string          `json:"warnings"`
	Truncated bool              `json:"truncated"`
}

const (
	maxPackagePurlBytes = 512
	maxPackageArtifacts = 1000
)

var severityLabels = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}

// severityCaseSQL is severityRank as SQL, over column.
func severityCaseSQL(column string) string {
	q := "CASE " + column
	for _, s := range severityLabels {
		q += fmt.Sprintf(" WHEN '%s' THEN %d", s, severityRank(s))
	}
	return q + " ELSE 0 END"
}

// slaDaysSQL picks the settings column for a severityRank, over column.
func slaDaysSQL(column string) string {
	q := "CASE " + column
	for _, s := range severityLabels {
		q += fmt.Sprintf(" WHEN %d THEN (SELECT %s_days FROM sla)", severityRank(s), strings.ToLower(s))
	}
	return q + " END"
}

// exposureSQL lists one row per (artifact, package, vulnerability key). $1 is
// the org, $2..$10 the filters (” when unset). Every environments and artifacts
// join carries $1: artifacts.sha256 is global and there is no RLS backstop.
// shortcut: groups all of the org's open findings per page, materialise it if a
// large tenant is slow.
func exposureSQL() string {
	return `WITH latest AS (` + latestSnapshotsSQL + `),
	live AS (SELECT l.environment_id, sa.service_name, sa.artifact_sha256
		FROM latest l JOIN snapshot_artifacts sa ON sa.snapshot_id = l.snapshot_id
		WHERE sa.artifact_sha256 IS NOT NULL),
	f AS (SELECT vf.*, ` + severityCaseSQL("vf.severity") + ` AS rank,
			COALESCE((SELECT min(v) FROM unnest(vf.aliases || vf.vuln_id::text) v WHERE v LIKE 'CVE-%'), vf.vuln_id) AS vkey
		FROM vulnerability_findings vf
		WHERE vf.org_id = $1 AND vf.status = 'open'` + exposureVEXFilter() + `),
	sla AS (SELECT * FROM remediation_slas WHERE org_id = $1),
	-- When the org first knew of the vulnerability in the package, under any of
	-- its ids, any status or source (#589). Skipped for an org without SLAs.
	known AS (SELECT k.package_name, k.vkey, min(v.first_seen_at) AS first_known,
			(SELECT min(o.published) FROM osv_advisories o WHERE o.id = ANY(k.ids)) AS published
		FROM (SELECT f.package_name, f.vkey, array_agg(DISTINCT n) AS ids
			FROM f CROSS JOIN LATERAL unnest(f.aliases || f.vuln_id::text) n
			WHERE EXISTS (SELECT 1 FROM sla)
			GROUP BY f.package_name, f.vkey) k
		JOIN vulnerability_findings v ON v.org_id = $1 AND v.package_name = k.package_name
			AND (v.vuln_id = ANY(k.ids) OR v.aliases && k.ids)
		GROUP BY k.package_name, k.vkey, k.ids),
	-- An open episode covers every digest the service runs now, a closed one only its own (D4).
	ep AS (SELECT f.artifact_sha256, f.package_name, f.vkey, x.environment_id, x.service_name, x.opened_at, x.closed_at
		FROM exposure_state x
		JOIN f ON f.vuln_id = x.vuln_id AND f.package_name = x.package_name
		WHERE x.org_id = $1 AND (x.closed_at IS NULL OR x.closed_at >= now() - interval '90 days')
		  AND (x.artifact_sha256 = f.artifact_sha256 OR (x.closed_at IS NULL AND EXISTS (
			SELECT 1 FROM live l WHERE l.environment_id = x.environment_id
			  AND l.service_name = x.service_name AND l.artifact_sha256 = f.artifact_sha256)))),
	fe AS (SELECT * FROM ep
		UNION
		SELECT f.artifact_sha256, f.package_name, f.vkey, l.environment_id, l.service_name, NULL::timestamptz, NULL::timestamptz
		FROM live l JOIN f ON f.artifact_sha256 = l.artifact_sha256
		WHERE NOT EXISTS (SELECT 1 FROM ep WHERE ep.artifact_sha256 = f.artifact_sha256
			AND ep.package_name = f.package_name AND ep.vkey = f.vkey AND ep.environment_id = l.environment_id
			AND ep.service_name = l.service_name AND ep.closed_at IS NULL)),
	grouped AS (SELECT f.artifact_sha256, f.package_name, f.vkey, max(f.rank) AS rank, min(f.first_seen_at) AS first_seen,
			max(f.cvss) AS cvss, bool_or(f.fixed_version <> '') AS fixable,
			bool_or($2 = '' OR f.vuln_id = $2 OR $2 = ANY(f.aliases)) AS vuln_match,
			bool_or(EXISTS (SELECT 1 FROM kev_entries k WHERE k.cve_id = f.vuln_id OR k.cve_id = ANY(f.aliases))) AS kev,
			max((SELECT max(s.score) FROM epss_scores s WHERE s.cve_id = f.vuln_id OR s.cve_id = ANY(f.aliases))) AS epss,
			-- The purls the findings carry, without qualifiers, subpath or version (#591 D5).
			array_agg(DISTINCT regexp_replace(regexp_replace(replace(f.package_purl, '/@', '/%40'), '[?#].*$', ''), '@[^/@]*$', ''))
				FILTER (WHERE f.package_purl <> '') AS bases,
			-- osv first, then by rank: the first non-empty value of each field wins (D5).
			jsonb_agg(jsonb_build_object('source', f.source, 'severity', f.severity, 'vuln_id', f.vuln_id,
				'aliases', f.aliases, 'installed', f.installed_version, 'fixed', f.fixed_version, 'purl', f.package_purl)
				ORDER BY (f.source = 'osv') DESC, f.rank DESC, f.vuln_id, f.source, f.package_purl) AS rows
		FROM f GROUP BY f.artifact_sha256, f.package_name, f.vkey),
	-- Active vulnerability acceptances (#591) and the items they cover.
	acc AS (SELECT id, vuln_id, package_purl, environment_id FROM control_exceptions
		WHERE org_id = $1 AND vuln_id <> '' AND NOT revoked AND expires_at > now()),
	cover AS (SELECT DISTINCT g.artifact_sha256, g.package_name, g.vkey, a.id, a.environment_id
		FROM f JOIN acc a ON a.vuln_id = f.vuln_id OR a.vuln_id = ANY(f.aliases)
		JOIN grouped g ON g.artifact_sha256 = f.artifact_sha256 AND g.package_name = f.package_name AND g.vkey = f.vkey
		WHERE a.package_purl = '' OR g.bases = ARRAY[a.package_purl::text]),
	ex AS (SELECT fe.artifact_sha256, fe.package_name, fe.vkey,
			jsonb_agg(jsonb_build_object('environment_id', e.id, 'environment', e.name, 'tier', COALESCE(e.tier, ''),
				'service', fe.service_name, 'opened_at', fe.opened_at, 'closed_at', fe.closed_at,
				'running', fe.closed_at IS NULL, 'accepted', EXISTS (SELECT 1 FROM cover c
					WHERE c.artifact_sha256 = fe.artifact_sha256 AND c.package_name = fe.package_name AND c.vkey = fe.vkey
					  AND (c.environment_id IS NULL OR c.environment_id = e.id))) ORDER BY e.name, fe.service_name, fe.opened_at) AS entries
		FROM fe JOIN environments e ON e.id = fe.environment_id AND e.org_id = $1
		GROUP BY fe.artifact_sha256, fe.package_name, fe.vkey)
	SELECT g.artifact_sha256, COALESCE(a.name, ''), g.package_name, g.rank, g.first_seen, g.cvss, g.epss, g.kev,
		g.rows, g.entries, g.accepted,
		COALESCE((SELECT jsonb_agg(DISTINCT c.id ORDER BY c.id) FROM cover c WHERE c.artifact_sha256 = g.artifact_sha256
			AND c.package_name = g.package_name AND c.vkey = g.vkey), '[]'::jsonb) /* page keys */
	-- An item is accepted when every running entry is; with none running, only by an
	-- acceptance that names no environment (#591 D7).
	FROM (SELECT y.*, CASE WHEN EXISTS (SELECT 1 FROM jsonb_array_elements(y.entries) x WHERE x->>'running' = 'true')
			THEN NOT EXISTS (SELECT 1 FROM jsonb_array_elements(y.entries) x
				WHERE x->>'running' = 'true' AND x->>'accepted' = 'false')
			ELSE EXISTS (SELECT 1 FROM cover c WHERE c.artifact_sha256 = y.artifact_sha256
				AND c.package_name = y.package_name AND c.vkey = y.vkey AND c.environment_id IS NULL) END AS accepted
	FROM (SELECT grouped.*,
			-- The SLA clock (#589): only an episode in a production environment,
			-- from the later of opened_at and first_known. Days are 24 h each.
			(SELECT COALESCE(jsonb_agg(x.e || jsonb_build_object('sla', CASE WHEN c.clock_start IS NOT NULL THEN
					jsonb_build_object('days', d.days, 'published_at', k.published, 'first_known', k.first_known,
						'clock_start', c.clock_start, 'due_at', c.clock_start + make_interval(hours => d.days * 24),
						'state', CASE
							WHEN x.e->>'closed_at' IS NULL THEN
								CASE WHEN now() > c.clock_start + make_interval(hours => d.days * 24) THEN 'breached' ELSE 'open' END
							WHEN (x.e->>'closed_at')::timestamptz <= c.clock_start + make_interval(hours => d.days * 24) THEN 'met'
							ELSE 'missed' END)
					END) ORDER BY x.n), '[]'::jsonb)
				FROM jsonb_array_elements(ex.entries) WITH ORDINALITY x(e, n)
				CROSS JOIN LATERAL (SELECT ` + slaDaysSQL("grouped.rank") + ` AS days) d
				CROSS JOIN LATERAL (SELECT CASE WHEN d.days IS NOT NULL AND k.first_known IS NOT NULL
					AND x.e->>'tier' = 'production' AND x.e->>'opened_at' IS NOT NULL
					THEN GREATEST((x.e->>'opened_at')::timestamptz, k.first_known) END AS clock_start) c) AS entries,
			grouped.rank::text || to_char(grouped.first_seen AT TIME ZONE 'UTC', 'YYYYMMDDHH24MISSUS') AS sort_key,
			md5(jsonb_build_array(grouped.artifact_sha256, grouped.package_name, grouped.vkey)::text) AS tie
		FROM grouped LEFT JOIN ex USING (artifact_sha256, package_name, vkey)
			LEFT JOIN known k USING (package_name, vkey)) y) g
	LEFT JOIN artifacts a ON a.sha256 = g.artifact_sha256 AND a.org_id = $1
	WHERE (g.vuln_match
		AND ($3 = '' OR g.rank = NULLIF($3, '')::int)
		AND ($4 = '' OR g.kev = (NULLIF($4, '') = 'true'))
		AND ($5 = '' OR g.fixable = (NULLIF($5, '') = 'true'))
		-- accepted and sla apply to the same entry as environment, tier and running
		-- (#591 D8, #589 D13). With none of those, accepted is the item's and sla any entry's.
		AND CASE WHEN $6 = '' AND $7 = '' AND $8 = '' THEN ($9 = '' OR g.accepted = ($9 = 'true'))
				AND ($10 = '' OR EXISTS (SELECT 1 FROM jsonb_array_elements(g.entries) x WHERE x->'sla'->>'state' = $10))
			ELSE EXISTS (SELECT 1 FROM jsonb_array_elements(g.entries) x
				WHERE ($6 = '' OR x->>'environment_id' = $6) AND ($7 = '' OR x->>'tier' = $7)
				  AND ($8 = '' OR x->>'running' = $8) AND ($9 = '' OR x->>'accepted' = $9)
				  AND ($10 = '' OR x->'sla'->>'state' = $10)) END)`
}

// exposureFilters validates the query (D6): a bad value is a 400, never a
// silently wider answer. It returns the arguments $2..$10 of exposureSQL.
func exposureFilters(r *http.Request) ([]any, error) {
	q := r.URL.Query()
	value := map[string]string{}
	for _, name := range []string{"vuln", "severity", "kev", "fixable", "environment", "tier", "running", "accepted", "sla"} {
		if len(q[name]) > 1 || (q.Has(name) && q.Get(name) == "") {
			return nil, fmt.Errorf("%s needs exactly one value", name)
		}
		value[name] = q.Get(name)
	}
	if strings.ContainsRune(value["vuln"], 0) {
		return nil, errors.New("invalid vuln")
	}
	if s := strings.ToUpper(value["severity"]); s != "" {
		if s != "UNKNOWN" && !slices.Contains(severityLabels, s) {
			return nil, errors.New("severity must be CRITICAL, HIGH, MEDIUM, LOW or UNKNOWN")
		}
		value["severity"] = fmt.Sprint(severityRank(s))
	}
	for _, name := range []string{"kev", "fixable", "running", "accepted"} {
		if v := value[name]; v != "" && v != "true" && v != "false" {
			return nil, fmt.Errorf("%s must be true or false", name)
		}
	}
	if v := value["environment"]; v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			return nil, errors.New("environment must be a UUID")
		}
		value["environment"] = id.String()
	}
	if v := value["tier"]; v != "" && v != "production" && v != "staging" && v != "dev" {
		return nil, errors.New("tier must be production, staging or dev")
	}
	if v := value["sla"]; v != "" && v != "breached" {
		return nil, errors.New("sla must be breached")
	}
	return []any{value["vuln"], value["severity"], value["kev"], value["fixable"],
		value["environment"], value["tier"], value["running"], value["accepted"], value["sla"]}, nil
}

// handleExposure lists open, unsuppressed findings and where they run or ran.
// GET /api/v1/exposure
func (s *Server) handleExposure(w http.ResponseWriter, r *http.Request) {
	orgID, ok := principalOrg(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	filters, err := exposureFilters(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	page, ok := newListPage(w, r, orgID, textKey("g.sort_key"), textKey("g.tie"), true)
	if !ok {
		return
	}
	rows, err := s.queryPage(r, page, exposureSQL(), append([]any{orgID}, filters...)...)
	if err != nil {
		internalError(w, err)
		return
	}
	defer rows.Close()
	out := []exposureItem{}
	for rows.Next() {
		var i exposureItem
		var rank int
		var sources, entries, acceptedBy []byte
		if err := rows.Scan(&i.ArtifactSHA256, &i.ArtifactName, &i.PackageName, &rank, &i.FirstSeenAt,
			&i.CVSS, &i.EPSS, &i.KEV, &sources, &entries, &i.Accepted, &acceptedBy); err != nil {
			internalError(w, err)
			return
		}
		if err := i.merge(sources); err != nil {
			internalError(w, err)
			return
		}
		if err := json.Unmarshal(acceptedBy, &i.AcceptedBy); err != nil {
			internalError(w, err)
			return
		}
		if err := json.Unmarshal(entries, &i.Exposures); err != nil {
			internalError(w, err)
			return
		}
		i.FirstSeenAt = i.FirstSeenAt.UTC()
		out = append(out, i)
	}
	// A failed iteration must not read as a short result.
	if err := rows.Err(); err != nil {
		internalError(w, err)
		return
	}
	page.write(w, out)
}

// merge folds the group's rows, preferred row first, into one item (D5).
func (i *exposureItem) merge(data []byte) error {
	var rows []struct {
		Source    string   `json:"source"`
		Severity  string   `json:"severity"`
		VulnID    string   `json:"vuln_id"`
		Aliases   []string `json:"aliases"`
		Installed string   `json:"installed"`
		Fixed     string   `json:"fixed"`
		Purl      string   `json:"purl"`
	}
	if err := json.Unmarshal(data, &rows); err != nil {
		return err
	}
	i.Aliases = []string{}
	i.SeveritySources = map[string]string{}
	fill := func(dst *string, v string) {
		if *dst == "" {
			*dst = v
		}
	}
	for _, r := range rows {
		fill(&i.Severity, r.Severity)
		fill(&i.VulnID, r.VulnID)
		fill(&i.Installed, r.Installed)
		fill(&i.Fixed, r.Fixed)
		fill(&i.Purl, r.Purl)
		for _, id := range append(r.Aliases, r.VulnID) {
			if !slices.Contains(i.Aliases, id) {
				i.Aliases = append(i.Aliases, id)
			}
		}
		if have, ok := i.SeveritySources[r.Source]; !ok || severityRank(r.Severity) > severityRank(have) {
			i.SeveritySources[r.Source] = r.Severity
		}
		if i.MaxSeverity == "" || severityRank(r.Severity) > severityRank(i.MaxSeverity) {
			i.MaxSeverity = r.Severity
		}
	}
	// aliases are the other names of vuln_id.
	i.Aliases = slices.DeleteFunc(i.Aliases, func(id string) bool { return id == i.VulnID })
	slices.Sort(i.Aliases)
	return nil
}

// handleExposureCoverage says how much of what runs now Fides can judge.
// GET /api/v1/exposure/coverage
func (s *Server) handleExposureCoverage(w http.ResponseWriter, r *http.Request) {
	orgID, ok := principalOrg(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ctx, q := r.Context(), s.q(r.Context())
	const running = `WITH latest AS (` + latestSnapshotsSQL + `),
		running AS (SELECT sa.artifact_sha256, sa.runtime_digest, COALESCE(sa.artifact_sha256, sa.runtime_digest) AS digest
			FROM latest l
			JOIN environments e ON e.id = l.environment_id AND e.org_id = $1
			JOIN snapshot_artifacts sa ON sa.snapshot_id = l.snapshot_id)`
	out := exposureCoverage{Feeds: []exposureFeed{}}
	if err := q.QueryRowContext(ctx, running+`
		SELECT count(DISTINCT digest),
			count(DISTINCT digest) FILTER (WHERE EXISTS (SELECT 1 FROM sbom_components sc
				WHERE sc.org_id = $1 AND sc.artifact_sha256 = running.digest AND sc.purl <> '')),
			count(DISTINCT runtime_digest) FILTER (WHERE artifact_sha256 IS NULL)
		FROM running`, orgID).Scan(&out.RunningDigests, &out.WithSBOM, &out.ThirdParty); err != nil {
		internalError(w, err)
		return
	}
	out.WithoutSBOM = out.RunningDigests - out.WithSBOM

	// shortcut: parsed per request, record the count in the match job if slow.
	purls, err := q.QueryContext(ctx, running+`
		SELECT DISTINCT sc.purl FROM running
		JOIN sbom_components sc ON sc.org_id = $1 AND sc.artifact_sha256 = running.digest AND sc.purl <> ''`, orgID)
	if err != nil {
		internalError(w, err)
		return
	}
	defer purls.Close()
	for purls.Next() {
		var purl string
		if err := purls.Scan(&purl); err != nil {
			internalError(w, err)
			return
		}
		if _, _, _, ok := vulnfeed.Coordinates(purl); !ok {
			out.UnsupportedComponents++
		}
	}
	if err := purls.Err(); err != nil {
		internalError(w, err)
		return
	}

	feeds, err := q.QueryContext(ctx, `SELECT feed, revision, imported_at FROM vuln_feed_state ORDER BY feed`)
	if err != nil {
		internalError(w, err)
		return
	}
	defer feeds.Close()
	for feeds.Next() {
		var f exposureFeed
		if err := feeds.Scan(&f.Feed, &f.Revision, &f.ImportedAt); err != nil {
			internalError(w, err)
			return
		}
		out.Feeds = append(out.Feeds, f)
	}
	if err := feeds.Err(); err != nil {
		internalError(w, err)
		return
	}

	err = q.QueryRowContext(ctx, `SELECT last_matched_at FROM vuln_match_orgs WHERE org_id = $1`, orgID).Scan(&out.LastMatchAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		internalError(w, err)
		return
	}
	writeJSON(w, out)
}

// below reports whether a component stays in a "below" answer, and whether its
// version could be compared. What cannot be compared is never dropped (D11).
// limit must be a canonical semver.
func below(version, limit string) (keep, comparable bool) {
	v := semverOf(version)
	if v == "" {
		return true, false
	}
	return semver.Compare(v, limit) < 0, true
}

// semverOf adds the "v" x/mod/semver requires; "" means not a valid version.
func semverOf(v string) string {
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	if !semver.IsValid(v) {
		return ""
	}
	return v
}

// handleExposurePackages says which artifacts contain a package, what runs now
// and what ever ran. It is inventory: VEX does not apply.
// GET /api/v1/exposure/packages?purl=pkg:npm/lodash&below=4.17.21
func (s *Server) handleExposurePackages(w http.ResponseWriter, r *http.Request) {
	orgID, ok := principalOrg(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	purl := r.URL.Query().Get("purl")
	if !strings.HasPrefix(purl, "pkg:") || len(purl) > maxPackagePurlBytes || strings.ContainsRune(purl, 0) {
		http.Error(w, "purl must start with pkg: and be at most 512 bytes", http.StatusBadRequest)
		return
	}
	out := packageExposure{Purl: purl, Artifacts: []packageArtifact{}, Warnings: []string{}}
	limit := ""
	if raw := r.URL.Query().Get("below"); raw != "" {
		if limit = semverOf(raw); limit == "" {
			out.Warnings = append(out.Warnings, "below is not a semantic version and was ignored")
		}
	}
	if err := s.packageArtifacts(r, orgID, limit, &out); err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) packageArtifacts(r *http.Request, orgID uuid.UUID, limit string, out *packageExposure) error {
	ctx, q := r.Context(), s.q(r.Context())
	// scanEach keeps the rows.Err check next to every loop.
	scanEach := func(scan func(*sql.Rows) error, query string, args ...any) error {
		rows, err := q.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := scan(rows); err != nil {
				return err
			}
		}
		return rows.Err()
	}

	// Scoped npm names are written both as /@scope and /%40scope.
	encoded := strings.Replace(out.Purl, "/@", "/%40", 1)
	index := map[string]int{}
	uncomparable := false
	if err := scanEach(func(rows *sql.Rows) error {
		var sha, purl string
		if err := rows.Scan(&sha, &purl); err != nil {
			return err
		}
		version := ""
		if p, err := packageurl.FromString(purl); err == nil {
			version = p.Version
		}
		keep, comparable := true, true
		if limit != "" {
			keep, comparable = below(version, limit)
		}
		if !keep {
			return nil
		}
		i, seen := index[sha]
		if !seen {
			if len(out.Artifacts) == maxPackageArtifacts {
				out.Truncated = true
				return nil
			}
			i = len(out.Artifacts)
			index[sha] = i
			out.Artifacts = append(out.Artifacts, packageArtifact{ArtifactSHA256: sha,
				RunningNow: []packageRunning{}, EverRan: []packageRan{}})
		}
		uncomparable = uncomparable || !comparable
		out.Artifacts[i].Components = append(out.Artifacts[i].Components, packageComponent{Purl: purl, Version: version})
		return nil
	}, `SELECT DISTINCT artifact_sha256, purl FROM sbom_components
		WHERE org_id = $1 AND (purl = $2 OR starts_with(purl, $2 || '@') OR purl = $3 OR starts_with(purl, $3 || '@'))
		ORDER BY artifact_sha256, purl`, orgID, out.Purl, encoded); err != nil {
		return err
	}
	if uncomparable {
		out.Warnings = append(out.Warnings, "some component versions could not be compared with below and are included")
	}
	if len(out.Artifacts) == 0 {
		return nil
	}
	shas := make([]string, 0, len(index))
	for sha := range index {
		shas = append(shas, sha)
	}

	if err := scanEach(func(rows *sql.Rows) error {
		var sha, name string
		if err := rows.Scan(&sha, &name); err != nil {
			return err
		}
		out.Artifacts[index[sha]].ArtifactName = name
		return nil
	}, `SELECT a.sha256, a.name FROM artifacts a WHERE a.org_id = $1 AND a.sha256 = ANY($2)`, orgID, pq.Array(shas)); err != nil {
		return err
	}
	if err := scanEach(func(rows *sql.Rows) error {
		var sha string
		var e packageRunning
		if err := rows.Scan(&sha, &e.EnvironmentID, &e.Environment, &e.Tier, &e.Service); err != nil {
			return err
		}
		out.Artifacts[index[sha]].RunningNow = append(out.Artifacts[index[sha]].RunningNow, e)
		return nil
	}, `WITH latest AS (`+latestSnapshotsSQL+`)
		SELECT DISTINCT sa.artifact_sha256, e.id, e.name, COALESCE(e.tier, ''), sa.service_name
		FROM latest l
		JOIN environments e ON e.id = l.environment_id AND e.org_id = $1
		JOIN snapshot_artifacts sa ON sa.snapshot_id = l.snapshot_id
		WHERE sa.artifact_sha256 = ANY($2)
		ORDER BY 1, 3, 5`, orgID, pq.Array(shas)); err != nil {
		return err
	}
	// History covers archived environments too.
	return scanEach(func(rows *sql.Rows) error {
		var sha string
		var e packageRan
		if err := rows.Scan(&sha, &e.EnvironmentID, &e.Environment, &e.Tier, &e.FirstSeenAt, &e.LastSeenAt); err != nil {
			return err
		}
		e.FirstSeenAt, e.LastSeenAt = e.FirstSeenAt.UTC(), e.LastSeenAt.UTC()
		out.Artifacts[index[sha]].EverRan = append(out.Artifacts[index[sha]].EverRan, e)
		return nil
	}, `SELECT sa.artifact_sha256, e.id, e.name, COALESCE(e.tier, ''), min(es.created_at), max(es.created_at)
		FROM environments e
		JOIN environment_snapshots es ON es.environment_id = e.id
		JOIN snapshot_artifacts sa ON sa.snapshot_id = es.id
		WHERE e.org_id = $1 AND sa.artifact_sha256 = ANY($2)
		GROUP BY sa.artifact_sha256, e.id, e.name, e.tier
		ORDER BY 1, 3`, orgID, pq.Array(shas))
}
