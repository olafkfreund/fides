package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"fides/pkg/db"
	"fides/pkg/events"
	"fides/pkg/vulnfeed"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

const exposureDefaultInterval = time.Hour

// RunExposureMatching matches components against advisories and tracks running
// exposure, at start and then every interval, until ctx is cancelled.
func RunExposureMatching(ctx context.Context, pool *sql.DB, interval time.Duration, now func() time.Time) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := sweepExposure(ctx, pool, now()); err != nil && ctx.Err() == nil {
			log.Printf("exposure matching: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// sweepExposure runs matchOrg for every tenant with components or findings, one
// scoped transaction each. A failing tenant does not stop the others.
func sweepExposure(ctx context.Context, pool *sql.DB, now time.Time) error {
	var orgs []uuid.UUID
	if err := db.WithOrgScope(ctx, pool, "", func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT org_id FROM vuln_match_orgs`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var orgID uuid.UUID
			if err := rows.Scan(&orgID); err != nil {
				return err
			}
			orgs = append(orgs, orgID)
		}
		return rows.Err()
	}); err != nil {
		return fmt.Errorf("list tenants: %w", err)
	}

	var sweepErr error
	for _, orgID := range orgs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := db.WithOrgScope(ctx, pool, orgID.String(), func(tx *sql.Tx) error {
			return matchOrg(ctx, tx, orgID, now)
		}); err != nil {
			sweepErr = errors.Join(sweepErr, fmt.Errorf("tenant %s: %w", orgID, err))
		}
	}
	return sweepErr
}

// ExposureMatchingFromEnv reports whether to start the job, and how often. It
// is its own opt-in on top of the feeds: importing public feeds is not consent
// to match tenants and send events.
func ExposureMatchingFromEnv(feedsOn bool) (time.Duration, bool) {
	if os.Getenv("FIDES_EXPOSURE_MATCH_ENABLED") != "true" {
		return 0, false
	}
	if !feedsOn {
		log.Printf("FIDES_EXPOSURE_MATCH_ENABLED is set but the vulnerability feeds are off (FIDES_VULN_FEEDS): exposure matching not started")
		return 0, false
	}
	interval := exposureDefaultInterval
	if raw := os.Getenv("FIDES_EXPOSURE_MATCH_INTERVAL"); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			interval = d
		} else {
			log.Printf("FIDES_EXPOSURE_MATCH_INTERVAL %q is not a positive duration, using %s", raw, interval)
		}
	}
	return interval, true
}

// matchOrg brings one tenant's feed findings and exposure episodes up to date.
// tx must be scoped to orgID. It does nothing when another replica holds the
// tenant's lock.
// shortcut: one transaction per tenant and one statement per match, batch if a
// large tenant is slow.
func matchOrg(ctx context.Context, tx *sql.Tx, orgID uuid.UUID, now time.Time) error {
	now = now.UTC().Truncate(time.Microsecond) // the precision Postgres keeps
	var locked bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtext('fides-exposure-' || $1::text))`,
		orgID.String()).Scan(&locked); err != nil || !locked {
		return err
	}
	if err := matchFeedFindings(ctx, tx, orgID, now); err != nil {
		return fmt.Errorf("match advisories: %w", err)
	}
	if err := trackExposure(ctx, tx, orgID, now); err != nil {
		return fmt.Errorf("track exposure: %w", err)
	}
	if err := openCRACandidates(ctx, tx, orgID); err != nil {
		return fmt.Errorf("open CRA candidates: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE vuln_match_orgs SET last_matched_at = $2 WHERE org_id = $1`, orgID, now); err != nil {
		return fmt.Errorf("record match run: %w", err)
	}
	return nil
}

type sbomComponent struct{ sha, name, version, purl string }

type feedAdvisory struct {
	id, severity string
	aliases      []string
	cvss         sql.NullFloat64
	modified     time.Time
	withdrawn    bool
	ranges       []vulnfeed.Range
	versions     []string
}

// packageAdvisories returns the advisories for one package, each with all of its
// affected rows merged so that one Match call sees every fix.
func packageAdvisories(ctx context.Context, tx *sql.Tx, ecosystem, name string) ([]*feedAdvisory, error) {
	rows, err := tx.QueryContext(ctx, `SELECT a.id, a.aliases, a.severity, a.cvss, a.modified,
			a.withdrawn IS NOT NULL, f.ranges, f.versions
		FROM osv_affected f
		JOIN osv_advisories a ON a.id = f.advisory_id AND a.ecosystem = f.ecosystem
		WHERE f.ecosystem = $1 AND f.package_name = $2
		ORDER BY a.id`, ecosystem, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*feedAdvisory
	for rows.Next() {
		var a feedAdvisory
		var raw []byte
		var versions []string
		if err := rows.Scan(&a.id, pq.Array(&a.aliases), &a.severity, &a.cvss, &a.modified,
			&a.withdrawn, &raw, pq.Array(&versions)); err != nil {
			return nil, err
		}
		var ranges []vulnfeed.Range
		if err := json.Unmarshal(raw, &ranges); err != nil {
			return nil, fmt.Errorf("ranges of %s: %w", a.id, err)
		}
		if len(out) == 0 || out[len(out)-1].id != a.id {
			a.aliases = append([]string{}, a.aliases...) // nil would be SQL NULL
			out = append(out, &a)
		}
		m := out[len(out)-1]
		m.ranges = append(m.ranges, ranges...)
		m.versions = append(m.versions, versions...)
	}
	return out, rows.Err()
}

func sbomComponents(ctx context.Context, tx *sql.Tx, orgID uuid.UUID) ([]sbomComponent, error) {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT artifact_sha256, name, version, purl
		FROM sbom_components WHERE org_id = $1 AND purl <> ''`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sbomComponent
	for rows.Next() {
		var c sbomComponent
		if err := rows.Scan(&c.sha, &c.name, &c.version, &c.purl); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// matchFeedFindings writes the findings the local OSV data implies. It touches
// only the job's own rows: source 'osv' without an attestation.
func matchFeedFindings(ctx context.Context, tx *sql.Tx, orgID uuid.UUID, now time.Time) error {
	components, err := sbomComponents(ctx, tx, orgID)
	if err != nil {
		return err
	}
	cache := map[[2]string][]*feedAdvisory{}
	unsupported := 0
	for _, c := range components {
		ecosystem, name, version, ok := vulnfeed.Coordinates(c.purl)
		if !ok {
			unsupported++
			continue
		}
		key := [2]string{ecosystem, name}
		advisories, seen := cache[key]
		if !seen {
			if advisories, err = packageAdvisories(ctx, tx, ecosystem, name); err != nil {
				return err
			}
			cache[key] = advisories
		}
		for _, a := range advisories {
			result, fix := vulnfeed.Match(ecosystem, version, a.ranges, a.versions)
			if result != vulnfeed.Affected || a.withdrawn {
				continue
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO vulnerability_findings (org_id, artifact_sha256, vuln_id,
					aliases, package_name, package_purl, installed_version,
					fixed_version, severity, cvss, source, advisory_revision,
					first_seen_at, last_seen_at, status)
				 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'osv',$11,$12,$12,'open')
				 ON CONFLICT (org_id, artifact_sha256, vuln_id, package_purl,
					package_name, source) DO UPDATE SET
					aliases = EXCLUDED.aliases,
					installed_version = EXCLUDED.installed_version,
					fixed_version = EXCLUDED.fixed_version,
					severity = EXCLUDED.severity, cvss = EXCLUDED.cvss,
					advisory_revision = EXCLUDED.advisory_revision,
					last_seen_at = EXCLUDED.last_seen_at, status = 'open'`,
				orgID, c.sha, a.id, pq.Array(a.aliases), c.name, c.purl, c.version,
				clampBytes(fix, 255), a.severity, a.cvss, a.modified.UTC().Format(time.RFC3339), now); err != nil {
				return err
			}
		}
	}
	if unsupported > 0 {
		// Never the purl or name: they describe the tenant's software.
		log.Printf("exposure matching: org %s: %d components have no supported package coordinates", orgID, unsupported)
	}

	// Withdrawn first, so those rows are not merely resolved. An advisory is
	// withdrawn only when every ecosystem row of its id is.
	if _, err := tx.ExecContext(ctx, `UPDATE vulnerability_findings vf SET status = 'withdrawn'
		WHERE vf.org_id = $1 AND vf.source = 'osv' AND vf.attestation_id IS NULL
		  AND EXISTS (SELECT 1 FROM osv_advisories a WHERE a.id = vf.vuln_id)
		  AND NOT EXISTS (SELECT 1 FROM osv_advisories a WHERE a.id = vf.vuln_id AND a.withdrawn IS NULL)`,
		orgID); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE vulnerability_findings SET status = 'resolved'
		WHERE org_id = $1 AND source = 'osv' AND attestation_id IS NULL
		  AND status = 'open' AND last_seen_at < $2`, orgID, now)
	return err
}

type exposureKey struct {
	env                uuid.UUID
	service, vuln, pkg string
}

type episode struct {
	id, snapshot uuid.UUID
	held         bool
	events.Exposure
}

func (e episode) key() exposureKey {
	return exposureKey{e.EnvironmentID, e.ServiceName, e.VulnID, e.PackageName}
}

// exposureVEXFilter drops findings (alias vf) whose winning VEX statement
// suppresses them. No switch: this job is new, so nothing changes under anyone.
func exposureVEXFilter() string {
	return " AND NOT EXISTS (" + vexSuppressesFinding + ")"
}

// runningExposure is every open package finding on what each live environment
// runs now, one row per episode key.
func runningExposure(ctx context.Context, tx *sql.Tx, orgID uuid.UUID) ([]episode, error) {
	rows, err := tx.QueryContext(ctx, `WITH latest AS (`+latestSnapshotsSQL+`)
		SELECT e.id, l.snapshot_id, sa.service_name, vf.vuln_id, vf.package_name, e.name, COALESCE(e.tier, ''),
			(array_agg(vf.artifact_sha256 ORDER BY sa.started_at DESC NULLS LAST, vf.artifact_sha256))[1],
			bool_or(EXISTS (SELECT 1 FROM kev_entries k WHERE k.cve_id = vf.vuln_id OR k.cve_id = ANY(vf.aliases)))
		FROM latest l
		JOIN environments e ON e.id = l.environment_id AND e.org_id = $1
		JOIN snapshot_artifacts sa ON sa.snapshot_id = l.snapshot_id
		JOIN vulnerability_findings vf ON vf.org_id = $1 AND vf.artifact_sha256 = sa.artifact_sha256
		WHERE vf.status = 'open' AND vf.package_purl <> ''`+exposureVEXFilter()+`
		GROUP BY e.id, l.snapshot_id, sa.service_name, vf.vuln_id, vf.package_name, e.name, e.tier
		ORDER BY e.name, sa.service_name, vf.vuln_id, vf.package_name`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []episode
	for rows.Next() {
		var e episode
		if err := rows.Scan(&e.EnvironmentID, &e.snapshot, &e.ServiceName, &e.VulnID, &e.PackageName,
			&e.EnvironmentName, &e.Tier, &e.ArtifactSHA256, &e.KEV); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// openEpisodes returns the tenant's open rows. held marks a service that runs an
// artifact Fides cannot judge (no digest, or neither SBOM nor findings): its
// episodes must not be reported closed.
func openEpisodes(ctx context.Context, tx *sql.Tx, orgID uuid.UUID) ([]episode, error) {
	rows, err := tx.QueryContext(ctx, `WITH latest AS (`+latestSnapshotsSQL+`)
		SELECT x.id, x.environment_id, x.service_name, x.vuln_id, x.package_name, x.artifact_sha256,
			x.kev, x.opened_at, e.name, COALESCE(e.tier, ''),
			EXISTS (SELECT 1 FROM latest l
				JOIN snapshot_artifacts sa ON sa.snapshot_id = l.snapshot_id
				WHERE l.environment_id = x.environment_id AND sa.service_name = x.service_name
				  AND (sa.artifact_sha256 IS NULL OR (
					NOT EXISTS (SELECT 1 FROM sbom_components sc WHERE sc.org_id = $1
						AND sc.artifact_sha256 = sa.artifact_sha256 AND sc.purl <> '')
					AND NOT EXISTS (SELECT 1 FROM vulnerability_findings vf WHERE vf.org_id = $1
						AND vf.artifact_sha256 = sa.artifact_sha256))))
		FROM exposure_state x
		JOIN environments e ON e.id = x.environment_id AND e.org_id = $1
		WHERE x.org_id = $1 AND x.closed_at IS NULL
		ORDER BY e.name, x.service_name, x.vuln_id, x.package_name`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []episode
	for rows.Next() {
		var e episode
		if err := rows.Scan(&e.id, &e.EnvironmentID, &e.ServiceName, &e.VulnID, &e.PackageName, &e.ArtifactSHA256,
			&e.KEV, &e.OpenedAt, &e.EnvironmentName, &e.Tier, &e.held); err != nil {
			return nil, err
		}
		e.OpenedAt = e.OpenedAt.UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// trackExposure diffs what runs now against the open episodes and queues an
// event for each transition, in the same transaction.
func trackExposure(ctx context.Context, tx *sql.Tx, orgID uuid.UUID, now time.Time) error {
	current, err := runningExposure(ctx, tx, orgID)
	if err != nil {
		return err
	}
	rows, err := openEpisodes(ctx, tx, orgID)
	if err != nil {
		return err
	}
	open := make(map[exposureKey]episode, len(rows))
	for _, e := range rows {
		open[e.key()] = e
	}
	emit := func(eventType string, e episode) error {
		e.At = now
		// The ledger record commits with the state and the event, or none do (#592).
		if err := recordExposureTransition(ctx, tx, orgID, eventType, e.Exposure); err != nil {
			return fmt.Errorf("exposure ledger: %w", err)
		}
		return events.Enqueue(ctx, tx, orgID, eventType, e.Exposure)
	}
	for _, c := range current {
		old, ok := open[c.key()]
		delete(open, c.key())
		listed := c.KEV && !old.KEV
		if ok {
			c.OpenedAt = old.OpenedAt
			c.ExposureID = old.id
			c.KEV = c.KEV || old.KEV // delisting never clears it
			_, err = tx.ExecContext(ctx, `UPDATE exposure_state SET artifact_sha256 = $3, last_snapshot_id = $4, kev = $5
				WHERE org_id = $1 AND id = $2`, orgID, old.id, c.ArtifactSHA256, c.snapshot, c.KEV)
		} else {
			c.OpenedAt = now
			err = tx.QueryRowContext(ctx, `INSERT INTO exposure_state (org_id, environment_id, service_name, vuln_id,
					package_name, artifact_sha256, kev, opened_at, last_snapshot_id)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
				orgID, c.EnvironmentID, c.ServiceName, c.VulnID, c.PackageName, c.ArtifactSHA256, c.KEV, now, c.snapshot,
			).Scan(&c.ExposureID)
		}
		if err != nil {
			return err
		}
		if !ok {
			if err := emit(events.ExposureOpened, c); err != nil {
				return err
			}
		}
		if listed {
			if err := emit(events.ExposureKEVListed, c); err != nil {
				return err
			}
		}
	}
	// Ranged over the query result, not the map, so events keep a stable order.
	for _, e := range rows {
		if _, gone := open[e.key()]; !gone || e.held {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE exposure_state SET closed_at = $3 WHERE org_id = $1 AND id = $2`,
			orgID, e.id, now); err != nil {
			return err
		}
		e.ClosedAt = &now
		e.ExposureID = e.id
		if err := emit(events.ExposureClosed, e); err != nil {
			return err
		}
	}
	return nil
}
