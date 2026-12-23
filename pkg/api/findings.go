package api

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"strings"
	"unicode/utf8"

	"fides/pkg/evidence"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// clampBytes keeps s within max bytes. A truncated value ends in a hash of the
// whole one, so two long values sharing a prefix stay distinct.
func clampBytes(s string, max int) string {
	s = strings.ReplaceAll(s, "\x00", "") // Postgres text cannot hold NUL
	if len(s) <= max {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	suffix := fmt.Sprintf("~%x", sum[:8])
	cut := max - len(suffix)
	for !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

// findingRows turns a scan payload into one row per (id, purl, package), sorted
// by that key so concurrent ingests lock rows in the same order. No value it
// returns can violate a vulnerability_findings column.
func findingRows(payload string) ([]evidence.Vulnerability, error) {
	var parsed struct {
		Vulnerabilities []evidence.Vulnerability `json:"vulnerabilities"`
		Findings        []string                 `json:"findings"`
	}
	if err := json.Unmarshal([]byte(payload), &parsed); err != nil {
		return nil, err
	}
	vulns := parsed.Vulnerabilities
	if len(vulns) == 0 {
		// Legacy payloads: "CRITICAL: CVE-...", as persistVulnerabilities reads them.
		for _, f := range parsed.Findings {
			severity := ""
			if i := strings.IndexByte(f, ':'); i > 0 && i <= 12 {
				severity = f[:i]
			}
			vulns = append(vulns, evidence.Vulnerability{ID: cveRe.FindString(f), Severity: severity})
		}
	}

	merged := map[[3]string]*evidence.Vulnerability{}
	for _, v := range vulns {
		v.ID = clampBytes(v.ID, 128)
		if v.ID == "" {
			continue
		}
		v.PURL = clampBytes(v.PURL, 512)
		v.Package = clampBytes(v.Package, 255)
		v.Installed = clampBytes(v.Installed, 100)
		v.Fixed = clampBytes(v.Fixed, 255)
		v.Rule = clampBytes(v.Rule, 255)
		v.Severity = evidence.NormalizeSeverity(v.Severity)
		if v.CVSS != nil && (*v.CVSS < 0 || *v.CVSS > 10) {
			v.CVSS = nil
		}
		for i := range v.Aliases {
			v.Aliases[i] = clampBytes(v.Aliases[i], 128)
		}
		key := [3]string{v.ID, v.PURL, v.Package}
		m := merged[key]
		if m == nil {
			merged[key] = &v
			continue
		}
		if severityRank(v.Severity) > severityRank(m.Severity) {
			m.Severity = v.Severity
		}
		if v.CVSS != nil && (m.CVSS == nil || *v.CVSS > *m.CVSS) {
			m.CVSS = v.CVSS
		}
		m.Aliases = append(m.Aliases, v.Aliases...)
		m.Installed = cmp.Or(m.Installed, v.Installed)
		m.Fixed = cmp.Or(m.Fixed, v.Fixed)
		m.Rule = cmp.Or(m.Rule, v.Rule)
	}

	rows := make([]evidence.Vulnerability, 0, len(merged))
	for _, m := range merged {
		slices.Sort(m.Aliases)
		// Never nil: a nil array is SQL NULL, and aliases is NOT NULL.
		m.Aliases = append([]string{}, slices.Compact(m.Aliases)...)
		rows = append(rows, *m)
	}
	slices.SortFunc(rows, func(a, b evidence.Vulnerability) int {
		return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.PURL, b.PURL), cmp.Compare(a.Package, b.Package))
	})
	return rows, nil
}

// persistFindings upserts the normalized findings of a scan attestation. A
// payload that does not decode is logged and ignored.
func (s *Server) persistFindings(ctx context.Context, orgID uuid.UUID, artifactSHA string, attestationID uuid.UUID, source, payload string) error {
	rows, err := findingRows(payload)
	if err != nil {
		log.Printf("parse vulnerability findings: %v", err)
		return nil
	}
	// shortcut: one statement per finding, batch with unnest if large reports slow ingest.
	for _, v := range rows {
		if _, err := s.q(ctx).ExecContext(ctx,
			`INSERT INTO vulnerability_findings (org_id, artifact_sha256, vuln_id,
				aliases, package_name, package_purl, installed_version,
				fixed_version, severity, cvss, source, rule_id, attestation_id,
				first_seen_at, last_seen_at, status)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,now(),now(),'open')
			 ON CONFLICT (org_id, artifact_sha256, vuln_id, package_purl,
				package_name, source) DO UPDATE SET
				aliases = EXCLUDED.aliases,
				installed_version = EXCLUDED.installed_version,
				fixed_version = EXCLUDED.fixed_version,
				severity = EXCLUDED.severity, cvss = EXCLUDED.cvss,
				rule_id = EXCLUDED.rule_id,
				attestation_id = EXCLUDED.attestation_id,
				last_seen_at = now(), status = 'open'`,
			orgID, artifactSHA, v.ID, pq.Array(v.Aliases), v.Package, v.PURL, v.Installed,
			v.Fixed, v.Severity, v.CVSS, source, v.Rule, attestationID); err != nil {
			return err
		}
	}
	return nil
}
