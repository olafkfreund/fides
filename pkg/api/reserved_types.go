package api

import (
	"github.com/google/uuid"

	"fides/pkg/auth"
)

// Attestation types the server writes itself, alongside
// SegregationOfDutiesAttestationType (sod.go) and FlagChangedAttestationType
// (flags.go).
const (
	ServiceNowChangeAttestationType = "servicenow-change"
	BranchProtectionAttestationType = "branch-protection"
	CRASubmissionAttestationType    = "cra.submission"
)

// reservedAttestationTypes are written only by the server's own paths; the
// ingest API rejects them for every caller, Admin included (#569).
// slsa-provenance is deliberately absent: `fides attest slsa` posts it.
var reservedAttestationTypes = map[string]bool{
	SegregationOfDutiesAttestationType: true,
	FlagChangedAttestationType:         true,
	ServiceNowChangeAttestationType:    true,
	BranchProtectionAttestationType:    true,
	CRASubmissionAttestationType:       true,
}

func isReservedAttestationType(t string) bool { return reservedAttestationTypes[t] }

// principalLabel names a caller in audit logs without any credential.
func principalLabel(p *auth.Principal) string {
	switch {
	case p.KeyID != uuid.Nil:
		return "key:" + p.KeyID.String()
	case p.Email != "":
		return p.Kind + ":" + p.Email
	case p.UserID != uuid.Nil:
		return p.Kind + ":" + p.UserID.String()
	default:
		return "static-token"
	}
}
