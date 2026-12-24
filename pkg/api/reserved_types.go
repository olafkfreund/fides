package api

import (
	"github.com/google/uuid"

	"fides/pkg/ai"
	"fides/pkg/auth"
)

// Attestation types the server writes itself, alongside
// SegregationOfDutiesAttestationType (sod.go) and FlagChangedAttestationType
// (flags.go).
const (
	ServiceNowChangeAttestationType = "servicenow-change"
	BranchProtectionAttestationType = "branch-protection"
	CRASubmissionAttestationType    = "cra.submission"
	VulnExposureAttestationType     = "vuln-exposure" // the exposure ledger (#592)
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
	VulnExposureAttestationType:        true,
}

func isReservedAttestationType(t string) bool { return reservedAttestationTypes[t] }

// effectiveAttestationType is the type downstream consumers act on: the
// ServiceNow GRC sink matches controls on the name when type_name is empty.
func effectiveAttestationType(typeName, name string) string {
	if typeName != "" {
		return typeName
	}
	return name
}

// assessmentModel names the LLM for llm_assessments, within its VARCHAR(100)
// model_name column so a long AI_MODEL cannot make the insert fail.
func assessmentModel(c ai.LLMClient) (provider, model string) {
	provider, model = ai.Describe(c)
	if model == "" {
		model = "unspecified"
	}
	if r := []rune(model); len(r) > 100 { // VARCHAR counts characters, not bytes
		model = string(r[:100])
	}
	return provider, model
}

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
