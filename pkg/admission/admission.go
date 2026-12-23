// Package admission implements a Kubernetes ValidatingAdmissionWebhook that
// rejects Pods whose container image digests are either unregistered in Fides
// (shadow deployments) or registered but non-compliant. With
// FIDES_ADMISSION_STRICT=enforce it also rejects images that are not
// digest-pinned or that have no attestations (#575). It reuses the same
// artifact/compliance model as Fides' drift detection, turning it into a
// deploy-time gate.
package admission

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"github.com/google/uuid"

	"fides/pkg/telemetry"
)

// Mode controls enforcement.
type Mode string

const (
	// ModeEnforce denies non-compliant/shadow workloads.
	ModeEnforce Mode = "enforce"
	// ModeAudit allows everything but attaches warnings (dry-run).
	ModeAudit Mode = "audit"
)

// Strict controls the positive-evidence checks (unpinned, no_evidence).
type Strict string

const (
	// StrictAudit (the default) reports the new checks as would-deny only.
	StrictAudit Strict = "audit"
	// StrictEnforce lets the new checks deny in enforce mode.
	StrictEnforce Strict = "enforce"
	// StrictOff skips the new checks (pre-#575 behaviour).
	StrictOff Strict = "off"
)

// ParseStrict maps FIDES_ADMISSION_STRICT to a Strict. Empty means audit; an
// unknown value also means audit and reports ok=false.
func ParseStrict(s string) (Strict, bool) {
	switch Strict(s) {
	case StrictEnforce, StrictOff:
		return Strict(s), true
	case "", StrictAudit:
		return StrictAudit, true
	}
	return StrictAudit, false
}

// ---- AdmissionReview wire types (admission.k8s.io/v1, minimal subset) ----

type AdmissionReview struct {
	APIVersion string             `json:"apiVersion"`
	Kind       string             `json:"kind"`
	Request    *AdmissionRequest  `json:"request,omitempty"`
	Response   *AdmissionResponse `json:"response,omitempty"`
}

type AdmissionRequest struct {
	UID       string          `json:"uid"`
	Namespace string          `json:"namespace"`
	Object    json.RawMessage `json:"object"`
}

type AdmissionResponse struct {
	UID      string   `json:"uid"`
	Allowed  bool     `json:"allowed"`
	Status   *Status  `json:"status,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

type Status struct {
	Code    int32  `json:"code,omitempty"`
	Message string `json:"message"`
}

// pod is the minimal shape needed to enumerate container images.
type pod struct {
	Spec struct {
		Containers          []container `json:"containers"`
		InitContainers      []container `json:"initContainers"`
		EphemeralContainers []container `json:"ephemeralContainers"`
	} `json:"spec"`
}

type container struct {
	Name  string `json:"name"`
	Image string `json:"image"`
}

// ExtractImages returns every container image referenced by a Pod object.
func ExtractImages(raw json.RawMessage) ([]string, error) {
	var p pod
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("decode pod: %w", err)
	}
	var images []string
	for _, set := range [][]container{p.Spec.InitContainers, p.Spec.Containers, p.Spec.EphemeralContainers} {
		for _, c := range set {
			if c.Image != "" {
				images = append(images, c.Image)
			}
		}
	}
	return images, nil
}

// extractDigest returns the hex sha256 from a digest-pinned image reference
// (e.g. "repo@sha256:abcd..."), or "" if the image is not digest-pinned.
func extractDigest(image string) string {
	const marker = "@sha256:"
	i := strings.Index(image, marker)
	if i < 0 {
		return ""
	}
	hex := image[i+len(marker):]
	// A sha256 digest is 64 lowercase hex chars; strip any trailing tag noise.
	if len(hex) < 64 {
		return ""
	}
	hex = hex[:64]
	for _, r := range hex {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return ""
		}
	}
	return hex
}

// pinnedExactly reports whether the text after the first "@sha256:" is exactly
// a 64-char lowercase hex digest. extractDigest tolerates trailing characters,
// which is kept for the lookup so pre-#575 verdicts do not change.
func pinnedExactly(image string) bool {
	return extractDigest(image) != "" && len(image) == strings.Index(image, "@sha256:")+len("@sha256:")+64
}

// ImageStatus is the Fides view of an image digest.
type ImageStatus struct {
	Registered bool
	Compliant  bool // no failing attestation
	Attested   bool // at least one attestation on the artifact's trail
}

// Checker resolves an image digest's status within a tenant.
type Checker interface {
	CheckImage(ctx context.Context, orgID uuid.UUID, sha256 string) (ImageStatus, error)
}

// Reviewer evaluates a Pod's images against Fides.
type Reviewer struct {
	Checker Checker
	Mode    Mode
	Strict  Strict // zero value acts as StrictAudit
}

// Decision is the outcome of reviewing a set of images.
type Decision struct {
	Allowed   bool
	Message   string
	Warnings  []string
	WouldDeny []WouldDeny
}

// WouldDeny is a check that failed for an image but did not deny it.
type WouldDeny struct {
	Check, Image string
}

const wouldDenySuffix = " (would deny with FIDES_ADMISSION_MODE=enforce and FIDES_ADMISSION_STRICT=enforce)"

// Evaluate checks each image. In enforce mode a shadow or non-compliant image
// denies the pod; so do an image that is not exactly digest-pinned and one
// with no attestations, when Strict is StrictEnforce. A failed check that does
// not deny is a warning and a WouldDeny. StrictOff skips the new checks: an
// un-pinned image then only gets the old warning.
func (rv *Reviewer) Evaluate(ctx context.Context, orgID uuid.UUID, images []string) Decision {
	var reasons, warnings []string
	var would []WouldDeny

	// fail records a failed check: strict marks the #575 checks.
	fail := func(check, img, reason string, strict bool) {
		switch {
		case rv.Mode == ModeEnforce && (!strict || rv.Strict == StrictEnforce):
			reasons = append(reasons, reason)
		case strict:
			warnings = append(warnings, reason+wouldDenySuffix)
			would = append(would, WouldDeny{Check: check, Image: img})
		default:
			warnings = append(warnings, reason)
			would = append(would, WouldDeny{Check: check, Image: img})
		}
	}

	for _, img := range images {
		unpinned := fmt.Sprintf("image %q is not digest-pinned; Fides cannot verify it", img)
		if !pinnedExactly(img) {
			if rv.Strict == StrictOff {
				if extractDigest(img) == "" {
					warnings = append(warnings, unpinned)
				}
			} else {
				fail("unpinned", img, unpinned, true)
			}
		}
		digest := extractDigest(img)
		if digest == "" {
			continue // never reaches the database
		}
		st, err := rv.Checker.CheckImage(ctx, orgID, digest)
		if err != nil {
			if rv.Mode == ModeEnforce {
				return Decision{Allowed: false, Message: fmt.Sprintf("Fides compliance check failed for %q", img), Warnings: warnings, WouldDeny: would}
			}
			warnings = append(warnings, fmt.Sprintf("Fides check errored for %q: %v", img, err))
			continue
		}
		switch {
		case !st.Registered:
			fail("shadow", img, fmt.Sprintf("image %q (sha256:%s) is not registered in Fides (shadow deployment)", img, digest[:12]), false)
		case !st.Compliant:
			fail("noncompliant", img, fmt.Sprintf("image %q is registered but fails Fides compliance", img), false)
		case !st.Attested && rv.Strict != StrictOff:
			fail("no_evidence", img, fmt.Sprintf("image %q is registered but has no attestations in Fides (no positive evidence)", img), true)
		}
	}

	if len(reasons) > 0 {
		return Decision{Allowed: false, Message: "Fides admission denied: " + strings.Join(reasons, "; "), Warnings: warnings, WouldDeny: would}
	}
	return Decision{Allowed: true, Warnings: warnings, WouldDeny: would}
}

// Review reads a Pod from an AdmissionRequest and produces a response.
func (rv *Reviewer) Review(ctx context.Context, orgID uuid.UUID, req *AdmissionRequest) *AdmissionResponse {
	if req == nil {
		return &AdmissionResponse{Allowed: true}
	}
	images, err := ExtractImages(req.Object)
	if err != nil {
		// Fail open on an unparseable object only in audit mode; enforce denies.
		if rv.Mode == ModeEnforce {
			return &AdmissionResponse{UID: req.UID, Allowed: false, Status: &Status{Code: 400, Message: "could not parse pod object"}}
		}
		return &AdmissionResponse{UID: req.UID, Allowed: true, Warnings: []string{"Fides could not parse the pod object"}}
	}
	d := rv.Evaluate(ctx, orgID, images)
	for _, wd := range d.WouldDeny {
		// %q: namespace and image are caller controlled while the webhook token is unset.
		log.Printf("admission: would-deny check=%s namespace=%q image=%q", wd.Check, req.Namespace, wd.Image)
		telemetry.Instance.AdmissionWouldDeny(wd.Check)
	}
	resp := &AdmissionResponse{UID: req.UID, Allowed: d.Allowed, Warnings: d.Warnings}
	if d.Message != "" {
		resp.Status = &Status{Message: d.Message}
	}
	return resp
}
