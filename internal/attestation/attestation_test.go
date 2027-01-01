package attestation

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

func activeRegistration() store.AgentRegistration {
	return store.AgentRegistration{
		AgentID:             "support-triage",
		Owner:               "support-platform",
		AllowedScopes:       []string{"mcp:tools:read", "mcp:tools:call"},
		Version:             "1.2.3",
		ImageDigest:         "sha256:" + strings.Repeat("a", 64),
		WorkloadIdentity:    "spiffe://example.test/ns/support/sa/support-triage",
		PublicKeyThumbprint: strings.Repeat("b", 43),
		ClientID:            "support-client",
		Status:              store.AgentActive,
		ReviewExpiresAt:     time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}
}

func TestParseRequirements(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		raw   string
		want  string
		valid bool
	}{
		"single":              {raw: "client_id", want: "client_id", valid: true},
		"several":             {raw: "client_id, workload_identity,dpop_key", want: "client_id,workload_identity,dpop_key", valid: true},
		"duplicate collapses": {raw: "client_id,client_id", want: "client_id", valid: true},
		"none":                {raw: "none", want: "", valid: true},
		"empty":               {raw: "", valid: false},
		"unknown":             {raw: "client_id,dna", valid: false},
		"none combined":       {raw: "none,client_id", valid: false},
		"empty entry":         {raw: "client_id,", valid: false},
	} {
		got, err := ParseRequirements(test.raw)
		if (err == nil) != test.valid {
			t.Errorf("%s: ParseRequirements() error = %v, valid = %v", name, err, test.valid)
			continue
		}
		if test.valid && strings.Join(got, ",") != test.want {
			t.Errorf("%s: ParseRequirements() = %v, want %q", name, got, test.want)
		}
	}
}

func TestCheckLifecycle(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	registration := activeRegistration()
	if err := CheckLifecycle(registration, now); err != nil {
		t.Fatalf("CheckLifecycle(active) error = %v", err)
	}
	for status, want := range map[store.AgentStatus]error{
		store.AgentSuspended:       ErrNotActive,
		store.AgentRetired:         ErrNotActive,
		store.AgentStatus("other"): ErrNotActive,
	} {
		registration.Status = status
		if err := CheckLifecycle(registration, now); !errors.Is(err, want) {
			t.Errorf("status %s: error = %v, want %v", status, err, want)
		}
	}
	registration = activeRegistration()
	registration.ReviewExpiresAt = now
	if err := CheckLifecycle(registration, now); !errors.Is(err, ErrReviewExpired) {
		t.Errorf("review at now: error = %v, want ErrReviewExpired", err)
	}
}

func TestCheckEvidenceAndScopes(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	good := Evidence{
		ClientID:            "support-client",
		DPoPJKT:             strings.Repeat("b", 43),
		CertificateURISANs:  []string{"spiffe://example.test/ns/support/sa/support-triage"},
		CertificateDNSNames: []string{"support-triage.example.test"},
		CertificateSubject:  "CN=support-triage",
		Scopes:              []string{"mcp:tools:read"},
	}
	registration := activeRegistration()
	result, err := Check(registration, []string{EvidenceClientID, EvidenceWorkloadIdentity, EvidenceDPoPKey}, good, now)
	if err != nil {
		t.Fatalf("Check(valid) error = %v", err)
	}
	if len(result.Verified) != 3 || result.Registration.AgentID != registration.AgentID {
		t.Fatalf("Check(valid) result = %+v", result)
	}

	for name, test := range map[string]struct {
		registration store.AgentRegistration
		evidence     Evidence
		want         error
	}{
		"client missing":    {store.AgentRegistration{AgentID: "a", Owner: "o", Status: store.AgentActive, WorkloadIdentity: registration.WorkloadIdentity}, Evidence{ClientID: "support-client"}, ErrEvidenceMissing},
		"client mismatch":   {registration, Evidence{ClientID: "other"}, ErrEvidenceMismatch},
		"identity missing":  {withWorkload("", registration), good, ErrEvidenceMissing},
		"identity mismatch": {registration, Evidence{CertificateURISANs: []string{"spiffe://other"}}, ErrEvidenceMismatch},
		"dpop missing":      {withThumbprint("", registration), good, ErrEvidenceMissing},
		"dpop mismatch":     {registration, Evidence{DPoPJKT: strings.Repeat("c", 43)}, ErrEvidenceMismatch},
		"dpop absent":       {registration, Evidence{}, ErrEvidenceMismatch},
		"scope outside":     {registration, Evidence{ClientID: good.ClientID, Scopes: []string{"admin"}}, ErrScopeNotAllowed},
	} {
		requirements := []string{EvidenceClientID}
		switch name {
		case "identity missing", "identity mismatch":
			requirements = []string{EvidenceWorkloadIdentity}
		case "dpop missing", "dpop mismatch", "dpop absent":
			requirements = []string{EvidenceDPoPKey}
		case "scope outside":
			requirements = nil
		}
		_, err := Check(test.registration, requirements, test.evidence, now)
		if !errors.Is(err, test.want) {
			t.Errorf("%s: Check() error = %v, want %v", name, err, test.want)
		}
	}
	// DNS name and subject are alternative workload identity matchers.
	for name, evidence := range map[string]Evidence{
		"dns":     {CertificateDNSNames: []string{registration.WorkloadIdentity}},
		"subject": {CertificateSubject: registration.WorkloadIdentity},
	} {
		if _, err := Check(registration, []string{EvidenceWorkloadIdentity}, evidence, now); err != nil {
			t.Errorf("%s: Check() error = %v", name, err)
		}
	}
}

func withWorkload(identity string, registration store.AgentRegistration) store.AgentRegistration {
	registration.WorkloadIdentity = identity
	return registration
}

func withThumbprint(thumbprint string, registration store.AgentRegistration) store.AgentRegistration {
	registration.PublicKeyThumbprint = thumbprint
	return registration
}

func TestPreflightAndFilterScopes(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	registration := activeRegistration()
	if err := Preflight(registration, []string{EvidenceClientID, EvidenceWorkloadIdentity, EvidenceDPoPKey}, "support-client", now); err != nil {
		t.Errorf("Preflight(valid) error = %v", err)
	}
	if err := Preflight(registration, []string{EvidenceClientID}, "other", now); !errors.Is(err, ErrEvidenceMismatch) {
		t.Errorf("Preflight(other client) error = %v, want ErrEvidenceMismatch", err)
	}
	suspended := registration
	suspended.Status = store.AgentSuspended
	if err := Preflight(suspended, nil, "support-client", now); !errors.Is(err, ErrNotActive) {
		t.Errorf("Preflight(suspended) error = %v, want ErrNotActive", err)
	}
	filtered := FilterScopes(registration, []string{"mcp:tools:read", "admin"})
	if strings.Join(filtered, ",") != "mcp:tools:read" {
		t.Errorf("FilterScopes() = %v", filtered)
	}
	unlimited := registration
	unlimited.AllowedScopes = nil
	if got := FilterScopes(unlimited, []string{"anything"}); len(got) != 1 || got[0] != "anything" {
		t.Errorf("FilterScopes(unlimited) = %v", got)
	}
}
