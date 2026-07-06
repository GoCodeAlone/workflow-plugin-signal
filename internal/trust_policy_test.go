package internal

import (
	"fmt"
	"strings"
	"testing"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestSignalTrustPolicyCheckAllowsTrustedAndDeniesChanged(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{StoreRef: "trust-main"})

	trustRef := "pair://tenant/user-a/user-b"
	first := observeTrustForTest(t, "trust-main", trustRef, trustTestRemoteKey, "trust_on_first_use")

	allowed := trustPolicyCheckForTest(t, &contracts.SignalTrustPolicyCheckInput{TrustRef: trustRef})
	if !allowed.Output.GetAllowed() || allowed.Output.GetReason() != "new_trust" || allowed.Output.GetRecordRef() != first.Output.GetRecordRef() {
		t.Fatalf("allowed policy = %+v, want new_trust record %q", allowed.Output, first.Output.GetRecordRef())
	}
	if !strings.HasPrefix(allowed.Output.GetPolicyRef(), "signal-trust-policy://") {
		t.Fatalf("policy_ref = %q", allowed.Output.GetPolicyRef())
	}

	_, err := ExecuteSignalTrustObserve(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustObserveConfig, *contracts.SignalTrustObserveInput]{
		Config: &contracts.SignalTrustObserveConfig{StoreRef: "trust-main", Policy: "require_existing", Version: 1, Iterations: 5200},
		Input:  trustObserveInput(trustRef, trustTestChangedRemote, "reason://changed"),
	})
	if err == nil {
		t.Fatal("expected changed trust error")
	}

	_, err = ExecuteSignalTrustPolicyCheck(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustPolicyCheckConfig, *contracts.SignalTrustPolicyCheckInput]{
		Config: &contracts.SignalTrustPolicyCheckConfig{StoreRef: "trust-main"},
		Input:  &contracts.SignalTrustPolicyCheckInput{TrustRef: trustRef},
	})
	if err == nil || !strings.Contains(err.Error(), "last_status_denied") {
		t.Fatalf("expected enforcing last_status_denied error, got %v", err)
	}

	reportOnly := trustPolicyCheckForTest(t, &contracts.SignalTrustPolicyCheckInput{TrustRef: trustRef, ReportOnly: true})
	if reportOnly.Output.GetAllowed() || reportOnly.Output.GetReason() != "last_status_denied" || reportOnly.Output.GetLastStatus() != "changed" {
		t.Fatalf("report-only policy = %+v, want changed denial", reportOnly.Output)
	}
	rendered := protojson.Format(reportOnly.Output)
	for _, leaked := range []string{"display", "scannable", trustTestRemoteKey, trustTestChangedRemote} {
		if strings.Contains(rendered, leaked) {
			t.Fatalf("policy output exposed raw identity evidence %q: %s", leaked, rendered)
		}
	}

	reset, err := ExecuteSignalTrustReset(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustResetConfig, *contracts.SignalTrustResetInput]{
		Config: &contracts.SignalTrustResetConfig{StoreRef: "trust-main", Policy: "require_existing", Version: 1, Iterations: 5200},
		Input:  trustResetInput(trustRef, trustTestChangedRemote, "approval://reset", first.Output.GetRecordRef()),
	})
	if err != nil {
		t.Fatalf("reset trust: %v", err)
	}
	afterReset := trustPolicyCheckForTest(t, &contracts.SignalTrustPolicyCheckInput{TrustRef: trustRef})
	if !afterReset.Output.GetAllowed() || afterReset.Output.GetReason() != "reset" || afterReset.Output.GetRecordRef() != reset.Output.GetRecordRef() {
		t.Fatalf("policy after reset = %+v, want reset record %q", afterReset.Output, reset.Output.GetRecordRef())
	}
}

func TestSignalTrustPolicyCheckDenialsAndValidation(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{StoreRef: "trust-main"})

	missing := trustPolicyCheckForTest(t, &contracts.SignalTrustPolicyCheckInput{TrustRef: "pair://tenant/missing", ReportOnly: true})
	if missing.Output.GetAllowed() || missing.Output.GetReason() != "missing" {
		t.Fatalf("missing policy = %+v, want missing denial", missing.Output)
	}

	trustRef := "pair://tenant/user-a/user-b"
	first := observeTrustForTest(t, "trust-main", trustRef, trustTestRemoteKey, "trust_on_first_use")
	mismatch := trustPolicyCheckForTest(t, &contracts.SignalTrustPolicyCheckInput{
		TrustRef:          trustRef,
		RequiredRecordRef: "signal-trust://other",
		ReportOnly:        true,
	})
	if mismatch.Output.GetAllowed() || mismatch.Output.GetReason() != "record_mismatch" {
		t.Fatalf("record mismatch policy = %+v", mismatch.Output)
	}

	store, err := lookupSignalTrustStore("trust-main")
	if err != nil {
		t.Fatalf("lookup trust store: %v", err)
	}
	store.mu.Lock()
	store.records[trustRef].LastObservedAtUnix = 1
	store.mu.Unlock()
	stale := trustPolicyCheckForTest(t, &contracts.SignalTrustPolicyCheckInput{
		TrustRef:                  trustRef,
		MaxLastObservedAgeSeconds: 1,
		ReportOnly:                true,
	})
	if stale.Output.GetAllowed() || stale.Output.GetReason() != "stale" {
		t.Fatalf("stale policy = %+v", stale.Output)
	}

	_, err = ExecuteSignalTrustPolicyCheck(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustPolicyCheckConfig, *contracts.SignalTrustPolicyCheckInput]{
		Config: &contracts.SignalTrustPolicyCheckConfig{StoreRef: "trust-main", AllowedLastStatuses: []string{"trusted", "bogus"}},
		Input:  &contracts.SignalTrustPolicyCheckInput{TrustRef: trustRef},
	})
	if err == nil || !strings.Contains(err.Error(), "unsupported trust status") {
		t.Fatalf("expected unsupported status error, got %v", err)
	}

	if first.Output.GetRecordRef() == "" {
		t.Fatal("expected record ref from first trust")
	}
}

func TestSignalTrustPolicyCheckProfiles(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{StoreRef: "trust-main"})

	trustRef := "pair://tenant/profile-a/profile-b"
	first := observeTrustForTest(t, "trust-main", trustRef, trustTestRemoteKey, "trust_on_first_use")

	reportOnly := trustPolicyCheckForTest(t, &contracts.SignalTrustPolicyCheckInput{
		TrustRef:      trustRef,
		PolicyProfile: "established_only",
		ReportOnly:    true,
	})
	if reportOnly.Output.GetAllowed() || reportOnly.Output.GetReason() != "last_status_denied" || reportOnly.Output.GetPolicyProfile() != "established_only" {
		t.Fatalf("established-only new trust policy = %+v, want denied established_only", reportOnly.Output)
	}

	explicitOverride := trustPolicyCheckForTest(t, &contracts.SignalTrustPolicyCheckInput{
		TrustRef:                  trustRef,
		PolicyProfile:             "established_only",
		AllowedLastStatuses:       []string{"new_trust"},
		RequiredRecordRef:         first.Output.GetRecordRef(),
		MaxLastObservedAgeSeconds: 0,
	})
	if !explicitOverride.Output.GetAllowed() || explicitOverride.Output.GetReason() != "new_trust" || explicitOverride.Output.GetPolicyProfile() != "established_only" {
		t.Fatalf("explicit status override policy = %+v, want allowed new_trust", explicitOverride.Output)
	}

	observeTrustForTest(t, "trust-main", trustRef, trustTestRemoteKey, "require_existing")
	allowed := trustPolicyCheckForTest(t, &contracts.SignalTrustPolicyCheckInput{
		TrustRef:      trustRef,
		PolicyProfile: "established_only",
	})
	if !allowed.Output.GetAllowed() || allowed.Output.GetReason() != "trusted" || allowed.Output.GetPolicyProfile() != "established_only" {
		t.Fatalf("established-only trusted policy = %+v, want allowed trusted", allowed.Output)
	}

	reset, err := ExecuteSignalTrustReset(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustResetConfig, *contracts.SignalTrustResetInput]{
		Config: &contracts.SignalTrustResetConfig{StoreRef: "trust-main", Policy: "require_existing", Version: 1, Iterations: 5200},
		Input:  trustResetInput(trustRef, trustTestChangedRemote, "approval://reset", first.Output.GetRecordRef()),
	})
	if err != nil {
		t.Fatalf("reset trust: %v", err)
	}
	resetOnly := trustPolicyCheckForTest(t, &contracts.SignalTrustPolicyCheckInput{
		TrustRef:          trustRef,
		RequiredRecordRef: reset.Output.GetRecordRef(),
		PolicyProfile:     "reset_only",
	})
	if !resetOnly.Output.GetAllowed() || resetOnly.Output.GetReason() != "reset" || resetOnly.Output.GetPolicyProfile() != "reset_only" {
		t.Fatalf("reset-only policy = %+v, want allowed reset", resetOnly.Output)
	}

	_, err = ExecuteSignalTrustPolicyCheck(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustPolicyCheckConfig, *contracts.SignalTrustPolicyCheckInput]{
		Config: &contracts.SignalTrustPolicyCheckConfig{StoreRef: "trust-main"},
		Input:  &contracts.SignalTrustPolicyCheckInput{TrustRef: trustRef, PolicyProfile: "unknown_profile"},
	})
	if err == nil || !strings.Contains(err.Error(), "unsupported trust policy profile") {
		t.Fatalf("expected unsupported profile error, got %v", err)
	}
}

func TestSignalTrustPolicyCheckFreshProfile(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{StoreRef: "trust-main"})

	trustRef := "pair://tenant/fresh-a/fresh-b"
	observeTrustForTest(t, "trust-main", trustRef, trustTestRemoteKey, "trust_on_first_use")
	store, err := lookupSignalTrustStore("trust-main")
	if err != nil {
		t.Fatalf("lookup trust store: %v", err)
	}
	store.mu.Lock()
	store.records[trustRef].LastObservedAtUnix = 1
	store.mu.Unlock()

	stale := trustPolicyCheckForTest(t, &contracts.SignalTrustPolicyCheckInput{
		TrustRef:      trustRef,
		PolicyProfile: "fresh_30d",
		ReportOnly:    true,
	})
	if stale.Output.GetAllowed() || stale.Output.GetReason() != "stale" || stale.Output.GetPolicyProfile() != "fresh_30d" {
		t.Fatalf("fresh_30d stale policy = %+v, want stale denial", stale.Output)
	}

	explicitMaxAgeOverride := trustPolicyCheckForTest(t, &contracts.SignalTrustPolicyCheckInput{
		TrustRef:                  trustRef,
		PolicyProfile:             "fresh_30d",
		MaxLastObservedAgeSeconds: 4294967295,
	})
	if !explicitMaxAgeOverride.Output.GetAllowed() || explicitMaxAgeOverride.Output.GetReason() != "new_trust" || explicitMaxAgeOverride.Output.GetPolicyProfile() != "fresh_30d" {
		t.Fatalf("fresh_30d explicit max-age override = %+v, want allowed new_trust", explicitMaxAgeOverride.Output)
	}
}

func TestSignalTrustPolicyCheckLegacyRecordRequiresOptIn(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{StoreRef: "trust-main"})

	trustRef := "pair://tenant/legacy-a/legacy-b"
	store, err := lookupSignalTrustStore("trust-main")
	if err != nil {
		t.Fatalf("lookup trust store: %v", err)
	}
	store.mu.Lock()
	store.records[trustRef] = &signalTrustRecord{
		TrustRef:            trustRef,
		RecordRef:           "signal-trust://legacy",
		FingerprintSHA256:   signalTrustFingerprintHash("123456", "abcd"),
		FirstObservedAtUnix: 1700000000,
		LastObservedAtUnix:  1700000000,
	}
	store.events = nil
	store.mu.Unlock()

	denied := trustPolicyCheckForTest(t, &contracts.SignalTrustPolicyCheckInput{TrustRef: trustRef, ReportOnly: true})
	if denied.Output.GetAllowed() || denied.Output.GetReason() != "legacy_record_without_history" {
		t.Fatalf("legacy policy = %+v, want denial", denied.Output)
	}
	allowed := trustPolicyCheckForTest(t, &contracts.SignalTrustPolicyCheckInput{TrustRef: trustRef, AllowLegacyRecord: true})
	if !allowed.Output.GetAllowed() || allowed.Output.GetReason() != "legacy_record" {
		t.Fatalf("legacy opt-in policy = %+v, want allowed", allowed.Output)
	}
}

func TestSignalTrustPolicyCheckBatchReportsMixedDecisions(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{StoreRef: "trust-main"})

	trustedRef := "pair://tenant/user-a/user-b"
	changedRef := "pair://tenant/user-a/user-c"
	trusted := observeTrustForTest(t, "trust-main", trustedRef, trustTestRemoteKey, "trust_on_first_use")
	changed := observeTrustForTest(t, "trust-main", changedRef, trustTestRemoteKey, "trust_on_first_use")
	if _, err := ExecuteSignalTrustObserve(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustObserveConfig, *contracts.SignalTrustObserveInput]{
		Config: &contracts.SignalTrustObserveConfig{StoreRef: "trust-main", Policy: "require_existing", Version: 1, Iterations: 5200},
		Input:  trustObserveInput(changedRef, trustTestChangedRemote, "reason://changed"),
	}); err == nil {
		t.Fatal("expected changed trust error")
	}

	got, err := ExecuteSignalTrustPolicyCheckBatch(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustPolicyCheckBatchConfig, *contracts.SignalTrustPolicyCheckBatchInput]{
		Config: &contracts.SignalTrustPolicyCheckBatchConfig{StoreRef: "trust-main"},
		Input: &contracts.SignalTrustPolicyCheckBatchInput{
			ReportOnly: true,
			Subjects: []*contracts.SignalTrustPolicySubject{
				{TrustRef: trustedRef, RequiredRecordRef: trusted.Output.GetRecordRef()},
				{TrustRef: changedRef, RequiredRecordRef: changed.Output.GetRecordRef()},
				{TrustRef: "pair://tenant/missing"},
			},
		},
	})
	if err != nil {
		t.Fatalf("ExecuteSignalTrustPolicyCheckBatch: %v", err)
	}
	if got.Output.GetAllAllowed() {
		t.Fatalf("batch all_allowed = true, want false: %+v", got.Output)
	}
	if got.Output.GetAllowedCount() != 1 || got.Output.GetDeniedCount() != 2 {
		t.Fatalf("batch counts = allowed %d denied %d, want 1/2", got.Output.GetAllowedCount(), got.Output.GetDeniedCount())
	}
	decisions := got.Output.GetDecisions()
	if len(decisions) != 3 {
		t.Fatalf("decision count = %d, want 3", len(decisions))
	}
	if !decisions[0].GetAllowed() || decisions[0].GetReason() != "new_trust" || decisions[0].GetRecordRef() != trusted.Output.GetRecordRef() {
		t.Fatalf("first decision = %+v, want allowed new_trust", decisions[0])
	}
	if decisions[1].GetAllowed() || decisions[1].GetReason() != "last_status_denied" || decisions[1].GetLastStatus() != "changed" {
		t.Fatalf("second decision = %+v, want changed denial", decisions[1])
	}
	if decisions[2].GetAllowed() || decisions[2].GetReason() != "missing" || decisions[2].GetTrustRef() != "pair://tenant/missing" {
		t.Fatalf("third decision = %+v, want missing denial", decisions[2])
	}
	if !strings.HasPrefix(got.Output.GetBatchPolicyRef(), "signal-trust-policy-batch://") {
		t.Fatalf("batch_policy_ref = %q", got.Output.GetBatchPolicyRef())
	}
	allAllowed, err := ExecuteSignalTrustPolicyCheckBatch(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustPolicyCheckBatchConfig, *contracts.SignalTrustPolicyCheckBatchInput]{
		Config: &contracts.SignalTrustPolicyCheckBatchConfig{StoreRef: "trust-main"},
		Input: &contracts.SignalTrustPolicyCheckBatchInput{Subjects: []*contracts.SignalTrustPolicySubject{
			{TrustRef: trustedRef, RequiredRecordRef: trusted.Output.GetRecordRef()},
		}},
	})
	if err != nil {
		t.Fatalf("all-allowed batch policy: %v", err)
	}
	if !allAllowed.Output.GetAllAllowed() || allAllowed.Output.GetAllowedCount() != 1 || allAllowed.Output.GetDeniedCount() != 0 {
		t.Fatalf("all-allowed batch = %+v, want one allowed decision", allAllowed.Output)
	}
	rendered := protojson.Format(got.Output)
	for _, leaked := range []string{"display", "scannable", trustTestRemoteKey, trustTestChangedRemote} {
		if strings.Contains(rendered, leaked) {
			t.Fatalf("batch output exposed raw identity evidence %q: %s", leaked, rendered)
		}
	}
}

func TestSignalTrustPolicyCheckBatchProfiles(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{StoreRef: "trust-main"})

	trustedRef := "pair://tenant/batch-profile-a/batch-profile-b"
	newRef := "pair://tenant/batch-profile-a/batch-profile-c"
	trusted := observeTrustForTest(t, "trust-main", trustedRef, trustTestRemoteKey, "trust_on_first_use")
	newTrust := observeTrustForTest(t, "trust-main", newRef, trustTestRemoteKey, "trust_on_first_use")
	observeTrustForTest(t, "trust-main", trustedRef, trustTestRemoteKey, "require_existing")

	got, err := ExecuteSignalTrustPolicyCheckBatch(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustPolicyCheckBatchConfig, *contracts.SignalTrustPolicyCheckBatchInput]{
		Config: &contracts.SignalTrustPolicyCheckBatchConfig{StoreRef: "trust-main", PolicyProfile: "established_only"},
		Input: &contracts.SignalTrustPolicyCheckBatchInput{
			ReportOnly: true,
			Subjects: []*contracts.SignalTrustPolicySubject{
				{TrustRef: trustedRef, RequiredRecordRef: trusted.Output.GetRecordRef()},
				{TrustRef: newRef, RequiredRecordRef: newTrust.Output.GetRecordRef()},
			},
		},
	})
	if err != nil {
		t.Fatalf("ExecuteSignalTrustPolicyCheckBatch: %v", err)
	}
	if got.Output.GetAllAllowed() || got.Output.GetAllowedCount() != 1 || got.Output.GetDeniedCount() != 1 || got.Output.GetPolicyProfile() != "established_only" {
		t.Fatalf("established-only batch = %+v, want one allowed and one denied", got.Output)
	}
	if got.Output.GetDecisions()[0].GetPolicyProfile() != "established_only" || got.Output.GetDecisions()[1].GetPolicyProfile() != "established_only" {
		t.Fatalf("batch decisions missing policy profiles: %+v", got.Output.GetDecisions())
	}
	if got.Output.GetDecisions()[1].GetAllowed() || got.Output.GetDecisions()[1].GetReason() != "last_status_denied" {
		t.Fatalf("second decision = %+v, want new-trust denied by established_only", got.Output.GetDecisions()[1])
	}

	override, err := ExecuteSignalTrustPolicyCheckBatch(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustPolicyCheckBatchConfig, *contracts.SignalTrustPolicyCheckBatchInput]{
		Config: &contracts.SignalTrustPolicyCheckBatchConfig{StoreRef: "trust-main", PolicyProfile: "established_only"},
		Input: &contracts.SignalTrustPolicyCheckBatchInput{
			Subjects: []*contracts.SignalTrustPolicySubject{
				{TrustRef: trustedRef, RequiredRecordRef: trusted.Output.GetRecordRef()},
				{TrustRef: newRef, RequiredRecordRef: newTrust.Output.GetRecordRef(), PolicyProfile: "allow_new"},
			},
		},
	})
	if err != nil {
		t.Fatalf("batch profile override: %v", err)
	}
	if !override.Output.GetAllAllowed() || override.Output.GetAllowedCount() != 2 || override.Output.GetDecisions()[1].GetPolicyProfile() != "allow_new" {
		t.Fatalf("batch subject override = %+v, want all allowed with allow_new subject", override.Output)
	}
}

func TestSignalTrustPolicyCheckBatchFailClosedAndValidation(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{StoreRef: "trust-main"})

	trustRef := "pair://tenant/user-a/user-b"
	observeTrustForTest(t, "trust-main", trustRef, trustTestRemoteKey, "trust_on_first_use")
	_, err := ExecuteSignalTrustPolicyCheckBatch(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustPolicyCheckBatchConfig, *contracts.SignalTrustPolicyCheckBatchInput]{
		Config: &contracts.SignalTrustPolicyCheckBatchConfig{StoreRef: "trust-main"},
		Input: &contracts.SignalTrustPolicyCheckBatchInput{Subjects: []*contracts.SignalTrustPolicySubject{
			{TrustRef: trustRef},
			{TrustRef: "pair://tenant/missing"},
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "pair://tenant/missing: missing") {
		t.Fatalf("expected fail-closed missing denial, got %v", err)
	}

	_, err = ExecuteSignalTrustPolicyCheckBatch(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustPolicyCheckBatchConfig, *contracts.SignalTrustPolicyCheckBatchInput]{
		Config: &contracts.SignalTrustPolicyCheckBatchConfig{StoreRef: "trust-main"},
		Input:  &contracts.SignalTrustPolicyCheckBatchInput{},
	})
	if err == nil || !strings.Contains(err.Error(), "at least one check") {
		t.Fatalf("expected empty batch validation error, got %v", err)
	}

	_, err = ExecuteSignalTrustPolicyCheckBatch(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustPolicyCheckBatchConfig, *contracts.SignalTrustPolicyCheckBatchInput]{
		Config: &contracts.SignalTrustPolicyCheckBatchConfig{StoreRef: "trust-main"},
		Input: &contracts.SignalTrustPolicyCheckBatchInput{Subjects: []*contracts.SignalTrustPolicySubject{
			{TrustRef: ""},
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "trust_ref is required") {
		t.Fatalf("expected missing trust_ref validation error, got %v", err)
	}

	_, err = ExecuteSignalTrustPolicyCheckBatch(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustPolicyCheckBatchConfig, *contracts.SignalTrustPolicyCheckBatchInput]{
		Config: &contracts.SignalTrustPolicyCheckBatchConfig{StoreRef: "trust-main"},
		Input: &contracts.SignalTrustPolicyCheckBatchInput{Subjects: []*contracts.SignalTrustPolicySubject{
			{TrustRef: trustRef},
			{TrustRef: trustRef},
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "duplicate trust_ref") {
		t.Fatalf("expected duplicate trust_ref validation error, got %v", err)
	}

	tooMany := make([]*contracts.SignalTrustPolicySubject, 101)
	for i := range tooMany {
		tooMany[i] = &contracts.SignalTrustPolicySubject{TrustRef: fmt.Sprintf("pair://tenant/%03d", i)}
	}
	_, err = ExecuteSignalTrustPolicyCheckBatch(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustPolicyCheckBatchConfig, *contracts.SignalTrustPolicyCheckBatchInput]{
		Config: &contracts.SignalTrustPolicyCheckBatchConfig{StoreRef: "trust-main"},
		Input:  &contracts.SignalTrustPolicyCheckBatchInput{Subjects: tooMany},
	})
	if err == nil || !strings.Contains(err.Error(), "at most 100 subjects") {
		t.Fatalf("expected oversized batch validation error, got %v", err)
	}
}

func trustPolicyCheckForTest(t *testing.T, input *contracts.SignalTrustPolicyCheckInput) *sdk.TypedStepResult[*contracts.SignalTrustPolicyCheckOutput] {
	t.Helper()
	got, err := ExecuteSignalTrustPolicyCheck(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustPolicyCheckConfig, *contracts.SignalTrustPolicyCheckInput]{
		Config: &contracts.SignalTrustPolicyCheckConfig{StoreRef: "trust-main"},
		Input:  input,
	})
	if err != nil {
		t.Fatalf("ExecuteSignalTrustPolicyCheck: %v", err)
	}
	return got
}
