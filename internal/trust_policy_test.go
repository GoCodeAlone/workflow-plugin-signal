package internal

import (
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
