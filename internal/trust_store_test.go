package internal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

const (
	trustTestLocalID       = "+14152222222"
	trustTestRemoteID      = "+14153333333"
	trustTestLocalKey      = "0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868"
	trustTestRemoteKey     = "05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b"
	trustTestChangedRemote = "0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868"
)

func TestSignalTrustObserveTOFUPersistsAndRejectsChangedKey(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	storePath := filepath.Join(t.TempDir(), "trust.json")
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{
		StoreRef:       "trust-main",
		Backend:        "local_file",
		StoragePath:    storePath,
		AllowLocalFile: true,
	})

	first := observeTrustForTest(t, "trust-main", "pair://tenant/user-a/user-b", trustTestRemoteKey, "trust_on_first_use")
	if first.Output.GetStatus() != "new_trust" || !first.Output.GetTrusted() || !first.Output.GetCreated() {
		t.Fatalf("first status/trusted/created = %q/%v/%v", first.Output.GetStatus(), first.Output.GetTrusted(), first.Output.GetCreated())
	}
	if first.Output.GetRecordRef() == "" {
		t.Fatal("first record_ref is empty")
	}

	resetSignalTrustStoresForTest(t)
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{
		StoreRef:       "trust-main",
		Backend:        "local_file",
		StoragePath:    storePath,
		AllowLocalFile: true,
	})
	second := observeTrustForTest(t, "trust-main", "pair://tenant/user-a/user-b", trustTestRemoteKey, "trust_on_first_use")
	if second.Output.GetStatus() != "trusted" || !second.Output.GetTrusted() || second.Output.GetCreated() {
		t.Fatalf("second status/trusted/created = %q/%v/%v", second.Output.GetStatus(), second.Output.GetTrusted(), second.Output.GetCreated())
	}
	if second.Output.GetRecordRef() != first.Output.GetRecordRef() {
		t.Fatalf("record_ref changed after reload: %q != %q", second.Output.GetRecordRef(), first.Output.GetRecordRef())
	}

	_, err := ExecuteSignalTrustObserve(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustObserveConfig, *contracts.SignalTrustObserveInput]{
		Config: &contracts.SignalTrustObserveConfig{StoreRef: "trust-main", Policy: "trust_on_first_use", Version: 1, Iterations: 5200},
		Input:  trustObserveInput("pair://tenant/user-a/user-b", trustTestChangedRemote, ""),
	})
	if err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("expected changed trust error, got %v", err)
	}

	afterReject := observeTrustForTest(t, "trust-main", "pair://tenant/user-a/user-b", trustTestRemoteKey, "require_existing")
	if afterReject.Output.GetRecordRef() != first.Output.GetRecordRef() {
		t.Fatalf("changed-key rejection mutated record_ref: %q != %q", afterReject.Output.GetRecordRef(), first.Output.GetRecordRef())
	}
}

func TestSignalTrustObserveRequireExistingRejectsMissingTrust(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{StoreRef: "trust-main", Backend: "memory"})

	_, err := ExecuteSignalTrustObserve(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustObserveConfig, *contracts.SignalTrustObserveInput]{
		Config: &contracts.SignalTrustObserveConfig{StoreRef: "trust-main", Policy: "require_existing", Version: 1, Iterations: 5200},
		Input:  trustObserveInput("pair://missing", trustTestRemoteKey, ""),
	})
	if err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("expected missing trust error, got %v", err)
	}
}

func TestSignalTrustObservePinExpectedRejectsMismatch(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{StoreRef: "trust-main", Backend: "memory"})

	_, err := ExecuteSignalTrustObserve(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustObserveConfig, *contracts.SignalTrustObserveInput]{
		Config: &contracts.SignalTrustObserveConfig{
			StoreRef:        "trust-main",
			Policy:          "pin_expected",
			Version:         1,
			Iterations:      5200,
			ExpectedDisplay: "000000",
		},
		Input: trustObserveInput("pair://pinned", trustTestRemoteKey, ""),
	})
	if err == nil || !strings.Contains(err.Error(), "expected_mismatch") {
		t.Fatalf("expected expected_mismatch error, got %v", err)
	}
}

func TestSignalTrustStoreRejectsCorruptLocalFileAndProductionLocalFile(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	dir := t.TempDir()
	corruptPath := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte(`{"schema_version":1,"state":{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	corrupt := newSignalTrustStoreModule("corrupt", &contracts.SignalTrustStoreConfig{
		StoreRef:       "corrupt",
		Backend:        "local_file",
		StoragePath:    corruptPath,
		AllowLocalFile: true,
	})
	if err := corrupt.Init(); err == nil || !strings.Contains(err.Error(), "decode") {
		t.Fatalf("expected corrupt storage error, got %v", err)
	}

	production := newSignalTrustStoreModule("prod", &contracts.SignalTrustStoreConfig{
		StoreRef:         "prod",
		Backend:          "local_file",
		StoragePath:      filepath.Join(dir, "prod.json"),
		AllowLocalFile:   true,
		ProductionPolicy: true,
	})
	if err := production.Init(); err == nil || !strings.Contains(err.Error(), "production policy") {
		t.Fatalf("expected production policy error, got %v", err)
	}
}

func TestSignalTrustStoreAuditsPersistentDecisions(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "trust.audit.jsonl")
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{
		StoreRef:       "trust-main",
		Backend:        "local_file",
		StoragePath:    filepath.Join(dir, "trust.json"),
		AuditPath:      auditPath,
		AllowLocalFile: true,
	})

	observeTrustForTest(t, "trust-main", "pair://tenant/user-a/user-b", trustTestRemoteKey, "trust_on_first_use")
	observeTrustForTest(t, "trust-main", "pair://tenant/user-a/user-b", trustTestRemoteKey, "trust_on_first_use")
	_, err := ExecuteSignalTrustObserve(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustObserveConfig, *contracts.SignalTrustObserveInput]{
		Config: &contracts.SignalTrustObserveConfig{StoreRef: "trust-main", Policy: "trust_on_first_use", Version: 1, Iterations: 5200},
		Input:  trustObserveInput("pair://tenant/user-a/user-b", trustTestChangedRemote, "reason://changed"),
	})
	if err == nil {
		t.Fatal("expected changed trust error")
	}

	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("audit lines = %d, want 3: %s", len(lines), raw)
	}
	var statuses []string
	for _, line := range lines {
		var entry struct {
			Status    string `json:"status"`
			TrustRef  string `json:"trust_ref"`
			ReasonRef string `json:"reason_ref"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("decode audit line %q: %v", line, err)
		}
		statuses = append(statuses, entry.Status)
		if entry.TrustRef != "pair://tenant/user-a/user-b" {
			t.Fatalf("audit trust_ref = %q", entry.TrustRef)
		}
	}
	if strings.Join(statuses, ",") != "new_trust,trusted,changed" {
		t.Fatalf("audit statuses = %v", statuses)
	}
}

func initTrustStoreForTest(t *testing.T, name string, cfg *contracts.SignalTrustStoreConfig) {
	t.Helper()
	module := newSignalTrustStoreModule(name, cfg)
	if err := module.Init(); err != nil {
		t.Fatalf("init trust store: %v", err)
	}
}

func resetSignalTrustStoresForTest(t *testing.T) {
	t.Helper()
	signalTrustStoresMu.Lock()
	signalTrustStores = map[string]*signalTrustStore{}
	signalTrustStoresMu.Unlock()
	t.Cleanup(func() {
		signalTrustStoresMu.Lock()
		signalTrustStores = map[string]*signalTrustStore{}
		signalTrustStoresMu.Unlock()
	})
}

func observeTrustForTest(t *testing.T, storeRef, trustRef, remoteKey, policy string) *sdk.TypedStepResult[*contracts.SignalTrustObserveOutput] {
	t.Helper()
	got, err := ExecuteSignalTrustObserve(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustObserveConfig, *contracts.SignalTrustObserveInput]{
		Config: &contracts.SignalTrustObserveConfig{StoreRef: storeRef, Policy: policy, Version: 1, Iterations: 5200},
		Input:  trustObserveInput(trustRef, remoteKey, ""),
	})
	if err != nil {
		t.Fatalf("ExecuteSignalTrustObserve: %v", err)
	}
	return got
}

func trustObserveInput(trustRef, remoteKey, reasonRef string) *contracts.SignalTrustObserveInput {
	return &contracts.SignalTrustObserveInput{
		TrustRef:  trustRef,
		LocalId:   trustTestLocalID,
		LocalKey:  trustTestLocalKey,
		RemoteId:  trustTestRemoteID,
		RemoteKey: remoteKey,
		ReasonRef: reasonRef,
	}
}
