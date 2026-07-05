package internal

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
	"google.golang.org/protobuf/encoding/protojson"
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

func TestSignalTrustResetRequiresReasonAndExistingTrust(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{StoreRef: "trust-main", Backend: "memory"})

	_, err := ExecuteSignalTrustReset(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustResetConfig, *contracts.SignalTrustResetInput]{
		Config: &contracts.SignalTrustResetConfig{StoreRef: "trust-main", Policy: "require_existing", Version: 1, Iterations: 5200},
		Input:  trustResetInput("pair://missing", trustTestRemoteKey, "", ""),
	})
	if err == nil || !strings.Contains(err.Error(), "reason_ref") {
		t.Fatalf("expected reason_ref error, got %v", err)
	}

	_, err = ExecuteSignalTrustReset(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustResetConfig, *contracts.SignalTrustResetInput]{
		Config: &contracts.SignalTrustResetConfig{StoreRef: "trust-main", Policy: "require_existing", Version: 1, Iterations: 5200},
		Input:  trustResetInput("pair://missing", trustTestRemoteKey, "approval://reset", ""),
	})
	if err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("expected missing trust error, got %v", err)
	}
}

func TestSignalTrustResetRotatesTrustWithCASAndAudit(t *testing.T) {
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

	first := observeTrustForTest(t, "trust-main", "pair://tenant/user-a/user-b", trustTestRemoteKey, "trust_on_first_use")
	firstRecordRef := first.Output.GetRecordRef()
	_, err := ExecuteSignalTrustObserve(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustObserveConfig, *contracts.SignalTrustObserveInput]{
		Config: &contracts.SignalTrustObserveConfig{StoreRef: "trust-main", Policy: "trust_on_first_use", Version: 1, Iterations: 5200},
		Input:  trustObserveInput("pair://tenant/user-a/user-b", trustTestChangedRemote, "reason://changed"),
	})
	if err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("expected changed trust error before reset, got %v", err)
	}

	_, err = ExecuteSignalTrustReset(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustResetConfig, *contracts.SignalTrustResetInput]{
		Config: &contracts.SignalTrustResetConfig{StoreRef: "trust-main", Policy: "require_existing", Version: 1, Iterations: 5200},
		Input:  trustResetInput("pair://tenant/user-a/user-b", trustTestChangedRemote, "", firstRecordRef),
	})
	if err == nil || !strings.Contains(err.Error(), "reason_ref") {
		t.Fatalf("expected reason_ref reset error, got %v", err)
	}

	_, err = ExecuteSignalTrustReset(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustResetConfig, *contracts.SignalTrustResetInput]{
		Config: &contracts.SignalTrustResetConfig{StoreRef: "trust-main", Policy: "require_existing", Version: 1, Iterations: 5200},
		Input:  trustResetInput("pair://tenant/user-a/user-b", trustTestChangedRemote, "approval://reset", "signal-trust://stale"),
	})
	if err == nil || !strings.Contains(err.Error(), "previous_record_ref") {
		t.Fatalf("expected previous_record_ref CAS error, got %v", err)
	}

	reset, err := ExecuteSignalTrustReset(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustResetConfig, *contracts.SignalTrustResetInput]{
		Config: &contracts.SignalTrustResetConfig{StoreRef: "trust-main", Policy: "require_existing", Version: 1, Iterations: 5200},
		Input:  trustResetInput("pair://tenant/user-a/user-b", trustTestChangedRemote, "approval://reset", firstRecordRef),
	})
	if err != nil {
		t.Fatalf("ExecuteSignalTrustReset: %v", err)
	}
	if reset.Output.GetStatus() != "reset" || !reset.Output.GetTrusted() || !reset.Output.GetRotated() {
		t.Fatalf("reset status/trusted/rotated = %q/%v/%v", reset.Output.GetStatus(), reset.Output.GetTrusted(), reset.Output.GetRotated())
	}
	if reset.Output.GetPreviousRecordRef() != firstRecordRef {
		t.Fatalf("previous_record_ref = %q, want %q", reset.Output.GetPreviousRecordRef(), firstRecordRef)
	}
	if reset.Output.GetRecordRef() == "" || reset.Output.GetRecordRef() == firstRecordRef {
		t.Fatalf("record_ref did not rotate: first=%q reset=%q", firstRecordRef, reset.Output.GetRecordRef())
	}
	if reset.Output.GetReasonRef() != "approval://reset" {
		t.Fatalf("reason_ref = %q", reset.Output.GetReasonRef())
	}
	if reset.Output.GetFingerprintSha256() == "" {
		t.Fatal("fingerprint_sha256 is empty")
	}
	rendered := protojson.Format(reset.Output)
	if strings.Contains(rendered, "display") || strings.Contains(rendered, "scannable") {
		t.Fatalf("reset output exposed raw fingerprint fields: %s", rendered)
	}

	afterReset := observeTrustForTest(t, "trust-main", "pair://tenant/user-a/user-b", trustTestChangedRemote, "require_existing")
	if afterReset.Output.GetRecordRef() != reset.Output.GetRecordRef() || afterReset.Output.GetStatus() != "trusted" {
		t.Fatalf("new fingerprint observe = ref %q status %q, want reset ref %q trusted", afterReset.Output.GetRecordRef(), afterReset.Output.GetStatus(), reset.Output.GetRecordRef())
	}
	_, err = ExecuteSignalTrustObserve(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustObserveConfig, *contracts.SignalTrustObserveInput]{
		Config: &contracts.SignalTrustObserveConfig{StoreRef: "trust-main", Policy: "require_existing", Version: 1, Iterations: 5200},
		Input:  trustObserveInput("pair://tenant/user-a/user-b", trustTestRemoteKey, "reason://old"),
	})
	if err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("expected old fingerprint to fail after reset, got %v", err)
	}

	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	var sawReset bool
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var entry struct {
			Status            string `json:"status"`
			ReasonRef         string `json:"reason_ref"`
			RecordRef         string `json:"record_ref"`
			PreviousRecordRef string `json:"previous_record_ref"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("decode audit line %q: %v", line, err)
		}
		if entry.Status == "reset" {
			sawReset = true
			if entry.ReasonRef != "approval://reset" || entry.RecordRef != reset.Output.GetRecordRef() || entry.PreviousRecordRef != firstRecordRef {
				t.Fatalf("reset audit entry = %+v", entry)
			}
		}
	}
	if !sawReset {
		t.Fatalf("missing reset audit entry in %s", raw)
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

func TestSignalTrustStoreObjectBackendRejectsUnsafeConfig(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	storeRoot := filepath.Join(t.TempDir(), "objects")

	for _, tc := range []struct {
		name string
		cfg  *contracts.SignalTrustStoreConfig
	}{
		{
			name: "requires allow flag",
			cfg: &contracts.SignalTrustStoreConfig{
				StoreRef:    "trust-main",
				Backend:     "object_store",
				StoragePath: storeRoot,
			},
		},
		{
			name: "requires storage path",
			cfg: &contracts.SignalTrustStoreConfig{
				StoreRef:                "trust-main",
				Backend:                 "object_store",
				AllowObjectStoreBackend: true,
			},
		},
		{
			name: "production rejects local object store",
			cfg: &contracts.SignalTrustStoreConfig{
				StoreRef:                "trust-main",
				Backend:                 "object_store",
				StoragePath:             storeRoot,
				AllowObjectStoreBackend: true,
				ProductionPolicy:        true,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			module := newSignalTrustStoreModule("trust-main", tc.cfg)
			if err := module.Init(); err == nil {
				t.Fatal("unsafe object trust store config succeeded")
			}
		})
	}
}

func TestSignalTrustStoreObjectBackendPersistsReloadsAndRejectsChangedKey(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	storeRoot := filepath.Join(t.TempDir(), "objects")
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{
		StoreRef:                "trust-main",
		Backend:                 "object_store",
		StoragePath:             storeRoot,
		AllowObjectStoreBackend: true,
	})

	first := observeTrustForTest(t, "trust-main", "pair://tenant/user-a/user-b", trustTestRemoteKey, "trust_on_first_use")
	if first.Output.GetStatus() != "new_trust" {
		t.Fatalf("first status = %q", first.Output.GetStatus())
	}
	objects := signalTrustObjectStoreFilesForTest(t, storeRoot)
	if len(objects) != 1 {
		t.Fatalf("object store wrote %d objects, want 1: %v", len(objects), objects)
	}
	if strings.Contains(objects[0], "trust-main") {
		t.Fatalf("object key leaked raw store ref: %s", objects[0])
	}

	resetSignalTrustStoresForTest(t)
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{
		StoreRef:                "trust-main",
		Backend:                 "object_store",
		StoragePath:             storeRoot,
		AllowObjectStoreBackend: true,
	})
	second := observeTrustForTest(t, "trust-main", "pair://tenant/user-a/user-b", trustTestRemoteKey, "require_existing")
	if second.Output.GetStatus() != "trusted" || second.Output.GetRecordRef() != first.Output.GetRecordRef() {
		t.Fatalf("reload status/ref = %q/%q, want trusted/%q", second.Output.GetStatus(), second.Output.GetRecordRef(), first.Output.GetRecordRef())
	}

	_, err := ExecuteSignalTrustObserve(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustObserveConfig, *contracts.SignalTrustObserveInput]{
		Config: &contracts.SignalTrustObserveConfig{StoreRef: "trust-main", Policy: "require_existing", Version: 1, Iterations: 5200},
		Input:  trustObserveInput("pair://tenant/user-a/user-b", trustTestChangedRemote, "reason://changed"),
	})
	if err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("expected changed trust error after object reload, got %v", err)
	}
}

func TestSignalTrustStoreObjectBackendRejectsTamperAndWrongObjectKey(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	storeRoot := filepath.Join(t.TempDir(), "objects")
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{
		StoreRef:                "trust-main",
		Backend:                 "object_store",
		StoragePath:             storeRoot,
		AllowObjectStoreBackend: true,
	})
	observeTrustForTest(t, "trust-main", "pair://tenant/user-a/user-b", trustTestRemoteKey, "trust_on_first_use")
	objects := signalTrustObjectStoreFilesForTest(t, storeRoot)
	if len(objects) != 1 {
		t.Fatalf("object store wrote %d objects, want 1: %v", len(objects), objects)
	}

	raw, err := os.ReadFile(objects[0])
	if err != nil {
		t.Fatalf("read trust object: %v", err)
	}
	tampered := bytes.Replace(raw, []byte("pair://tenant/user-a/user-b"), []byte("pair://tenant/user-x/user-y"), 1)
	if bytes.Equal(tampered, raw) {
		t.Fatal("test fixture did not tamper trust object")
	}
	if err := os.WriteFile(objects[0], tampered, 0o600); err != nil {
		t.Fatalf("write tampered trust object: %v", err)
	}
	resetSignalTrustStoresForTest(t)
	module := newSignalTrustStoreModule("trust-main", &contracts.SignalTrustStoreConfig{
		StoreRef:                "trust-main",
		Backend:                 "object_store",
		StoragePath:             storeRoot,
		AllowObjectStoreBackend: true,
	})
	if err := module.Init(); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("expected checksum tamper error, got %v", err)
	}

	cleanRoot := filepath.Join(t.TempDir(), "objects-clean")
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{
		StoreRef:                "trust-main",
		Backend:                 "object_store",
		StoragePath:             cleanRoot,
		AllowObjectStoreBackend: true,
	})
	observeTrustForTest(t, "trust-main", "pair://tenant/user-a/user-b", trustTestRemoteKey, "trust_on_first_use")
	cleanObjects := signalTrustObjectStoreFilesForTest(t, cleanRoot)
	if len(cleanObjects) != 1 {
		t.Fatalf("clean object store wrote %d objects, want 1: %v", len(cleanObjects), cleanObjects)
	}
	wrongPath := filepath.Join(cleanRoot, "trust", strings.Repeat("0", 64), "snapshot.json")
	if err := os.MkdirAll(filepath.Dir(wrongPath), 0o700); err != nil {
		t.Fatalf("create wrong object dir: %v", err)
	}
	if err := os.Rename(cleanObjects[0], wrongPath); err != nil {
		t.Fatalf("move trust object to wrong key: %v", err)
	}
	resetSignalTrustStoresForTest(t)
	wrongKey := newSignalTrustStoreModule("trust-main", &contracts.SignalTrustStoreConfig{
		StoreRef:                "trust-main",
		Backend:                 "object_store",
		StoragePath:             cleanRoot,
		AllowObjectStoreBackend: true,
	})
	if err := wrongKey.Init(); err == nil || !strings.Contains(err.Error(), "object key") {
		t.Fatalf("expected object key mismatch error, got %v", err)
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

func TestSignalTrustStoreHTTPBackendPersistsWithAuthAndCAS(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	t.Setenv("SIGNAL_TRUST_HTTP_TOKEN", "test-token")
	backend := newTrustHTTPBackendFixture(t, "trust-main", "test-token")

	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{
		StoreRef:          "trust-main",
		Backend:           "http",
		EndpointUrl:       backend.URL,
		AuthHeaderName:    "Authorization",
		AuthHeaderEnv:     "SIGNAL_TRUST_HTTP_TOKEN",
		AllowInsecureHttp: true,
		RequestTimeoutMs:  1000,
	})

	first := observeTrustForTest(t, "trust-main", "pair://tenant/user-a/user-b", trustTestRemoteKey, "trust_on_first_use")
	if first.Output.GetStatus() != "new_trust" {
		t.Fatalf("first status = %q", first.Output.GetStatus())
	}
	if backend.puts != 1 || backend.lastAuth != "test-token" {
		t.Fatalf("backend puts/auth = %d/%q", backend.puts, backend.lastAuth)
	}

	resetSignalTrustStoresForTest(t)
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{
		StoreRef:          "trust-main",
		Backend:           "http",
		EndpointUrl:       backend.URL,
		AuthHeaderName:    "Authorization",
		AuthHeaderEnv:     "SIGNAL_TRUST_HTTP_TOKEN",
		AllowInsecureHttp: true,
		RequestTimeoutMs:  1000,
	})
	reloaded := observeTrustForTest(t, "trust-main", "pair://tenant/user-a/user-b", trustTestRemoteKey, "require_existing")
	if reloaded.Output.GetStatus() != "trusted" || reloaded.Output.GetRecordRef() != first.Output.GetRecordRef() {
		t.Fatalf("reloaded status/ref = %q/%q, want trusted/%q", reloaded.Output.GetStatus(), reloaded.Output.GetRecordRef(), first.Output.GetRecordRef())
	}

	backend.forceConflict = true
	_, err := ExecuteSignalTrustReset(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustResetConfig, *contracts.SignalTrustResetInput]{
		Config: &contracts.SignalTrustResetConfig{StoreRef: "trust-main", Policy: "require_existing", Version: 1, Iterations: 5200},
		Input:  trustResetInput("pair://tenant/user-a/user-b", trustTestChangedRemote, "approval://reset", first.Output.GetRecordRef()),
	})
	if err == nil || !strings.Contains(err.Error(), "generation") {
		t.Fatalf("expected generation conflict error, got %v", err)
	}
}

func TestSignalTrustStoreHTTPBackendRejectsUnsafeConfigAndMalformedSnapshots(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	for name, cfg := range map[string]*contracts.SignalTrustStoreConfig{
		"missing endpoint": {StoreRef: "trust-main", Backend: "http", AllowInsecureHttp: true},
		"userinfo":         {StoreRef: "trust-main", Backend: "http", EndpointUrl: "https://user:pass@example.test"},
		"plain http":       {StoreRef: "trust-main", Backend: "http", EndpointUrl: "http://example.test"},
		"auth name only":   {StoreRef: "trust-main", Backend: "http", EndpointUrl: "https://example.test", AuthHeaderName: "Authorization"},
		"auth env only":    {StoreRef: "trust-main", Backend: "http", EndpointUrl: "https://example.test", AuthHeaderEnv: "SIGNAL_TRUST_HTTP_TOKEN"},
	} {
		t.Run(name, func(t *testing.T) {
			module := newSignalTrustStoreModule("trust-main", cfg)
			if err := module.Init(); err == nil {
				t.Fatal("expected config error")
			}
		})
	}

	badBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"snapshot":{"store_ref":"wrong","schema_version":1,"checksum":"bad","state":{"records":{}}},"generation_ref":"g1"}`))
	}))
	t.Cleanup(badBackend.Close)
	module := newSignalTrustStoreModule("trust-main", &contracts.SignalTrustStoreConfig{
		StoreRef:          "trust-main",
		Backend:           "http",
		EndpointUrl:       badBackend.URL,
		AllowInsecureHttp: true,
	})
	if err := module.Init(); err == nil ||
		!strings.Contains(err.Error(), "store_ref") ||
		!strings.Contains(err.Error(), "trust-main") ||
		!strings.Contains(err.Error(), "wrong") ||
		strings.Contains(err.Error(), "bad") {
		t.Fatalf("expected safe store_ref mismatch details, got %v", err)
	}
}

func TestSignalTrustHistoryReturnsRedactedDurableEvents(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	storePath := filepath.Join(t.TempDir(), "trust.json")
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{
		StoreRef:       "trust-main",
		Backend:        "local_file",
		StoragePath:    storePath,
		AllowLocalFile: true,
	})

	first := observeTrustForTest(t, "trust-main", "pair://tenant/user-a/user-b", trustTestRemoteKey, "trust_on_first_use")
	observeTrustForTest(t, "trust-main", "pair://tenant/user-a/user-b", trustTestRemoteKey, "require_existing")
	_, err := ExecuteSignalTrustObserve(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustObserveConfig, *contracts.SignalTrustObserveInput]{
		Config: &contracts.SignalTrustObserveConfig{StoreRef: "trust-main", Policy: "require_existing", Version: 1, Iterations: 5200},
		Input:  trustObserveInput("pair://tenant/user-a/user-b", trustTestChangedRemote, "reason://changed"),
	})
	if err == nil {
		t.Fatal("expected changed trust error")
	}
	reset, err := ExecuteSignalTrustReset(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustResetConfig, *contracts.SignalTrustResetInput]{
		Config: &contracts.SignalTrustResetConfig{StoreRef: "trust-main", Policy: "require_existing", Version: 1, Iterations: 5200},
		Input:  trustResetInput("pair://tenant/user-a/user-b", trustTestChangedRemote, "approval://reset", first.Output.GetRecordRef()),
	})
	if err != nil {
		t.Fatalf("reset trust: %v", err)
	}

	history, err := ExecuteSignalTrustHistory(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustHistoryConfig, *contracts.SignalTrustHistoryInput]{
		Config: &contracts.SignalTrustHistoryConfig{StoreRef: "trust-main", Limit: 10},
		Input:  &contracts.SignalTrustHistoryInput{TrustRef: "pair://tenant/user-a/user-b", Statuses: []string{"changed", "reset", "trusted"}},
	})
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	if history.Output.GetCount() != 3 {
		t.Fatalf("history count = %d, want 3: %+v", history.Output.GetCount(), history.Output.GetEvents())
	}
	statuses := make([]string, 0, len(history.Output.GetEvents()))
	for _, event := range history.Output.GetEvents() {
		statuses = append(statuses, event.GetStatus())
		if event.GetTrustRef() != "pair://tenant/user-a/user-b" {
			t.Fatalf("event trust_ref = %q", event.GetTrustRef())
		}
		if event.GetStatus() == "reset" && (event.GetPreviousRecordRef() != first.Output.GetRecordRef() || event.GetRecordRef() != reset.Output.GetRecordRef()) {
			t.Fatalf("reset event refs = previous %q record %q", event.GetPreviousRecordRef(), event.GetRecordRef())
		}
	}
	if strings.Join(statuses, ",") != "trusted,changed,reset" {
		t.Fatalf("history statuses = %v", statuses)
	}
	rendered := protojson.Format(history.Output)
	for _, forbidden := range []string{first.Output.GetDisplay(), first.Output.GetScannableHex(), trustTestLocalKey, trustTestRemoteKey, trustTestChangedRemote, "plaintext"} {
		if forbidden != "" && strings.Contains(rendered, forbidden) {
			t.Fatalf("history output leaked forbidden value %q: %s", forbidden, rendered)
		}
	}

	resetSignalTrustStoresForTest(t)
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{
		StoreRef:       "trust-main",
		Backend:        "local_file",
		StoragePath:    storePath,
		AllowLocalFile: true,
	})
	reloaded, err := ExecuteSignalTrustHistory(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustHistoryConfig, *contracts.SignalTrustHistoryInput]{
		Config: &contracts.SignalTrustHistoryConfig{StoreRef: "trust-main", Limit: 10},
		Input:  &contracts.SignalTrustHistoryInput{TrustRef: "pair://tenant/user-a/user-b", Statuses: []string{"reset"}},
	})
	if err != nil {
		t.Fatalf("history after reload: %v", err)
	}
	if reloaded.Output.GetCount() != 1 || reloaded.Output.GetEvents()[0].GetStatus() != "reset" {
		t.Fatalf("reloaded reset history = %+v", reloaded.Output.GetEvents())
	}
}

func TestSignalTrustHistoryLoadsOldSnapshotWithoutEvents(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	storePath := filepath.Join(t.TempDir(), "trust.json")
	state := signalTrustSnapshotStateV1{
		Records: map[string]*signalTrustRecord{
			"pair://tenant/user-a/user-b": {
				TrustRef:            "pair://tenant/user-a/user-b",
				RecordRef:           "signal-trust://old",
				Display:             "123456",
				ScannableHex:        "abcd",
				FingerprintSHA256:   signalTrustFingerprintHash("123456", "abcd"),
				FirstObservedAtUnix: 1700000000,
				LastObservedAtUnix:  1700000000,
			},
		},
	}
	checksum, err := signalTrustChecksum("trust-main", state)
	if err != nil {
		t.Fatalf("checksum old snapshot: %v", err)
	}
	raw, err := json.Marshal(signalTrustSnapshot{
		SchemaVersion: 1,
		StoreRef:      "trust-main",
		Checksum:      checksum,
		State:         state,
	})
	if err != nil {
		t.Fatalf("marshal old snapshot: %v", err)
	}
	if err := os.WriteFile(storePath, raw, 0o600); err != nil {
		t.Fatalf("write old snapshot: %v", err)
	}

	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{
		StoreRef:       "trust-main",
		Backend:        "local_file",
		StoragePath:    storePath,
		AllowLocalFile: true,
	})
	history, err := ExecuteSignalTrustHistory(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustHistoryConfig, *contracts.SignalTrustHistoryInput]{
		Config: &contracts.SignalTrustHistoryConfig{StoreRef: "trust-main"},
		Input:  &contracts.SignalTrustHistoryInput{TrustRef: "pair://tenant/user-a/user-b"},
	})
	if err != nil {
		t.Fatalf("history old snapshot: %v", err)
	}
	if history.Output.GetCount() != 0 {
		t.Fatalf("old snapshot history count = %d, want 0", history.Output.GetCount())
	}
}

func TestSignalTrustHistoryRejectsUnknownCursorButAcceptsFilteredCursor(t *testing.T) {
	resetSignalTrustStoresForTest(t)
	initTrustStoreForTest(t, "trust-main", &contracts.SignalTrustStoreConfig{StoreRef: "trust-main"})

	observeTrustForTest(t, "trust-main", "pair://tenant/user-a/user-b", trustTestRemoteKey, "trust_on_first_use")
	observeTrustForTest(t, "trust-main", "pair://tenant/user-a/user-b", trustTestRemoteKey, "require_existing")

	allHistory, err := ExecuteSignalTrustHistory(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustHistoryConfig, *contracts.SignalTrustHistoryInput]{
		Config: &contracts.SignalTrustHistoryConfig{StoreRef: "trust-main", Limit: 10},
		Input:  &contracts.SignalTrustHistoryInput{TrustRef: "pair://tenant/user-a/user-b"},
	})
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	if allHistory.Output.GetCount() < 2 {
		t.Fatalf("history count = %d, want at least 2", allHistory.Output.GetCount())
	}

	_, err = ExecuteSignalTrustHistory(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustHistoryConfig, *contracts.SignalTrustHistoryInput]{
		Config: &contracts.SignalTrustHistoryConfig{StoreRef: "trust-main"},
		Input:  &contracts.SignalTrustHistoryInput{SinceEventRef: "signal-trust-event://missing"},
	})
	if err == nil || !strings.Contains(err.Error(), "unknown since_event_ref") {
		t.Fatalf("expected unknown cursor error, got %v", err)
	}

	filtered, err := ExecuteSignalTrustHistory(t.Context(), sdk.TypedStepRequest[*contracts.SignalTrustHistoryConfig, *contracts.SignalTrustHistoryInput]{
		Config: &contracts.SignalTrustHistoryConfig{StoreRef: "trust-main"},
		Input: &contracts.SignalTrustHistoryInput{
			TrustRef:      "pair://tenant/other-a/other-b",
			SinceEventRef: allHistory.Output.GetEvents()[0].GetEventRef(),
			Statuses:      []string{"reset"},
		},
	})
	if err != nil {
		t.Fatalf("filtered cursor should be accepted: %v", err)
	}
	if filtered.Output.GetCount() != 0 {
		t.Fatalf("filtered cursor history count = %d, want 0", filtered.Output.GetCount())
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

func trustResetInput(trustRef, remoteKey, reasonRef, previousRecordRef string) *contracts.SignalTrustResetInput {
	return &contracts.SignalTrustResetInput{
		TrustRef:          trustRef,
		LocalId:           trustTestLocalID,
		LocalKey:          trustTestLocalKey,
		RemoteId:          trustTestRemoteID,
		RemoteKey:         remoteKey,
		ReasonRef:         reasonRef,
		PreviousRecordRef: previousRecordRef,
	}
}

type trustHTTPBackendFixture struct {
	*httptest.Server
	t             *testing.T
	storeRef      string
	authToken     string
	snapshot      json.RawMessage
	generationRef string
	puts          int
	lastAuth      string
	forceConflict bool
}

func newTrustHTTPBackendFixture(t *testing.T, storeRef, authToken string) *trustHTTPBackendFixture {
	t.Helper()
	fixture := &trustHTTPBackendFixture{t: t, storeRef: storeRef, authToken: authToken}
	fixture.Server = httptest.NewServer(http.HandlerFunc(fixture.handle))
	t.Cleanup(fixture.Close)
	return fixture
}

func (f *trustHTTPBackendFixture) handle(w http.ResponseWriter, r *http.Request) {
	f.lastAuth = r.Header.Get("Authorization")
	if f.authToken != "" && f.lastAuth != f.authToken {
		http.Error(w, "missing auth", http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/snapshot":
		if got := r.URL.Query().Get("store_ref"); got != f.storeRef {
			http.Error(w, "wrong store", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if len(f.snapshot) == 0 {
			_, _ = w.Write([]byte(`{"status":"not_found","generation_ref":""}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok","generation_ref":` + quoteJSON(f.generationRef) + `,"snapshot":` + string(f.snapshot) + `}`))
	case r.Method == http.MethodPut && r.URL.Path == "/snapshot":
		var req struct {
			StoreRef              string          `json:"store_ref"`
			PreviousGenerationRef string          `json:"previous_generation_ref"`
			Snapshot              json.RawMessage `json:"snapshot"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if req.StoreRef != f.storeRef {
			http.Error(w, "wrong store", http.StatusBadRequest)
			return
		}
		if f.forceConflict || req.PreviousGenerationRef != f.generationRef {
			http.Error(w, "generation conflict", http.StatusConflict)
			return
		}
		f.puts++
		f.snapshot = append(f.snapshot[:0], req.Snapshot...)
		f.generationRef = "generation-1"
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","generation_ref":"generation-1"}`))
	default:
		http.NotFound(w, r)
	}
}

func quoteJSON(s string) string {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(s); err != nil {
		panic(err)
	}
	return strings.TrimSpace(buf.String())
}

func signalTrustObjectStoreFilesForTest(t *testing.T, root string) []string {
	t.Helper()
	var objects []string
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if strings.HasSuffix(entry.Name(), ".json") {
			objects = append(objects, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk object store: %v", err)
	}
	return objects
}
