package internal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

const (
	signalTrustBackendMemory    = "memory"
	signalTrustBackendLocalFile = "local_file"

	signalTrustPolicyTOFU            = "trust_on_first_use"
	signalTrustPolicyRequireExisting = "require_existing"
	signalTrustPolicyPinExpected     = "pin_expected"

	signalTrustStatusNewTrust         = "new_trust"
	signalTrustStatusTrusted          = "trusted"
	signalTrustStatusChanged          = "changed"
	signalTrustStatusMissing          = "missing"
	signalTrustStatusExpectedMismatch = "expected_mismatch"
	signalTrustStatusReset            = "reset"
)

type signalTrustStoreModule struct {
	lifecycleModule
	name   string
	config *contracts.SignalTrustStoreConfig
}

type signalTrustStore struct {
	ref       string
	backend   string
	path      string
	auditPath string

	mu      sync.Mutex
	records map[string]*signalTrustRecord
}

type signalTrustSnapshot struct {
	SchemaVersion int                        `json:"schema_version"`
	StoreRef      string                     `json:"store_ref"`
	Checksum      string                     `json:"checksum"`
	State         signalTrustSnapshotStateV1 `json:"state"`
}

type signalTrustSnapshotStateV1 struct {
	Records map[string]*signalTrustRecord `json:"records"`
}

type signalTrustRecord struct {
	TrustRef            string `json:"trust_ref"`
	RecordRef           string `json:"record_ref"`
	Display             string `json:"display"`
	ScannableHex        string `json:"scannable_hex"`
	FingerprintSHA256   string `json:"fingerprint_sha256"`
	LocalID             string `json:"local_id,omitempty"`
	RemoteID            string `json:"remote_id,omitempty"`
	Policy              string `json:"policy,omitempty"`
	ReasonRef           string `json:"reason_ref,omitempty"`
	FirstObservedAtUnix int64  `json:"first_observed_at_unix"`
	LastObservedAtUnix  int64  `json:"last_observed_at_unix"`
}

type signalTrustAuditEntry struct {
	StoreRef          string `json:"store_ref"`
	TrustRef          string `json:"trust_ref"`
	RecordRef         string `json:"record_ref,omitempty"`
	PreviousRecordRef string `json:"previous_record_ref,omitempty"`
	Status            string `json:"status"`
	Policy            string `json:"policy"`
	ReasonRef         string `json:"reason_ref,omitempty"`
	AtUnix            int64  `json:"at_unix"`
}

var (
	signalTrustStoresMu sync.RWMutex
	signalTrustStores   = map[string]*signalTrustStore{}
)

func newSignalTrustStoreModule(name string, cfg *contracts.SignalTrustStoreConfig) *signalTrustStoreModule {
	if cfg == nil {
		cfg = &contracts.SignalTrustStoreConfig{}
	}
	return &signalTrustStoreModule{name: name, config: cfg}
}

func (m *signalTrustStoreModule) Init() error {
	cfg := m.config
	ref := firstNonEmpty(cfg.GetStoreRef(), m.name)
	if ref == "" {
		return fmt.Errorf("signal trust store: store_ref is required")
	}
	backend := strings.ToLower(firstNonEmpty(cfg.GetBackend(), signalTrustBackendMemory))
	switch backend {
	case signalTrustBackendMemory:
	case signalTrustBackendLocalFile:
		if !cfg.GetAllowLocalFile() {
			return fmt.Errorf("signal trust store: local_file backend requires allow_local_file")
		}
		if cfg.GetStoragePath() == "" {
			return fmt.Errorf("signal trust store: storage_path is required")
		}
		if cfg.GetProductionPolicy() && !cfg.GetAllowProductionLocalFile() {
			return fmt.Errorf("signal trust store: production policy rejects local_file backend")
		}
	default:
		return fmt.Errorf("signal trust store: unsupported backend %q", backend)
	}
	store := &signalTrustStore{
		ref:       ref,
		backend:   backend,
		path:      cfg.GetStoragePath(),
		auditPath: firstNonEmpty(cfg.GetAuditPath(), cfg.GetStoragePath()+".audit.jsonl"),
		records:   map[string]*signalTrustRecord{},
	}
	if backend == signalTrustBackendLocalFile {
		if err := store.load(); err != nil {
			return err
		}
	}
	signalTrustStoresMu.Lock()
	signalTrustStores[m.name] = store
	signalTrustStores[ref] = store
	signalTrustStoresMu.Unlock()
	return nil
}

func lookupSignalTrustStore(ref string) (*signalTrustStore, error) {
	if ref == "" {
		return nil, fmt.Errorf("signal trust store: store_ref is required")
	}
	signalTrustStoresMu.RLock()
	store := signalTrustStores[ref]
	signalTrustStoresMu.RUnlock()
	if store == nil {
		return nil, fmt.Errorf("signal trust store: %q is not registered", ref)
	}
	return store, nil
}

func (s *signalTrustStore) observe(in signalTrustObserveRequest) (*signalTrustObserveResult, error) {
	if in.trustRef == "" {
		return nil, fmt.Errorf("signal trust observe: trust_ref is required")
	}
	policy := firstNonEmpty(in.policy, signalTrustPolicyTOFU)
	now := time.Now().Unix()
	recordRef := signalTrustRecordRef(in.trustRef, in.scannableHex)

	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.records[in.trustRef]
	if record == nil {
		switch policy {
		case signalTrustPolicyTOFU:
			record = &signalTrustRecord{
				TrustRef:            in.trustRef,
				RecordRef:           recordRef,
				Display:             in.display,
				ScannableHex:        normalizeScannableHex(in.scannableHex),
				FingerprintSHA256:   signalTrustFingerprintHash(in.display, in.scannableHex),
				LocalID:             in.localID,
				RemoteID:            in.remoteID,
				Policy:              policy,
				ReasonRef:           in.reasonRef,
				FirstObservedAtUnix: now,
				LastObservedAtUnix:  now,
			}
			s.records[in.trustRef] = record
			if err := s.persistLocked(); err != nil {
				return nil, err
			}
			if err := s.auditLocked(signalTrustAuditEntry{StoreRef: s.ref, TrustRef: in.trustRef, RecordRef: record.RecordRef, Status: signalTrustStatusNewTrust, Policy: policy, ReasonRef: in.reasonRef, AtUnix: now}); err != nil {
				return nil, err
			}
			return &signalTrustObserveResult{record: cloneSignalTrustRecord(record), status: signalTrustStatusNewTrust, trusted: true, created: true}, nil
		case signalTrustPolicyRequireExisting:
			_ = s.auditLocked(signalTrustAuditEntry{StoreRef: s.ref, TrustRef: in.trustRef, Status: signalTrustStatusMissing, Policy: policy, ReasonRef: in.reasonRef, AtUnix: now})
			return nil, fmt.Errorf("signal trust observe: missing trust_ref %q", in.trustRef)
		case signalTrustPolicyPinExpected:
			// Pin validation happens before storage; a matching pin creates trust.
			record = &signalTrustRecord{
				TrustRef:            in.trustRef,
				RecordRef:           recordRef,
				Display:             in.display,
				ScannableHex:        normalizeScannableHex(in.scannableHex),
				FingerprintSHA256:   signalTrustFingerprintHash(in.display, in.scannableHex),
				LocalID:             in.localID,
				RemoteID:            in.remoteID,
				Policy:              policy,
				ReasonRef:           in.reasonRef,
				FirstObservedAtUnix: now,
				LastObservedAtUnix:  now,
			}
			s.records[in.trustRef] = record
			if err := s.persistLocked(); err != nil {
				return nil, err
			}
			if err := s.auditLocked(signalTrustAuditEntry{StoreRef: s.ref, TrustRef: in.trustRef, RecordRef: record.RecordRef, Status: signalTrustStatusNewTrust, Policy: policy, ReasonRef: in.reasonRef, AtUnix: now}); err != nil {
				return nil, err
			}
			return &signalTrustObserveResult{record: cloneSignalTrustRecord(record), status: signalTrustStatusNewTrust, trusted: true, created: true}, nil
		default:
			return nil, fmt.Errorf("signal trust observe: unsupported policy %q", policy)
		}
	}
	if normalizeScannableHex(record.ScannableHex) != normalizeScannableHex(in.scannableHex) || normalizeSafetyNumber(record.Display) != normalizeSafetyNumber(in.display) {
		_ = s.auditLocked(signalTrustAuditEntry{StoreRef: s.ref, TrustRef: in.trustRef, RecordRef: record.RecordRef, Status: signalTrustStatusChanged, Policy: policy, ReasonRef: in.reasonRef, AtUnix: now})
		return nil, fmt.Errorf("signal trust observe: changed trust_ref %q", in.trustRef)
	}
	record.LastObservedAtUnix = now
	record.Policy = policy
	if in.reasonRef != "" {
		record.ReasonRef = in.reasonRef
	}
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	if err := s.auditLocked(signalTrustAuditEntry{StoreRef: s.ref, TrustRef: in.trustRef, RecordRef: record.RecordRef, Status: signalTrustStatusTrusted, Policy: policy, ReasonRef: in.reasonRef, AtUnix: now}); err != nil {
		return nil, err
	}
	return &signalTrustObserveResult{record: cloneSignalTrustRecord(record), status: signalTrustStatusTrusted, trusted: true}, nil
}

func (s *signalTrustStore) reset(in signalTrustResetRequest) (*signalTrustResetResult, error) {
	if in.trustRef == "" {
		return nil, fmt.Errorf("signal trust reset: trust_ref is required")
	}
	if in.reasonRef == "" {
		return nil, fmt.Errorf("signal trust reset: reason_ref is required")
	}
	policy := firstNonEmpty(in.policy, signalTrustPolicyRequireExisting)
	now := time.Now().Unix()
	recordRef := signalTrustRecordRef(in.trustRef, in.scannableHex)

	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.records[in.trustRef]
	if previous == nil {
		if !in.allowBootstrap {
			_ = s.auditLocked(signalTrustAuditEntry{StoreRef: s.ref, TrustRef: in.trustRef, Status: signalTrustStatusMissing, Policy: policy, ReasonRef: in.reasonRef, AtUnix: now})
			return nil, fmt.Errorf("signal trust reset: missing trust_ref %q", in.trustRef)
		}
	} else if in.previousRecordRef != "" && previous.RecordRef != in.previousRecordRef {
		return nil, fmt.Errorf("signal trust reset: previous_record_ref mismatch")
	}

	previousRecordRef := ""
	firstObservedAtUnix := now
	if previous != nil {
		previousRecordRef = previous.RecordRef
		firstObservedAtUnix = previous.FirstObservedAtUnix
	}
	record := &signalTrustRecord{
		TrustRef:            in.trustRef,
		RecordRef:           recordRef,
		Display:             in.display,
		ScannableHex:        normalizeScannableHex(in.scannableHex),
		FingerprintSHA256:   signalTrustFingerprintHash(in.display, in.scannableHex),
		LocalID:             in.localID,
		RemoteID:            in.remoteID,
		Policy:              policy,
		ReasonRef:           in.reasonRef,
		FirstObservedAtUnix: firstObservedAtUnix,
		LastObservedAtUnix:  now,
	}
	s.records[in.trustRef] = record
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	if err := s.auditLocked(signalTrustAuditEntry{
		StoreRef:          s.ref,
		TrustRef:          in.trustRef,
		RecordRef:         record.RecordRef,
		PreviousRecordRef: previousRecordRef,
		Status:            signalTrustStatusReset,
		Policy:            policy,
		ReasonRef:         in.reasonRef,
		AtUnix:            now,
	}); err != nil {
		return nil, err
	}
	return &signalTrustResetResult{
		record:            cloneSignalTrustRecord(record),
		previousRecordRef: previousRecordRef,
		status:            signalTrustStatusReset,
		trusted:           true,
		rotated:           previousRecordRef != "" && previousRecordRef != record.RecordRef,
	}, nil
}

func (s *signalTrustStore) auditDecision(trustRef, recordRef, status, policy, reasonRef string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.auditLocked(signalTrustAuditEntry{
		StoreRef:  s.ref,
		TrustRef:  trustRef,
		RecordRef: recordRef,
		Status:    status,
		Policy:    policy,
		ReasonRef: reasonRef,
		AtUnix:    time.Now().Unix(),
	})
}

type signalTrustObserveRequest struct {
	trustRef     string
	localID      string
	remoteID     string
	display      string
	scannableHex string
	policy       string
	reasonRef    string
}

type signalTrustObserveResult struct {
	record  *signalTrustRecord
	status  string
	trusted bool
	created bool
}

type signalTrustResetRequest struct {
	trustRef          string
	localID           string
	remoteID          string
	display           string
	scannableHex      string
	policy            string
	reasonRef         string
	previousRecordRef string
	allowBootstrap    bool
}

type signalTrustResetResult struct {
	record            *signalTrustRecord
	previousRecordRef string
	status            string
	trusted           bool
	rotated           bool
}

func (s *signalTrustStore) load() error {
	raw, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("signal trust store: read storage: %w", err)
	}
	var snapshot signalTrustSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return fmt.Errorf("signal trust store: decode storage: %w", err)
	}
	if snapshot.SchemaVersion != 1 {
		return fmt.Errorf("signal trust store: unsupported storage version %d", snapshot.SchemaVersion)
	}
	expected, err := signalTrustChecksum(snapshot.StoreRef, snapshot.State)
	if err != nil {
		return fmt.Errorf("signal trust store: checksum storage: %w", err)
	}
	if snapshot.Checksum != expected {
		return fmt.Errorf("signal trust store: checksum mismatch")
	}
	if snapshot.State.Records == nil {
		snapshot.State.Records = map[string]*signalTrustRecord{}
	}
	s.records = snapshot.State.Records
	return nil
}

func (s *signalTrustStore) persistLocked() error {
	if s.backend != signalTrustBackendLocalFile {
		return nil
	}
	state := signalTrustSnapshotStateV1{Records: cloneSignalTrustRecords(s.records)}
	checksum, err := signalTrustChecksum(s.ref, state)
	if err != nil {
		return fmt.Errorf("signal trust store: checksum storage: %w", err)
	}
	raw, err := json.MarshalIndent(signalTrustSnapshot{
		SchemaVersion: 1,
		StoreRef:      s.ref,
		Checksum:      checksum,
		State:         state,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("signal trust store: encode storage: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("signal trust store: create storage dir: %w", err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("signal trust store: write storage temp: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("signal trust store: replace storage: %w", err)
	}
	return nil
}

func (s *signalTrustStore) auditLocked(entry signalTrustAuditEntry) error {
	if s.backend != signalTrustBackendLocalFile {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.auditPath), 0o700); err != nil {
		return fmt.Errorf("signal trust store: create audit dir: %w", err)
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("signal trust store: encode audit: %w", err)
	}
	f, err := os.OpenFile(s.auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("signal trust store: open audit: %w", err)
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		_ = f.Close()
		return fmt.Errorf("signal trust store: write audit: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("signal trust store: close audit: %w", err)
	}
	return nil
}

func signalTrustChecksum(storeRef string, state signalTrustSnapshotStateV1) (string, error) {
	payload := struct {
		StoreRef string                     `json:"store_ref"`
		State    signalTrustSnapshotStateV1 `json:"state"`
	}{
		StoreRef: storeRef,
		State:    state,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func signalTrustRecordRef(trustRef, scannableHex string) string {
	sum := sha256.Sum256([]byte(trustRef + "\x00" + normalizeScannableHex(scannableHex)))
	return "signal-trust://" + hex.EncodeToString(sum[:16])
}

func signalTrustFingerprintHash(display, scannableHex string) string {
	sum := sha256.Sum256([]byte(normalizeSafetyNumber(display) + "\x00" + normalizeScannableHex(scannableHex)))
	return hex.EncodeToString(sum[:])
}

func cloneSignalTrustRecord(in *signalTrustRecord) *signalTrustRecord {
	if in == nil {
		return nil
	}
	out := *in
	return &out
}

func cloneSignalTrustRecords(in map[string]*signalTrustRecord) map[string]*signalTrustRecord {
	out := make(map[string]*signalTrustRecord, len(in))
	for k, v := range in {
		out[k] = cloneSignalTrustRecord(v)
	}
	return out
}
