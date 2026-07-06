package internal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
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
	signalTrustBackendHTTP      = "http"
	signalTrustBackendObject    = "object_store"
	signalTrustSchemaVersion    = 1

	defaultSignalTrustHTTPTimeout = 5 * time.Second
	maxSignalTrustHTTPTimeout     = 60 * time.Second

	signalTrustPolicyTOFU            = "trust_on_first_use"
	signalTrustPolicyRequireExisting = "require_existing"
	signalTrustPolicyPinExpected     = "pin_expected"

	signalTrustStatusNewTrust         = "new_trust"
	signalTrustStatusTrusted          = "trusted"
	signalTrustStatusChanged          = "changed"
	signalTrustStatusMissing          = "missing"
	signalTrustStatusExpectedMismatch = "expected_mismatch"
	signalTrustStatusReset            = "reset"

	signalTrustPolicyReasonTrusted                    = "trusted"
	signalTrustPolicyReasonMissing                    = "missing"
	signalTrustPolicyReasonRecordMismatch             = "record_mismatch"
	signalTrustPolicyReasonStale                      = "stale"
	signalTrustPolicyReasonLegacyRecord               = "legacy_record"
	signalTrustPolicyReasonLegacyRecordWithoutHistory = "legacy_record_without_history"
	signalTrustPolicyReasonLastStatusDenied           = "last_status_denied"

	signalTrustPolicyBatchMaxSubjects = 100

	signalTrustPolicyProfileDefault         = "default"
	signalTrustPolicyProfileAllowNew        = "allow_new"
	signalTrustPolicyProfileEstablishedOnly = "established_only"
	signalTrustPolicyProfileFresh30D        = "fresh_30d"
	signalTrustPolicyProfileResetOnly       = "reset_only"

	signalTrustPolicyFresh30DMaxAgeSeconds uint32 = 30 * 24 * 60 * 60
)

var defaultSignalTrustPolicyAllowedStatuses = []string{
	signalTrustStatusTrusted,
	signalTrustStatusNewTrust,
	signalTrustStatusReset,
}

type signalTrustStoreModule struct {
	lifecycleModule
	name   string
	config *contracts.SignalTrustStoreConfig
}

type signalTrustStore struct {
	ref            string
	backend        string
	path           string
	auditPath      string
	endpointURL    *url.URL
	authHeaderName string
	authHeaderEnv  string
	httpClient     *http.Client
	generationRef  string

	mu      sync.Mutex
	records map[string]*signalTrustRecord
	events  []*signalTrustEvent
}

type signalTrustSnapshot struct {
	SchemaVersion int                        `json:"schema_version"`
	StoreRef      string                     `json:"store_ref"`
	Checksum      string                     `json:"checksum"`
	State         signalTrustSnapshotStateV1 `json:"state"`
}

type signalTrustObject struct {
	SchemaVersion int                  `json:"schema_version"`
	Backend       string               `json:"backend"`
	StoreRef      string               `json:"store_ref"`
	Snapshot      *signalTrustSnapshot `json:"snapshot"`
}

type signalTrustSnapshotStateV1 struct {
	Records map[string]*signalTrustRecord `json:"records"`
	Events  []*signalTrustEvent           `json:"events,omitempty"`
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

type signalTrustEvent struct {
	EventRef          string `json:"event_ref"`
	StoreRef          string `json:"store_ref"`
	TrustRef          string `json:"trust_ref,omitempty"`
	RecordRef         string `json:"record_ref,omitempty"`
	PreviousRecordRef string `json:"previous_record_ref,omitempty"`
	Status            string `json:"status"`
	Policy            string `json:"policy,omitempty"`
	ReasonRef         string `json:"reason_ref,omitempty"`
	AtUnix            int64  `json:"at_unix"`
}

type signalTrustHTTPSnapshotResponse struct {
	Status        string               `json:"status"`
	GenerationRef string               `json:"generation_ref"`
	Snapshot      *signalTrustSnapshot `json:"snapshot,omitempty"`
}

type signalTrustHTTPPersistRequest struct {
	StoreRef              string               `json:"store_ref"`
	PreviousGenerationRef string               `json:"previous_generation_ref"`
	Snapshot              *signalTrustSnapshot `json:"snapshot"`
}

type signalTrustHTTPPersistResponse struct {
	Status        string `json:"status"`
	GenerationRef string `json:"generation_ref"`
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
	case signalTrustBackendObject:
		if !cfg.GetAllowObjectStoreBackend() {
			return fmt.Errorf("signal trust store: object_store backend requires allow_object_store_backend")
		}
		if cfg.GetStoragePath() == "" {
			return fmt.Errorf("signal trust store: storage_path is required")
		}
		if cfg.GetProductionPolicy() {
			return fmt.Errorf("signal trust store: production policy rejects object_store backend")
		}
	case signalTrustBackendHTTP:
		parsed, client, err := signalTrustHTTPConfig(cfg)
		if err != nil {
			return fmt.Errorf("signal trust store: %w", err)
		}
		store := &signalTrustStore{
			ref:            ref,
			backend:        backend,
			endpointURL:    parsed,
			authHeaderName: strings.TrimSpace(cfg.GetAuthHeaderName()),
			authHeaderEnv:  strings.TrimSpace(cfg.GetAuthHeaderEnv()),
			httpClient:     client,
			records:        map[string]*signalTrustRecord{},
			events:         []*signalTrustEvent{},
		}
		if err := store.load(); err != nil {
			return err
		}
		signalTrustStoresMu.Lock()
		signalTrustStores[m.name] = store
		signalTrustStores[ref] = store
		signalTrustStoresMu.Unlock()
		return nil
	default:
		return fmt.Errorf("signal trust store: unsupported backend %q", backend)
	}
	store := &signalTrustStore{
		ref:       ref,
		backend:   backend,
		path:      cfg.GetStoragePath(),
		auditPath: firstNonEmpty(cfg.GetAuditPath(), cfg.GetStoragePath()+".audit.jsonl"),
		records:   map[string]*signalTrustRecord{},
		events:    []*signalTrustEvent{},
	}
	if backend == signalTrustBackendLocalFile || backend == signalTrustBackendObject {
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

type signalTrustHistoryRequest struct {
	trustRef      string
	limit         uint32
	statuses      []string
	sinceEventRef string
}

type signalTrustHistoryResult struct {
	events       []*signalTrustEvent
	count        uint32
	nextEventRef string
	historyRef   string
}

type signalTrustPolicyCheckRequest struct {
	trustRef                  string
	requiredRecordRef         string
	allowedLastStatuses       []string
	maxLastObservedAgeSeconds uint32
	allowLegacyRecord         bool
	policyProfile             string
}

type signalTrustPolicyCheckResult struct {
	trustRef           string
	allowed            bool
	reason             string
	record             *signalTrustRecord
	lastEvent          *signalTrustEvent
	lastObservedAtUnix int64
	policyRef          string
	policyProfile      string
}

func (s *signalTrustStore) load() error {
	switch s.backend {
	case signalTrustBackendLocalFile:
		return s.loadLocalFile()
	case signalTrustBackendObject:
		return s.loadObjectStore()
	case signalTrustBackendHTTP:
		return s.loadHTTP(context.Background())
	default:
		return nil
	}
}

func (s *signalTrustStore) loadLocalFile() error {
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
	if err := s.applySnapshot(snapshot); err != nil {
		return fmt.Errorf("signal trust store: validate storage: %w", err)
	}
	return nil
}

func (s *signalTrustStore) loadObjectStore() error {
	root := filepath.Join(s.path, "trust")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return fmt.Errorf("signal trust store: create object store dir: %w", err)
	}
	var loaded bool
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || entry.Name() != "snapshot.json" {
			return nil
		}
		object, err := s.readObjectStoreSnapshot(path)
		if err != nil {
			return err
		}
		if object.StoreRef != s.ref {
			return nil
		}
		if loaded {
			return fmt.Errorf("signal trust store: object store contains duplicate snapshot for %q", safeSignalTrustRefForError(s.ref))
		}
		if path != s.objectStoreSnapshotPath() {
			return fmt.Errorf("signal trust store: object key mismatch for %q", safeSignalTrustRefForError(s.ref))
		}
		if object.Snapshot == nil {
			return fmt.Errorf("signal trust store: object snapshot is required")
		}
		if err := s.applySnapshot(*object.Snapshot); err != nil {
			return err
		}
		loaded = true
		return nil
	})
	if err != nil {
		return fmt.Errorf("signal trust store: read object store: %w", err)
	}
	return nil
}

func (s *signalTrustStore) readObjectStoreSnapshot(path string) (*signalTrustObject, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("signal trust store: read object %q: %w", filepath.Base(path), err)
	}
	var object signalTrustObject
	if err := json.Unmarshal(raw, &object); err != nil {
		return nil, fmt.Errorf("signal trust store: decode object %q: %w", filepath.Base(path), err)
	}
	if object.SchemaVersion != signalTrustSchemaVersion {
		return nil, fmt.Errorf("signal trust store: unsupported object version %d", object.SchemaVersion)
	}
	if object.Backend != signalTrustBackendObject {
		return nil, fmt.Errorf("signal trust store: object backend=%q, want %q", object.Backend, signalTrustBackendObject)
	}
	if object.StoreRef == "" {
		return nil, fmt.Errorf("signal trust store: object store_ref is required")
	}
	return &object, nil
}

func (s *signalTrustStore) applySnapshot(snapshot signalTrustSnapshot) error {
	if snapshot.SchemaVersion != signalTrustSchemaVersion {
		return fmt.Errorf("signal trust store: unsupported storage version %d", snapshot.SchemaVersion)
	}
	if snapshot.StoreRef != s.ref {
		return fmt.Errorf("signal trust store: store_ref mismatch expected %q received %q", safeSignalTrustRefForError(s.ref), safeSignalTrustRefForError(snapshot.StoreRef))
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
	if snapshot.State.Events == nil {
		snapshot.State.Events = []*signalTrustEvent{}
	}
	s.records = cloneSignalTrustRecords(snapshot.State.Records)
	s.events = cloneSignalTrustEvents(snapshot.State.Events)
	return nil
}

func (s *signalTrustStore) persistLocked() error {
	switch s.backend {
	case signalTrustBackendLocalFile:
		return s.persistLocalFileLocked()
	case signalTrustBackendObject:
		return s.persistObjectStoreLocked()
	case signalTrustBackendHTTP:
		return s.persistHTTPLocked(context.Background())
	default:
		return nil
	}
}

func (s *signalTrustStore) snapshotLocked() (*signalTrustSnapshot, error) {
	state := signalTrustSnapshotStateV1{
		Records: cloneSignalTrustRecords(s.records),
		Events:  cloneSignalTrustEvents(s.events),
	}
	checksum, err := signalTrustChecksum(s.ref, state)
	if err != nil {
		return nil, fmt.Errorf("signal trust store: checksum storage: %w", err)
	}
	return &signalTrustSnapshot{
		SchemaVersion: signalTrustSchemaVersion,
		StoreRef:      s.ref,
		Checksum:      checksum,
		State:         state,
	}, nil
}

func (s *signalTrustStore) persistLocalFileLocked() error {
	snapshot, err := s.snapshotLocked()
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(snapshot, "", "  ")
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

func (s *signalTrustStore) persistObjectStoreLocked() error {
	snapshot, err := s.snapshotLocked()
	if err != nil {
		return err
	}
	object := signalTrustObject{
		SchemaVersion: signalTrustSchemaVersion,
		Backend:       signalTrustBackendObject,
		StoreRef:      s.ref,
		Snapshot:      snapshot,
	}
	raw, err := json.MarshalIndent(object, "", "  ")
	if err != nil {
		return fmt.Errorf("signal trust store: encode object: %w", err)
	}
	objectPath := s.objectStoreSnapshotPath()
	if err := os.MkdirAll(filepath.Dir(objectPath), 0o700); err != nil {
		return fmt.Errorf("signal trust store: create object dir: %w", err)
	}
	tmp := objectPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("signal trust store: write object temp: %w", err)
	}
	if err := os.Rename(tmp, objectPath); err != nil {
		return fmt.Errorf("signal trust store: replace object: %w", err)
	}
	return nil
}

func (s *signalTrustStore) objectStoreSnapshotPath() string {
	sum := sha256.Sum256([]byte(s.ref))
	return filepath.Join(s.path, "trust", hex.EncodeToString(sum[:]), "snapshot.json")
}

func (s *signalTrustStore) auditLocked(entry signalTrustAuditEntry) error {
	event := s.appendEventLocked(entry)
	if err := s.persistLocked(); err != nil {
		return err
	}
	if s.backend != signalTrustBackendLocalFile {
		return nil
	}
	entry.RecordRef = event.RecordRef
	entry.PreviousRecordRef = event.PreviousRecordRef
	entry.AtUnix = event.AtUnix
	raw, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("signal trust store: encode audit: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(s.auditPath), 0o700); err != nil {
		return fmt.Errorf("signal trust store: create audit dir: %w", err)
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

func (s *signalTrustStore) appendEventLocked(entry signalTrustAuditEntry) *signalTrustEvent {
	if entry.AtUnix == 0 {
		entry.AtUnix = time.Now().Unix()
	}
	event := &signalTrustEvent{
		StoreRef:          firstNonEmpty(entry.StoreRef, s.ref),
		TrustRef:          entry.TrustRef,
		RecordRef:         entry.RecordRef,
		PreviousRecordRef: entry.PreviousRecordRef,
		Status:            entry.Status,
		Policy:            entry.Policy,
		ReasonRef:         entry.ReasonRef,
		AtUnix:            entry.AtUnix,
	}
	event.EventRef = signalTrustEventRef(event, len(s.events)+1)
	s.events = append(s.events, event)
	return event
}

func signalTrustHTTPConfig(cfg *contracts.SignalTrustStoreConfig) (*url.URL, *http.Client, error) {
	rawEndpoint := strings.TrimSpace(cfg.GetEndpointUrl())
	if rawEndpoint == "" {
		return nil, nil, fmt.Errorf("http backend requires endpoint_url")
	}
	parsed, err := url.Parse(rawEndpoint)
	if err != nil {
		return nil, nil, fmt.Errorf("http backend endpoint_url is invalid: %w", err)
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return nil, nil, fmt.Errorf("http backend endpoint_url requires scheme and host")
	}
	if parsed.User != nil {
		return nil, nil, fmt.Errorf("http backend endpoint_url must not contain userinfo")
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return nil, nil, fmt.Errorf("http backend endpoint_url scheme %q is unsupported", parsed.Scheme)
	}
	if parsed.Scheme == "http" {
		if !cfg.GetAllowInsecureHttp() {
			return nil, nil, fmt.Errorf("http backend endpoint_url uses http; set allow_insecure_http only for local fixtures")
		}
		if !signalTrustHTTPLocalHost(parsed.Hostname()) {
			return nil, nil, fmt.Errorf("http backend endpoint_url uses http for non-local host")
		}
	}
	if (strings.TrimSpace(cfg.GetAuthHeaderName()) == "") != (strings.TrimSpace(cfg.GetAuthHeaderEnv()) == "") {
		return nil, nil, fmt.Errorf("http backend auth_header_name and auth_header_env must be set together")
	}
	timeout := defaultSignalTrustHTTPTimeout
	if cfg.GetRequestTimeoutMs() != 0 {
		timeout = time.Duration(cfg.GetRequestTimeoutMs()) * time.Millisecond
	}
	if timeout > maxSignalTrustHTTPTimeout {
		return nil, nil, fmt.Errorf("http backend request_timeout_ms must be <= %d", maxSignalTrustHTTPTimeout.Milliseconds())
	}
	return parsed, &http.Client{Timeout: timeout}, nil
}

func signalTrustHTTPLocalHost(host string) bool {
	host = strings.Trim(strings.ToLower(host), "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *signalTrustStore) loadHTTP(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.httpSnapshotURL(), nil)
	if err != nil {
		return fmt.Errorf("signal trust store: build http load request: %w", err)
	}
	if err := s.authorizeHTTPRequest(req); err != nil {
		return fmt.Errorf("signal trust store: %w", err)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("signal trust store: http load snapshot: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("signal trust store: read http snapshot: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("signal trust store: http load snapshot status %d", resp.StatusCode)
	}
	var out signalTrustHTTPSnapshotResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return fmt.Errorf("signal trust store: decode http snapshot: %w", err)
	}
	switch out.Status {
	case "", "ok":
		if out.Snapshot == nil {
			if out.Status == "" {
				return fmt.Errorf("signal trust store: http snapshot is required")
			}
			return fmt.Errorf("signal trust store: http snapshot status ok without snapshot")
		}
		if err := s.applySnapshot(*out.Snapshot); err != nil {
			return err
		}
		s.generationRef = out.GenerationRef
		return nil
	case "not_found":
		s.generationRef = out.GenerationRef
		return nil
	default:
		return fmt.Errorf("signal trust store: http snapshot status %q", out.Status)
	}
}

func (s *signalTrustStore) persistHTTPLocked(ctx context.Context) error {
	snapshot, err := s.snapshotLocked()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(signalTrustHTTPPersistRequest{
		StoreRef:              s.ref,
		PreviousGenerationRef: s.generationRef,
		Snapshot:              snapshot,
	})
	if err != nil {
		return fmt.Errorf("signal trust store: encode http snapshot: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, s.httpSnapshotURL(), bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("signal trust store: build http persist request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if err := s.authorizeHTTPRequest(req); err != nil {
		return fmt.Errorf("signal trust store: %w", err)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("signal trust store: http persist snapshot: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("signal trust store: read http persist response: %w", err)
	}
	if resp.StatusCode == http.StatusConflict {
		return fmt.Errorf("signal trust store: generation conflict")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("signal trust store: http persist snapshot status %d", resp.StatusCode)
	}
	var out signalTrustHTTPPersistResponse
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &out); err != nil {
			return fmt.Errorf("signal trust store: decode http persist response: %w", err)
		}
	}
	if out.Status != "" && out.Status != "ok" {
		return fmt.Errorf("signal trust store: http persist status %q", out.Status)
	}
	if out.GenerationRef != "" {
		s.generationRef = out.GenerationRef
	}
	return nil
}

func (s *signalTrustStore) authorizeHTTPRequest(req *http.Request) error {
	if s.authHeaderName == "" && s.authHeaderEnv == "" {
		return nil
	}
	token := os.Getenv(s.authHeaderEnv)
	if token == "" {
		return fmt.Errorf("http backend auth_header_env %q is not set", s.authHeaderEnv)
	}
	req.Header.Set(s.authHeaderName, token)
	return nil
}

func (s *signalTrustStore) httpSnapshotURL() string {
	next := *s.endpointURL
	next.Path = strings.TrimRight(next.Path, "/") + "/snapshot"
	q := next.Query()
	q.Set("store_ref", s.ref)
	next.RawQuery = q.Encode()
	return next.String()
}

func (s *signalTrustStore) history(in signalTrustHistoryRequest) (*signalTrustHistoryResult, error) {
	limit := in.limit
	if limit == 0 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}
	statusFilter := map[string]struct{}{}
	for _, status := range in.statuses {
		status = strings.TrimSpace(status)
		if status != "" {
			statusFilter[status] = struct{}{}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.sinceEventRef != "" {
		cursorFound := false
		for _, event := range s.events {
			if event.EventRef == in.sinceEventRef {
				cursorFound = true
				break
			}
		}
		if !cursorFound {
			return nil, fmt.Errorf("signal trust history: unknown since_event_ref")
		}
	}
	events := make([]*signalTrustEvent, 0, limit)
	afterCursor := in.sinceEventRef == ""
	for _, event := range s.events {
		if !afterCursor {
			if event.EventRef == in.sinceEventRef {
				afterCursor = true
			}
			continue
		}
		if in.trustRef != "" && event.TrustRef != in.trustRef {
			continue
		}
		if len(statusFilter) > 0 {
			if _, ok := statusFilter[event.Status]; !ok {
				continue
			}
		}
		if uint32(len(events)) >= limit {
			break
		}
		events = append(events, cloneSignalTrustEvent(event))
	}
	nextEventRef := ""
	if len(events) > 0 {
		nextEventRef = events[len(events)-1].EventRef
	}
	return &signalTrustHistoryResult{
		events:       events,
		count:        uint32(len(events)),
		nextEventRef: nextEventRef,
		historyRef:   signalTrustHistoryRef(s.ref, in.trustRef, events),
	}, nil
}

func (s *signalTrustStore) policyCheck(in signalTrustPolicyCheckRequest) (*signalTrustPolicyCheckResult, error) {
	if in.trustRef == "" {
		return nil, fmt.Errorf("signal trust policy check: trust_ref is required")
	}
	allowedStatuses, err := normalizeSignalTrustPolicyStatuses(in.allowedLastStatuses)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policyCheckLocked(in, allowedStatuses, now), nil
}

func (s *signalTrustStore) policyCheckBatch(checks []signalTrustPolicyCheckRequest) ([]*signalTrustPolicyCheckResult, error) {
	if len(checks) == 0 {
		return nil, fmt.Errorf("signal trust policy check batch: at least one check is required")
	}
	if len(checks) > signalTrustPolicyBatchMaxSubjects {
		return nil, fmt.Errorf("signal trust policy check batch: at most %d subjects are allowed", signalTrustPolicyBatchMaxSubjects)
	}
	normalizedStatuses := make([]map[string]struct{}, len(checks))
	seen := make(map[string]struct{}, len(checks))
	for i, check := range checks {
		if check.trustRef == "" {
			return nil, fmt.Errorf("signal trust policy check batch: subject %d trust_ref is required", i)
		}
		if _, ok := seen[check.trustRef]; ok {
			return nil, fmt.Errorf("signal trust policy check batch: duplicate trust_ref %q", check.trustRef)
		}
		seen[check.trustRef] = struct{}{}
		allowedStatuses, err := normalizeSignalTrustPolicyStatuses(check.allowedLastStatuses)
		if err != nil {
			return nil, err
		}
		normalizedStatuses[i] = allowedStatuses
	}
	now := time.Now().Unix()

	s.mu.Lock()
	defer s.mu.Unlock()
	results := make([]*signalTrustPolicyCheckResult, 0, len(checks))
	for i, check := range checks {
		results = append(results, s.policyCheckLocked(check, normalizedStatuses[i], now))
	}
	return results, nil
}

func (s *signalTrustStore) policyCheckLocked(in signalTrustPolicyCheckRequest, allowedStatuses map[string]struct{}, now int64) *signalTrustPolicyCheckResult {
	record := s.records[in.trustRef]
	if record == nil {
		return s.policyCheckResultLocked(in, nil, nil, false, signalTrustPolicyReasonMissing)
	}
	if in.requiredRecordRef != "" && record.RecordRef != in.requiredRecordRef {
		return s.policyCheckResultLocked(in, record, nil, false, signalTrustPolicyReasonRecordMismatch)
	}
	if in.maxLastObservedAgeSeconds > 0 && record.LastObservedAtUnix <= now-int64(in.maxLastObservedAgeSeconds) {
		return s.policyCheckResultLocked(in, record, nil, false, signalTrustPolicyReasonStale)
	}
	lastEvent := s.latestTrustEventLocked(in.trustRef)
	if lastEvent == nil {
		if !in.allowLegacyRecord {
			return s.policyCheckResultLocked(in, record, nil, false, signalTrustPolicyReasonLegacyRecordWithoutHistory)
		}
		return s.policyCheckResultLocked(in, record, nil, true, signalTrustPolicyReasonLegacyRecord)
	}
	if _, ok := allowedStatuses[lastEvent.Status]; !ok {
		return s.policyCheckResultLocked(in, record, lastEvent, false, signalTrustPolicyReasonLastStatusDenied)
	}
	return s.policyCheckResultLocked(in, record, lastEvent, true, lastEvent.Status)
}

func (s *signalTrustStore) latestTrustEventLocked(trustRef string) *signalTrustEvent {
	for i := len(s.events) - 1; i >= 0; i-- {
		if s.events[i].TrustRef == trustRef {
			return s.events[i]
		}
	}
	return nil
}

func (s *signalTrustStore) policyCheckResultLocked(in signalTrustPolicyCheckRequest, record *signalTrustRecord, lastEvent *signalTrustEvent, allowed bool, reason string) *signalTrustPolicyCheckResult {
	var clonedRecord *signalTrustRecord
	if record != nil {
		clonedRecord = cloneSignalTrustRecord(record)
	}
	var clonedEvent *signalTrustEvent
	if lastEvent != nil {
		clonedEvent = cloneSignalTrustEvent(lastEvent)
	}
	lastObservedAtUnix := int64(0)
	if record != nil {
		lastObservedAtUnix = record.LastObservedAtUnix
	}
	return &signalTrustPolicyCheckResult{
		trustRef:           in.trustRef,
		allowed:            allowed,
		reason:             reason,
		record:             clonedRecord,
		lastEvent:          clonedEvent,
		lastObservedAtUnix: lastObservedAtUnix,
		policyRef:          signalTrustPolicyRef(s.ref, in.trustRef, record, lastEvent, reason, allowed),
		policyProfile:      in.policyProfile,
	}
}

func normalizeSignalTrustPolicyStatuses(statuses []string) (map[string]struct{}, error) {
	if len(statuses) == 0 {
		statuses = defaultSignalTrustPolicyAllowedStatuses
	}
	out := map[string]struct{}{}
	for _, status := range statuses {
		status = strings.TrimSpace(status)
		if status == "" {
			continue
		}
		if !isKnownSignalTrustStatus(status) {
			return nil, fmt.Errorf("signal trust policy check: unsupported trust status %q", safeSignalTrustRefForError(status))
		}
		out[status] = struct{}{}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("signal trust policy check: allowed_last_statuses is empty")
	}
	return out, nil
}

func isKnownSignalTrustStatus(status string) bool {
	switch status {
	case signalTrustStatusNewTrust,
		signalTrustStatusTrusted,
		signalTrustStatusChanged,
		signalTrustStatusMissing,
		signalTrustStatusExpectedMismatch,
		signalTrustStatusReset:
		return true
	default:
		return false
	}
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

func signalTrustEventRef(event *signalTrustEvent, ordinal int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%d\x00%d", event.StoreRef, event.TrustRef, event.Status, event.RecordRef, event.PreviousRecordRef, event.ReasonRef, event.AtUnix, ordinal)))
	return "signal-trust-event://" + hex.EncodeToString(sum[:16])
}

func signalTrustHistoryRef(storeRef, trustRef string, events []*signalTrustEvent) string {
	h := sha256.New()
	_, _ = h.Write([]byte(storeRef))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(trustRef))
	for _, event := range events {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(event.EventRef))
	}
	return "signal-trust-history://" + hex.EncodeToString(h.Sum(nil)[:16])
}

func signalTrustPolicyRef(storeRef, trustRef string, record *signalTrustRecord, event *signalTrustEvent, reason string, allowed bool) string {
	h := sha256.New()
	_, _ = h.Write([]byte(storeRef))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(trustRef))
	_, _ = h.Write([]byte{0})
	if record != nil {
		_, _ = h.Write([]byte(record.RecordRef))
	}
	_, _ = h.Write([]byte{0})
	if event != nil {
		_, _ = h.Write([]byte(event.EventRef))
	}
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(reason))
	if allowed {
		_, _ = h.Write([]byte{1})
	} else {
		_, _ = h.Write([]byte{0})
	}
	return "signal-trust-policy://" + hex.EncodeToString(h.Sum(nil)[:16])
}

func signalTrustPolicyBatchRef(storeRef string, decisions []*contracts.SignalTrustPolicyDecision) string {
	h := sha256.New()
	_, _ = h.Write([]byte(storeRef))
	for _, decision := range decisions {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(decision.GetTrustRef()))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(decision.GetRecordRef()))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(decision.GetLastEventRef()))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(decision.GetReason()))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(decision.GetPolicyProfile()))
		if decision.GetAllowed() {
			_, _ = h.Write([]byte{1})
		} else {
			_, _ = h.Write([]byte{0})
		}
	}
	return "signal-trust-policy-batch://" + hex.EncodeToString(h.Sum(nil)[:16])
}

func safeSignalTrustRefForError(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "<empty>"
	}
	for _, r := range ref {
		if r < 0x20 || r > 0x7e {
			return "<redacted-ref>"
		}
	}
	if len(ref) > 96 {
		return ref[:96] + "..."
	}
	return ref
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

func cloneSignalTrustEvent(in *signalTrustEvent) *signalTrustEvent {
	if in == nil {
		return nil
	}
	out := *in
	return &out
}

func cloneSignalTrustEvents(in []*signalTrustEvent) []*signalTrustEvent {
	out := make([]*signalTrustEvent, 0, len(in))
	for _, event := range in {
		if event != nil {
			out = append(out, cloneSignalTrustEvent(event))
		}
	}
	return out
}
