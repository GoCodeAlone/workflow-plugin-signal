package internal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
	_ "modernc.org/sqlite"
)

const (
	envelopeStoreBackendMemory    = "memory"
	envelopeStoreBackendLocalFile = "local_file"
	envelopeStoreBackendSQLite    = "sqlite"
	envelopeStoreBackendObject    = "object_store"
	envelopeStoreBackendHTTP      = "http"
	envelopeStoreSchemaVersion    = 1

	defaultEnvelopeStoreHTTPTimeout = 5 * time.Second
	maxEnvelopeStoreHTTPTimeout     = 60 * time.Second
	defaultEnvelopeStatusLimit      = 100
	maxEnvelopeStatusLimit          = 500
	maxEnvelopeStatusRefLength      = 512
)

type envelopeStoreModule struct {
	lifecycleModule
	name   string
	config *contracts.EnvelopeStoreConfig
	store  *envelopeStore
}

type envelopeStore struct {
	mu     sync.Mutex
	config *contracts.EnvelopeStoreConfig
	state  envelopeStoreState
	db     *sql.DB

	endpointURL    *url.URL
	authHeaderName string
	authHeaderEnv  string
	httpClient     *http.Client
	generationRef  string
}

type envelopeStorePersistedSnapshot struct {
	SchemaVersion int                `json:"schema_version"`
	StoreRef      string             `json:"store_ref"`
	Checksum      string             `json:"checksum"`
	State         envelopeStoreState `json:"state"`
}

type envelopeStoreObject struct {
	SchemaVersion int                             `json:"schema_version"`
	Backend       string                          `json:"backend"`
	StoreRef      string                          `json:"store_ref"`
	Snapshot      *envelopeStorePersistedSnapshot `json:"snapshot"`
}

type envelopeStoreHTTPSnapshotResponse struct {
	Status        string                          `json:"status"`
	GenerationRef string                          `json:"generation_ref"`
	Snapshot      *envelopeStorePersistedSnapshot `json:"snapshot,omitempty"`
}

type envelopeStoreHTTPPersistRequest struct {
	StoreRef              string                          `json:"store_ref"`
	PreviousGenerationRef string                          `json:"previous_generation_ref"`
	Snapshot              *envelopeStorePersistedSnapshot `json:"snapshot"`
}

type envelopeStoreHTTPPersistResponse struct {
	Status        string `json:"status"`
	GenerationRef string `json:"generation_ref"`
}

type envelopeStoreState struct {
	Version uint32                     `json:"version"`
	Outbox  map[string]*envelopeRecord `json:"outbox"`
	Inbox   map[string]*envelopeRecord `json:"inbox"`
}

type envelopeRecord struct {
	Envelope           *contracts.SignalEnvelope `json:"envelope"`
	EnvelopeRef        string                    `json:"envelope_ref"`
	Queue              string                    `json:"queue"`
	Status             string                    `json:"status"`
	SenderRef          string                    `json:"sender_ref,omitempty"`
	RecipientRef       string                    `json:"recipient_ref,omitempty"`
	CustodyRef         string                    `json:"custody_ref,omitempty"`
	AuthzRef           string                    `json:"authz_ref,omitempty"`
	MessageRef         string                    `json:"message_ref,omitempty"`
	IdempotencyKey     string                    `json:"idempotency_key,omitempty"`
	CreatedAtUnix      int64                     `json:"created_at_unix,omitempty"`
	ClaimedAtUnix      int64                     `json:"claimed_at_unix,omitempty"`
	ReceivedAtUnix     int64                     `json:"received_at_unix,omitempty"`
	LeaseRef           string                    `json:"lease_ref,omitempty"`
	LeaseExpiresAtUnix int64                     `json:"lease_expires_at_unix,omitempty"`
	AckedAtUnix        int64                     `json:"acked_at_unix,omitempty"`
	ReleasedAtUnix     int64                     `json:"released_at_unix,omitempty"`
	AttemptCount       uint32                    `json:"attempt_count,omitempty"`
	LastErrorRef       string                    `json:"last_error_ref,omitempty"`
	DeadLetteredAtUnix int64                     `json:"dead_lettered_at_unix,omitempty"`
	DeadLetteredByRef  string                    `json:"dead_lettered_by_ref,omitempty"`
	ReasonRef          string                    `json:"reason_ref,omitempty"`
	RequeueCount       uint32                    `json:"requeue_count,omitempty"`
	LastRequeuedAtUnix int64                     `json:"last_requeued_at_unix,omitempty"`
	LastRequeuedByRef  string                    `json:"last_requeued_by_ref,omitempty"`
	LastRequeueReason  string                    `json:"last_requeue_reason_ref,omitempty"`
}

var (
	errEnvelopeStoreLocalFileDenied = errors.New("signal envelope store: local_file backend requires explicit opt-in")

	signalEnvelopeStoresMu sync.RWMutex
	signalEnvelopeStores   = map[string]*envelopeStore{}
)

func newEnvelopeStoreModule(name string, cfg *contracts.EnvelopeStoreConfig) (*envelopeStoreModule, error) {
	if cfg == nil {
		cfg = &contracts.EnvelopeStoreConfig{}
	}
	backend := cfg.GetBackend()
	if backend == "" {
		backend = envelopeStoreBackendMemory
		cfg.Backend = backend
	}
	switch backend {
	case envelopeStoreBackendMemory:
	case envelopeStoreBackendLocalFile:
		if !cfg.GetAllowLocalFileEnvelope() {
			return nil, errEnvelopeStoreLocalFileDenied
		}
		if cfg.GetStoragePath() == "" {
			return nil, fmt.Errorf("signal envelope store: storage_path is required")
		}
		if productionPolicyMode(cfg.GetPolicyMode()) {
			return nil, fmt.Errorf("signal envelope store: production policy rejects local_file backend")
		}
	case envelopeStoreBackendSQLite:
		if !cfg.GetAllowSqliteBackend() {
			return nil, fmt.Errorf("signal envelope store: sqlite backend requires explicit opt-in")
		}
		if cfg.GetStoragePath() == "" {
			return nil, fmt.Errorf("signal envelope store: storage_path is required")
		}
		if productionPolicyMode(cfg.GetPolicyMode()) {
			return nil, fmt.Errorf("signal envelope store: production policy rejects sqlite backend")
		}
	case envelopeStoreBackendObject:
		if !cfg.GetAllowObjectStoreBackend() {
			return nil, fmt.Errorf("signal envelope store: object_store backend requires allow_object_store_backend")
		}
		if cfg.GetStoragePath() == "" {
			return nil, fmt.Errorf("signal envelope store: storage_path is required")
		}
		if productionPolicyMode(cfg.GetPolicyMode()) {
			return nil, fmt.Errorf("signal envelope store: production policy rejects object_store backend")
		}
	case envelopeStoreBackendHTTP:
		if _, _, err := envelopeStoreHTTPConfig(cfg); err != nil {
			return nil, fmt.Errorf("signal envelope store: %w", err)
		}
	default:
		return nil, fmt.Errorf("signal envelope store: unsupported backend %q", backend)
	}
	return &envelopeStoreModule{name: name, config: cfg}, nil
}

func (m *envelopeStoreModule) Init() error {
	store := &envelopeStore{
		config: m.config,
		state: envelopeStoreState{
			Version: 1,
			Outbox:  map[string]*envelopeRecord{},
			Inbox:   map[string]*envelopeRecord{},
		},
	}
	if m.config.GetBackend() == envelopeStoreBackendLocalFile {
		if err := store.load(); err != nil {
			return err
		}
	}
	if m.config.GetBackend() == envelopeStoreBackendSQLite {
		if err := store.openSQLite(); err != nil {
			return err
		}
		if err := store.loadSQLite(); err != nil {
			_ = store.close()
			return err
		}
	}
	if m.config.GetBackend() == envelopeStoreBackendObject {
		if err := store.loadObjectStore(); err != nil {
			return err
		}
	}
	if m.config.GetBackend() == envelopeStoreBackendHTTP {
		endpoint, client, err := envelopeStoreHTTPConfig(m.config)
		if err != nil {
			return fmt.Errorf("signal envelope store: %w", err)
		}
		store.endpointURL = endpoint
		store.httpClient = client
		store.authHeaderName = strings.TrimSpace(m.config.GetAuthHeaderName())
		store.authHeaderEnv = strings.TrimSpace(m.config.GetAuthHeaderEnv())
		if err := store.loadHTTP(context.Background()); err != nil {
			return err
		}
	}
	m.store = store
	signalEnvelopeStoresMu.Lock()
	signalEnvelopeStores[m.name] = store
	if ref := m.config.GetStoreRef(); ref != "" {
		signalEnvelopeStores[ref] = store
	}
	signalEnvelopeStoresMu.Unlock()
	return nil
}

func (m *envelopeStoreModule) Stop(context.Context) error {
	if m.store == nil {
		return nil
	}
	signalEnvelopeStoresMu.Lock()
	for ref, store := range signalEnvelopeStores {
		if store == m.store {
			delete(signalEnvelopeStores, ref)
		}
	}
	signalEnvelopeStoresMu.Unlock()
	return m.store.close()
}

func lookupSignalEnvelopeStore(ref string) (*envelopeStore, error) {
	if ref == "" {
		return nil, fmt.Errorf("signal envelope store: store_ref is required")
	}
	signalEnvelopeStoresMu.RLock()
	store := signalEnvelopeStores[ref]
	signalEnvelopeStoresMu.RUnlock()
	if store == nil {
		return nil, fmt.Errorf("signal envelope store: %q is not registered", ref)
	}
	return store, nil
}

func envelopeStoreSnapshot(ref string) ([]byte, error) {
	store, err := lookupSignalEnvelopeStore(ref)
	if err != nil {
		return nil, err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	return json.Marshal(store.state)
}

func (s *envelopeStore) enqueueOutbox(in *contracts.OutboxEnqueueInput) (*envelopeRecord, error) {
	if in.GetEnvelope() == nil {
		return nil, fmt.Errorf("signal outbox enqueue: envelope is required")
	}
	if len(in.GetEnvelope().GetCiphertext()) == 0 {
		return nil, fmt.Errorf("signal outbox enqueue: ciphertext is required")
	}
	if in.GetCustodyRef() == "" {
		return nil, fmt.Errorf("signal outbox enqueue: custody_ref is required")
	}
	if in.GetAuthzRef() == "" {
		return nil, fmt.Errorf("signal outbox enqueue: authz_ref is required")
	}
	if in.GetSenderRef() == "" {
		return nil, fmt.Errorf("signal outbox enqueue: sender_ref is required")
	}
	if in.GetRecipientRef() == "" {
		return nil, fmt.Errorf("signal outbox enqueue: recipient_ref is required")
	}
	if in.GetIdempotencyKey() == "" && in.GetMessageRef() == "" {
		return nil, fmt.Errorf("signal outbox enqueue: idempotency_key or message_ref is required")
	}
	ref := envelopeRef("outbox", in.GetIdempotencyKey(), in.GetSenderRef(), in.GetRecipientRef(), in.GetMessageRef())
	now := envelopeUnixTime(in.GetRequestedAtUnix())
	record := &envelopeRecord{
		Envelope:       cloneSignalEnvelope(in.GetEnvelope()),
		EnvelopeRef:    ref,
		Queue:          "outbox",
		Status:         "queued",
		SenderRef:      in.GetSenderRef(),
		RecipientRef:   in.GetRecipientRef(),
		CustodyRef:     in.GetCustodyRef(),
		AuthzRef:       in.GetAuthzRef(),
		MessageRef:     in.GetMessageRef(),
		IdempotencyKey: in.GetIdempotencyKey(),
		CreatedAtUnix:  now,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Outbox[ref] = record
	s.enforceRetentionLocked(s.state.Outbox)
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	return cloneEnvelopeRecord(record), nil
}

func (s *envelopeStore) enqueueOutboxBatch(in *contracts.OutboxEnqueueBatchInput, maxItems uint32) ([]*contracts.OutboxEnqueueBatchResult, error) {
	if in == nil {
		return nil, fmt.Errorf("signal outbox enqueue batch: input is required")
	}
	items := in.GetItems()
	if len(items) == 0 {
		return nil, fmt.Errorf("signal outbox enqueue batch: items are required")
	}
	if maxItems == 0 {
		maxItems = 100
	}
	if len(items) > int(maxItems) {
		return nil, fmt.Errorf("signal outbox enqueue batch: item count exceeds max_items")
	}
	type preparedItem struct {
		item   *contracts.OutboxEnqueueBatchItem
		ref    string
		record *envelopeRecord
	}
	seenRefs := map[string]struct{}{}
	seenIdempotency := map[string]struct{}{}
	prepared := make([]preparedItem, 0, len(items))
	now := envelopeUnixTime(in.GetRequestedAtUnix())
	for i, item := range items {
		if item == nil {
			return nil, fmt.Errorf("signal outbox enqueue batch: item %d is required", i)
		}
		if item.GetEnvelope() == nil {
			return nil, fmt.Errorf("signal outbox enqueue batch: item %d envelope is required", i)
		}
		if len(item.GetEnvelope().GetCiphertext()) == 0 {
			return nil, fmt.Errorf("signal outbox enqueue batch: item %d ciphertext is required", i)
		}
		if item.GetCustodyRef() == "" {
			return nil, fmt.Errorf("signal outbox enqueue batch: item %d custody_ref is required", i)
		}
		if item.GetAuthzRef() == "" {
			return nil, fmt.Errorf("signal outbox enqueue batch: item %d authz_ref is required", i)
		}
		if item.GetSenderRef() == "" {
			return nil, fmt.Errorf("signal outbox enqueue batch: item %d sender_ref is required", i)
		}
		if item.GetRecipientRef() == "" {
			return nil, fmt.Errorf("signal outbox enqueue batch: item %d recipient_ref is required", i)
		}
		if item.GetIdempotencyKey() == "" && item.GetMessageRef() == "" {
			return nil, fmt.Errorf("signal outbox enqueue batch: item %d idempotency_key or message_ref is required", i)
		}
		ref := firstNonEmpty(item.GetEnvelopeRef(), envelopeRef("outbox", item.GetIdempotencyKey(), item.GetSenderRef(), item.GetRecipientRef(), item.GetMessageRef()))
		if _, ok := seenRefs[ref]; ok {
			return nil, fmt.Errorf("signal outbox enqueue batch: duplicate envelope_ref")
		}
		seenRefs[ref] = struct{}{}
		if key := item.GetIdempotencyKey(); key != "" {
			if _, ok := seenIdempotency[key]; ok {
				return nil, fmt.Errorf("signal outbox enqueue batch: duplicate idempotency_key")
			}
			seenIdempotency[key] = struct{}{}
		}
		prepared = append(prepared, preparedItem{
			item: item,
			ref:  ref,
			record: &envelopeRecord{
				Envelope:       cloneSignalEnvelope(item.GetEnvelope()),
				EnvelopeRef:    ref,
				Queue:          "outbox",
				Status:         "queued",
				SenderRef:      item.GetSenderRef(),
				RecipientRef:   item.GetRecipientRef(),
				CustodyRef:     item.GetCustodyRef(),
				AuthzRef:       item.GetAuthzRef(),
				MessageRef:     item.GetMessageRef(),
				IdempotencyKey: item.GetIdempotencyKey(),
				CreatedAtUnix:  now,
			},
		})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	before := cloneEnvelopeStoreState(s.state)
	results := make([]*contracts.OutboxEnqueueBatchResult, 0, len(prepared))
	for _, candidate := range prepared {
		if existing := s.state.Outbox[candidate.ref]; existing != nil {
			if !outboxRecordMatchesBatchItem(existing, candidate.item) {
				return nil, fmt.Errorf("signal outbox enqueue batch: idempotent retry mismatch for %q", candidate.ref)
			}
			results = append(results, outboxBatchResult(existing, true))
			continue
		}
		s.state.Outbox[candidate.ref] = candidate.record
		results = append(results, outboxBatchResult(candidate.record, false))
	}
	s.enforceRetentionLocked(s.state.Outbox)
	if err := s.persistLocked(); err != nil {
		s.state = before
		return nil, err
	}
	return results, nil
}

func (s *envelopeStore) claimOutbox(in *contracts.OutboxClaimInput) (*envelopeRecord, error) {
	if in.GetEnvelopeRef() == "" {
		return nil, fmt.Errorf("signal outbox claim: envelope_ref is required")
	}
	if in.GetClaimantRef() == "" {
		return nil, fmt.Errorf("signal outbox claim: claimant_ref is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.state.Outbox[in.GetEnvelopeRef()]
	if record == nil {
		return nil, fmt.Errorf("signal outbox claim: %q is not queued", in.GetEnvelopeRef())
	}
	if record.Status != "queued" {
		return nil, fmt.Errorf("signal outbox claim: %q is already %s", in.GetEnvelopeRef(), record.Status)
	}
	record.Status = "claimed"
	record.ClaimedAtUnix = envelopeUnixTime(in.GetRequestedAtUnix())
	record.LeaseRef = "lease://signal/outbox/" + sanitizeEnvelopeRefPart(firstNonEmpty(in.GetLeaseId(), in.GetClaimantRef())) + "/" + sanitizeEnvelopeRefPart(in.GetEnvelopeRef())
	record.ReleasedAtUnix = 0
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	return cloneEnvelopeRecord(record), nil
}

func (s *envelopeStore) claimOutboxNext(in *contracts.OutboxClaimNextInput) (*envelopeRecord, error) {
	batchIn := &contracts.OutboxClaimBatchInput{
		StoreRef:        in.GetStoreRef(),
		ClaimantRef:     in.GetClaimantRef(),
		LeaseId:         in.GetLeaseId(),
		Status:          in.GetStatus(),
		Limit:           1,
		SenderRef:       in.GetSenderRef(),
		RecipientRef:    in.GetRecipientRef(),
		MessageRef:      in.GetMessageRef(),
		EnvelopeRefs:    in.GetEnvelopeRefs(),
		OlderThanUnix:   in.GetOlderThanUnix(),
		NotBeforeUnix:   in.GetNotBeforeUnix(),
		MaxAttempts:     in.GetMaxAttempts(),
		RequestedAtUnix: in.GetRequestedAtUnix(),
	}
	records, err := s.claimOutboxBatch(batchIn, 1)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("signal outbox claim next: no eligible queued envelopes")
	}
	return records[0], nil
}

func (s *envelopeStore) claimOutboxBatch(in *contracts.OutboxClaimBatchInput, maxItems uint32) ([]*envelopeRecord, error) {
	if in.GetClaimantRef() == "" {
		return nil, fmt.Errorf("signal outbox claim batch: claimant_ref is required")
	}
	status := firstNonEmpty(in.GetStatus(), "queued")
	if status != "queued" {
		return nil, fmt.Errorf("signal outbox claim batch: unsupported status %q", status)
	}
	limit := firstNonZero(in.GetLimit(), maxItems)
	if limit == 0 {
		limit = 1
	}
	if maxItems > 0 && limit > maxItems {
		return nil, fmt.Errorf("signal outbox claim batch: limit exceeds max_items")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	candidates, err := s.outboxClaimCandidatesLocked(in, int(limit))
	if err != nil {
		return nil, err
	}
	before := cloneEnvelopeStoreState(s.state)
	now := envelopeUnixTime(in.GetRequestedAtUnix())
	for _, record := range candidates {
		record.Status = "claimed"
		record.ClaimedAtUnix = now
		record.LeaseRef = "lease://signal/outbox/" + sanitizeEnvelopeRefPart(firstNonEmpty(in.GetLeaseId(), in.GetClaimantRef())) + "/" + sanitizeEnvelopeRefPart(record.EnvelopeRef)
		record.ReleasedAtUnix = 0
	}
	if err := s.persistLocked(); err != nil {
		s.state = before
		return nil, err
	}
	out := make([]*envelopeRecord, 0, len(candidates))
	for _, record := range candidates {
		out = append(out, cloneEnvelopeRecord(record))
	}
	return out, nil
}

func (s *envelopeStore) outboxClaimCandidatesLocked(in *contracts.OutboxClaimBatchInput, limit int) ([]*envelopeRecord, error) {
	refs := in.GetEnvelopeRefs()
	candidates := make([]*envelopeRecord, 0, limit)
	seen := map[string]struct{}{}
	if len(refs) > 0 {
		for _, ref := range refs {
			if ref == "" {
				return nil, fmt.Errorf("signal outbox claim batch: envelope_ref is required")
			}
			if _, ok := seen[ref]; ok {
				return nil, fmt.Errorf("signal outbox claim batch: duplicate envelope_ref")
			}
			seen[ref] = struct{}{}
			record := s.state.Outbox[ref]
			if record == nil {
				return nil, fmt.Errorf("signal outbox claim batch: %q is not queued", ref)
			}
			if !outboxClaimEligible(record, in) {
				return nil, fmt.Errorf("signal outbox claim batch: %q is not eligible", ref)
			}
			candidates = append(candidates, record)
		}
	} else {
		for _, record := range s.state.Outbox {
			if outboxClaimEligible(record, in) {
				candidates = append(candidates, record)
			}
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].CreatedAtUnix != candidates[j].CreatedAtUnix {
			return candidates[i].CreatedAtUnix < candidates[j].CreatedAtUnix
		}
		return candidates[i].EnvelopeRef < candidates[j].EnvelopeRef
	})
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	return candidates, nil
}

func outboxClaimEligible(record *envelopeRecord, in *contracts.OutboxClaimBatchInput) bool {
	if record == nil || record.Status != "queued" {
		return false
	}
	if sender := in.GetSenderRef(); sender != "" && record.SenderRef != sender {
		return false
	}
	if recipient := in.GetRecipientRef(); recipient != "" && record.RecipientRef != recipient {
		return false
	}
	if message := in.GetMessageRef(); message != "" && record.MessageRef != message {
		return false
	}
	if older := in.GetOlderThanUnix(); older > 0 && record.CreatedAtUnix > older {
		return false
	}
	if notBefore := in.GetNotBeforeUnix(); notBefore > 0 && record.CreatedAtUnix < notBefore {
		return false
	}
	if maxAttempts := in.GetMaxAttempts(); maxAttempts > 0 && record.AttemptCount >= maxAttempts {
		return false
	}
	return true
}

func (s *envelopeStore) ackOutbox(in *contracts.OutboxAckInput) (*envelopeRecord, error) {
	if in.GetEnvelopeRef() == "" {
		return nil, fmt.Errorf("signal outbox ack: envelope_ref is required")
	}
	if in.GetLeaseRef() == "" {
		return nil, fmt.Errorf("signal outbox ack: lease_ref is required")
	}
	if in.GetAckedByRef() == "" {
		return nil, fmt.Errorf("signal outbox ack: acked_by_ref is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.state.Outbox[in.GetEnvelopeRef()]
	if record == nil {
		return nil, fmt.Errorf("signal outbox ack: %q is not queued", in.GetEnvelopeRef())
	}
	if record.Status != "claimed" {
		return nil, fmt.Errorf("signal outbox ack: %q is %s", in.GetEnvelopeRef(), record.Status)
	}
	if record.LeaseRef != in.GetLeaseRef() {
		return nil, fmt.Errorf("signal outbox ack: lease_ref does not match active lease")
	}
	record.Status = "acked"
	record.AckedAtUnix = envelopeUnixTime(in.GetRequestedAtUnix())
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	return cloneEnvelopeRecord(record), nil
}

func (s *envelopeStore) releaseOutbox(in *contracts.OutboxReleaseInput, deadLetterOnMaxAttempts bool) (*envelopeRecord, error) {
	if in.GetEnvelopeRef() == "" {
		return nil, fmt.Errorf("signal outbox release: envelope_ref is required")
	}
	if in.GetLeaseRef() == "" {
		return nil, fmt.Errorf("signal outbox release: lease_ref is required")
	}
	if in.GetReleasedByRef() == "" {
		return nil, fmt.Errorf("signal outbox release: released_by_ref is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.state.Outbox[in.GetEnvelopeRef()]
	if record == nil {
		return nil, fmt.Errorf("signal outbox release: %q is not queued", in.GetEnvelopeRef())
	}
	if record.Status != "claimed" {
		return nil, fmt.Errorf("signal outbox release: %q is %s", in.GetEnvelopeRef(), record.Status)
	}
	if record.LeaseRef != in.GetLeaseRef() {
		return nil, fmt.Errorf("signal outbox release: lease_ref does not match active lease")
	}
	nextAttempt := record.AttemptCount + 1
	if max := in.GetMaxAttempts(); max > 0 && nextAttempt >= max {
		if deadLetterOnMaxAttempts {
			record.Status = "dead_lettered"
			record.DeadLetteredAtUnix = envelopeUnixTime(in.GetRequestedAtUnix())
			record.DeadLetteredByRef = in.GetReleasedByRef()
			record.AttemptCount = nextAttempt
			record.LastErrorRef = in.GetLastErrorRef()
			if err := s.persistLocked(); err != nil {
				return nil, err
			}
			return cloneEnvelopeRecord(record), nil
		}
		return nil, fmt.Errorf("signal outbox release: max attempts reached")
	}
	record.Status = "queued"
	record.LeaseRef = ""
	record.ClaimedAtUnix = 0
	record.ReleasedAtUnix = envelopeUnixTime(in.GetRequestedAtUnix())
	record.AttemptCount = nextAttempt
	record.LastErrorRef = in.GetLastErrorRef()
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	return cloneEnvelopeRecord(record), nil
}

func (s *envelopeStore) deadLetterOutbox(in *contracts.OutboxDeadLetterInput) (*envelopeRecord, error) {
	if in.GetEnvelopeRef() == "" {
		return nil, fmt.Errorf("signal outbox dead-letter: envelope_ref is required")
	}
	if in.GetLeaseRef() == "" {
		return nil, fmt.Errorf("signal outbox dead-letter: lease_ref is required")
	}
	if in.GetDeadLetteredByRef() == "" {
		return nil, fmt.Errorf("signal outbox dead-letter: dead_lettered_by_ref is required")
	}
	if in.GetReasonRef() == "" {
		return nil, fmt.Errorf("signal outbox dead-letter: reason_ref is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.state.Outbox[in.GetEnvelopeRef()]
	if record == nil {
		return nil, fmt.Errorf("signal outbox dead-letter: %q is not queued", in.GetEnvelopeRef())
	}
	if record.Status != "claimed" {
		return nil, fmt.Errorf("signal outbox dead-letter: %q is %s", in.GetEnvelopeRef(), record.Status)
	}
	if record.LeaseRef != in.GetLeaseRef() {
		return nil, fmt.Errorf("signal outbox dead-letter: lease_ref does not match active lease")
	}
	record.Status = "dead_lettered"
	record.DeadLetteredAtUnix = envelopeUnixTime(in.GetRequestedAtUnix())
	record.DeadLetteredByRef = in.GetDeadLetteredByRef()
	record.ReasonRef = in.GetReasonRef()
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	return cloneEnvelopeRecord(record), nil
}

func (s *envelopeStore) requeueOutbox(in *contracts.OutboxRequeueInput) (*envelopeRecord, error) {
	if in.GetEnvelopeRef() == "" {
		return nil, fmt.Errorf("signal outbox requeue: envelope_ref is required")
	}
	requeuedByRef := strings.TrimSpace(in.GetRequeuedByRef())
	reasonRef := strings.TrimSpace(in.GetReasonRef())
	if err := requireShapedEnvelopeOperatorRef("signal outbox requeue", "requeued_by_ref", requeuedByRef); err != nil {
		return nil, err
	}
	if err := requireShapedEnvelopeOperatorRef("signal outbox requeue", "reason_ref", reasonRef); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.state.Outbox[in.GetEnvelopeRef()]
	if record == nil {
		return nil, fmt.Errorf("signal outbox requeue: %q is not dead_lettered", in.GetEnvelopeRef())
	}
	if record.Status != "dead_lettered" {
		return nil, fmt.Errorf("signal outbox requeue: %q is %s", in.GetEnvelopeRef(), record.Status)
	}
	before := cloneEnvelopeRecord(record)
	record.Status = "queued"
	record.LeaseRef = ""
	record.ClaimedAtUnix = 0
	record.DeadLetteredAtUnix = 0
	record.DeadLetteredByRef = ""
	record.ReleasedAtUnix = 0
	record.ReasonRef = ""
	if in.GetClearLastError() {
		record.LastErrorRef = ""
	}
	record.RequeueCount++
	record.LastRequeuedAtUnix = envelopeUnixTime(in.GetRequestedAtUnix())
	record.LastRequeuedByRef = requeuedByRef
	record.LastRequeueReason = reasonRef
	if err := s.persistLocked(); err != nil {
		s.state.Outbox[in.GetEnvelopeRef()] = before
		return nil, err
	}
	return cloneEnvelopeRecord(record), nil
}

func (s *envelopeStore) status(in *contracts.EnvelopeStatusInput) ([]*contracts.EnvelopeStatusItem, bool, error) {
	if in == nil {
		in = &contracts.EnvelopeStatusInput{}
	}
	limit := int(in.GetLimit())
	if limit == 0 {
		limit = defaultEnvelopeStatusLimit
	}
	if limit > maxEnvelopeStatusLimit {
		limit = maxEnvelopeStatusLimit
	}
	if limit < 0 {
		limit = defaultEnvelopeStatusLimit
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var records []*envelopeRecord
	add := func(queue map[string]*envelopeRecord) {
		for _, record := range queue {
			if envelopeStatusMatches(record, in) {
				records = append(records, cloneEnvelopeRecord(record))
			}
		}
	}
	switch in.GetQueue() {
	case "", "outbox":
		add(s.state.Outbox)
	case "inbox":
		add(s.state.Inbox)
	default:
		return nil, false, fmt.Errorf("signal envelope status: unsupported queue %q", in.GetQueue())
	}
	if in.GetQueue() == "" {
		add(s.state.Inbox)
	}
	sort.Slice(records, func(i, j int) bool {
		left, right := envelopeRecordSortTime(records[i]), envelopeRecordSortTime(records[j])
		if left != right {
			return left < right
		}
		return records[i].EnvelopeRef < records[j].EnvelopeRef
	})
	truncated := len(records) > limit
	if truncated {
		records = records[:limit]
	}
	items := make([]*contracts.EnvelopeStatusItem, 0, len(records))
	for _, record := range records {
		items = append(items, envelopeStatusItem(record))
	}
	return items, truncated, nil
}

func (s *envelopeStore) purge(in *contracts.EnvelopePurgeInput) ([]*contracts.EnvelopePurgeItem, int, bool, error) {
	if in == nil {
		in = &contracts.EnvelopePurgeInput{}
	}
	execute := in.GetExecutePurge()
	if execute {
		if err := requireShapedEnvelopeOperatorRef("signal envelope purge", "purged_by_ref", in.GetPurgedByRef()); err != nil {
			return nil, 0, false, err
		}
		if err := requireShapedEnvelopeOperatorRef("signal envelope purge", "reason_ref", in.GetReasonRef()); err != nil {
			return nil, 0, false, err
		}
		if in.GetStatus() != "" && !isTerminalEnvelopePurgeStatus(in.GetQueue(), in.GetStatus()) {
			return nil, 0, false, fmt.Errorf("signal envelope purge: status %q is not terminal", in.GetStatus())
		}
	}
	limit := int(in.GetLimit())
	if limit == 0 {
		limit = defaultEnvelopeStatusLimit
	}
	if limit > maxEnvelopeStatusLimit {
		limit = maxEnvelopeStatusLimit
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	type purgeCandidate struct {
		ref    string
		record *envelopeRecord
		queue  map[string]*envelopeRecord
	}
	var candidates []purgeCandidate
	add := func(queue map[string]*envelopeRecord) {
		for ref, record := range queue {
			if envelopePurgeMatches(record, in) {
				candidates = append(candidates, purgeCandidate{ref: ref, record: cloneEnvelopeRecord(record), queue: queue})
			}
		}
	}
	switch in.GetQueue() {
	case "", "outbox":
		add(s.state.Outbox)
	case "inbox":
		add(s.state.Inbox)
	default:
		return nil, 0, false, fmt.Errorf("signal envelope purge: unsupported queue %q", in.GetQueue())
	}
	if in.GetQueue() == "" {
		add(s.state.Inbox)
	}
	sort.Slice(candidates, func(i, j int) bool {
		left, right := envelopeRecordSortTime(candidates[i].record), envelopeRecordSortTime(candidates[j].record)
		if left != right {
			return left < right
		}
		return candidates[i].record.EnvelopeRef < candidates[j].record.EnvelopeRef
	})
	matchedCount := len(candidates)
	truncated := matchedCount > limit
	if truncated {
		candidates = candidates[:limit]
	}
	items := make([]*contracts.EnvelopePurgeItem, 0, len(candidates))
	for _, candidate := range candidates {
		items = append(items, envelopePurgeItem(candidate.record))
	}
	if execute {
		before := cloneEnvelopeStoreState(s.state)
		for _, candidate := range candidates {
			delete(candidate.queue, candidate.ref)
		}
		if err := s.persistLocked(); err != nil {
			s.state = before
			return nil, 0, false, err
		}
	}
	return items, matchedCount, truncated, nil
}

func (s *envelopeStore) receiveInbox(in *contracts.InboxReceiveInput) (*envelopeRecord, error) {
	if in.GetEnvelope() == nil {
		return nil, fmt.Errorf("signal inbox receive: envelope is required")
	}
	if len(in.GetEnvelope().GetCiphertext()) == 0 {
		return nil, fmt.Errorf("signal inbox receive: ciphertext is required")
	}
	ref := firstNonEmpty(in.GetEnvelopeRef(), envelopeRef("inbox", in.GetIdempotencyKey(), in.GetRecipientRef(), in.GetEnvelope().GetSenderId(), ""))
	record := &envelopeRecord{
		Envelope:       cloneSignalEnvelope(in.GetEnvelope()),
		EnvelopeRef:    ref,
		Queue:          "inbox",
		Status:         "received",
		RecipientRef:   in.GetRecipientRef(),
		ReceivedAtUnix: envelopeUnixTime(in.GetRequestedAtUnix()),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Inbox[ref] = record
	s.enforceRetentionLocked(s.state.Inbox)
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	return cloneEnvelopeRecord(record), nil
}

func (s *envelopeStore) claimInbox(in *contracts.InboxClaimInput) (*envelopeRecord, error) {
	if in.GetEnvelopeRef() == "" {
		return nil, fmt.Errorf("signal inbox claim: envelope_ref is required")
	}
	if in.GetClaimantRef() == "" {
		return nil, fmt.Errorf("signal inbox claim: claimant_ref is required")
	}
	now := envelopeUnixTime(in.GetRequestedAtUnix())
	ttl := in.GetLeaseTtlSeconds()
	if ttl == 0 {
		ttl = 300
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.state.Inbox[in.GetEnvelopeRef()]
	if record == nil {
		return nil, fmt.Errorf("signal inbox claim: %q is not received", in.GetEnvelopeRef())
	}
	if record.Status != "received" {
		return nil, fmt.Errorf("signal inbox claim: %q is %s", in.GetEnvelopeRef(), record.Status)
	}
	record.Status = "claimed"
	record.ClaimedAtUnix = now
	record.LeaseRef = "lease://signal/inbox/" + sanitizeEnvelopeRefPart(firstNonEmpty(in.GetLeaseId(), in.GetClaimantRef())) + "/" + sanitizeEnvelopeRefPart(in.GetEnvelopeRef())
	record.LeaseExpiresAtUnix = now + int64(ttl)
	record.ReleasedAtUnix = 0
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	return cloneEnvelopeRecord(record), nil
}

func (s *envelopeStore) claimInboxNext(in *contracts.InboxClaimNextInput) (*envelopeRecord, error) {
	batchIn := &contracts.InboxClaimBatchInput{
		StoreRef:        in.GetStoreRef(),
		ClaimantRef:     in.GetClaimantRef(),
		LeaseId:         in.GetLeaseId(),
		Status:          in.GetStatus(),
		Limit:           1,
		RecipientRef:    in.GetRecipientRef(),
		MessageRef:      in.GetMessageRef(),
		EnvelopeRefs:    in.GetEnvelopeRefs(),
		OlderThanUnix:   in.GetOlderThanUnix(),
		NotBeforeUnix:   in.GetNotBeforeUnix(),
		LeaseTtlSeconds: in.GetLeaseTtlSeconds(),
		MaxAttempts:     in.GetMaxAttempts(),
		RequestedAtUnix: in.GetRequestedAtUnix(),
	}
	records, err := s.claimInboxBatch(batchIn, 1)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("signal inbox claim next: no eligible received envelopes")
	}
	return records[0], nil
}

func (s *envelopeStore) claimInboxBatch(in *contracts.InboxClaimBatchInput, maxItems uint32) ([]*envelopeRecord, error) {
	if in.GetClaimantRef() == "" {
		return nil, fmt.Errorf("signal inbox claim batch: claimant_ref is required")
	}
	status := firstNonEmpty(in.GetStatus(), "received")
	if status != "received" {
		return nil, fmt.Errorf("signal inbox claim batch: unsupported status %q", status)
	}
	limit := firstNonZero(in.GetLimit(), maxItems)
	if limit == 0 {
		limit = 1
	}
	if maxItems > 0 && limit > maxItems {
		return nil, fmt.Errorf("signal inbox claim batch: limit exceeds max_items")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	candidates, err := s.inboxClaimCandidatesLocked(in, int(limit))
	if err != nil {
		return nil, err
	}
	before := cloneEnvelopeStoreState(s.state)
	now := envelopeUnixTime(in.GetRequestedAtUnix())
	ttl := int64(in.GetLeaseTtlSeconds())
	for _, record := range candidates {
		record.Status = "claimed"
		record.ClaimedAtUnix = now
		record.LeaseRef = "lease://signal/inbox/" + sanitizeEnvelopeRefPart(firstNonEmpty(in.GetLeaseId(), in.GetClaimantRef())) + "/" + sanitizeEnvelopeRefPart(record.EnvelopeRef)
		if ttl > 0 {
			record.LeaseExpiresAtUnix = now + ttl
		}
	}
	if err := s.persistLocked(); err != nil {
		s.state = before
		return nil, err
	}
	out := make([]*envelopeRecord, 0, len(candidates))
	for _, record := range candidates {
		out = append(out, cloneEnvelopeRecord(record))
	}
	return out, nil
}

func (s *envelopeStore) inboxClaimCandidatesLocked(in *contracts.InboxClaimBatchInput, limit int) ([]*envelopeRecord, error) {
	refs := in.GetEnvelopeRefs()
	candidates := make([]*envelopeRecord, 0, limit)
	seen := map[string]struct{}{}
	if len(refs) > 0 {
		for _, ref := range refs {
			if ref == "" {
				return nil, fmt.Errorf("signal inbox claim batch: envelope_ref is required")
			}
			if _, ok := seen[ref]; ok {
				return nil, fmt.Errorf("signal inbox claim batch: duplicate envelope_ref")
			}
			seen[ref] = struct{}{}
			record := s.state.Inbox[ref]
			if record == nil {
				return nil, fmt.Errorf("signal inbox claim batch: %q is not received", ref)
			}
			if !inboxClaimEligible(record, in) {
				return nil, fmt.Errorf("signal inbox claim batch: %q is not eligible", ref)
			}
			candidates = append(candidates, record)
		}
	} else {
		for _, record := range s.state.Inbox {
			if inboxClaimEligible(record, in) {
				candidates = append(candidates, record)
			}
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].ReceivedAtUnix != candidates[j].ReceivedAtUnix {
			return candidates[i].ReceivedAtUnix < candidates[j].ReceivedAtUnix
		}
		return candidates[i].EnvelopeRef < candidates[j].EnvelopeRef
	})
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	return candidates, nil
}

func inboxClaimEligible(record *envelopeRecord, in *contracts.InboxClaimBatchInput) bool {
	if record == nil || record.Status != "received" {
		return false
	}
	if recipient := in.GetRecipientRef(); recipient != "" && record.RecipientRef != recipient {
		return false
	}
	if message := in.GetMessageRef(); message != "" && record.MessageRef != message {
		return false
	}
	if older := in.GetOlderThanUnix(); older > 0 && record.ReceivedAtUnix > older {
		return false
	}
	if notBefore := in.GetNotBeforeUnix(); notBefore > 0 && record.ReceivedAtUnix < notBefore {
		return false
	}
	if maxAttempts := in.GetMaxAttempts(); maxAttempts > 0 && record.AttemptCount >= maxAttempts {
		return false
	}
	return true
}

func (s *envelopeStore) releaseInbox(in *contracts.InboxReleaseInput, deadLetterOnMaxAttempts bool) (*envelopeRecord, error) {
	if in.GetEnvelopeRef() == "" {
		return nil, fmt.Errorf("signal inbox release: envelope_ref is required")
	}
	if in.GetLeaseRef() == "" {
		return nil, fmt.Errorf("signal inbox release: lease_ref is required")
	}
	if in.GetReleasedByRef() == "" {
		return nil, fmt.Errorf("signal inbox release: released_by_ref is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.state.Inbox[in.GetEnvelopeRef()]
	if record == nil {
		return nil, fmt.Errorf("signal inbox release: %q is not received", in.GetEnvelopeRef())
	}
	if record.Status != "claimed" {
		return nil, fmt.Errorf("signal inbox release: %q is %s", in.GetEnvelopeRef(), record.Status)
	}
	if record.LeaseRef != in.GetLeaseRef() {
		return nil, fmt.Errorf("signal inbox release: lease_ref does not match active lease")
	}
	nextAttempt := record.AttemptCount + 1
	if max := in.GetMaxAttempts(); max > 0 && nextAttempt >= max {
		if deadLetterOnMaxAttempts {
			record.Status = "dead_lettered"
			record.DeadLetteredAtUnix = envelopeUnixTime(in.GetRequestedAtUnix())
			record.DeadLetteredByRef = in.GetReleasedByRef()
			record.AttemptCount = nextAttempt
			record.LastErrorRef = in.GetLastErrorRef()
			record.LeaseRef = ""
			record.LeaseExpiresAtUnix = 0
			if err := s.persistLocked(); err != nil {
				return nil, err
			}
			return cloneEnvelopeRecord(record), nil
		}
		return nil, fmt.Errorf("signal inbox release: max attempts reached")
	}
	record.Status = "received"
	record.LeaseRef = ""
	record.LeaseExpiresAtUnix = 0
	record.ClaimedAtUnix = 0
	record.ReleasedAtUnix = envelopeUnixTime(in.GetRequestedAtUnix())
	record.AttemptCount = nextAttempt
	record.LastErrorRef = in.GetLastErrorRef()
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	return cloneEnvelopeRecord(record), nil
}

func (s *envelopeStore) ackInbox(in *contracts.InboxAckInput) (*envelopeRecord, error) {
	if in.GetEnvelopeRef() == "" {
		return nil, fmt.Errorf("signal inbox ack: envelope_ref is required")
	}
	if in.GetLeaseRef() == "" {
		return nil, fmt.Errorf("signal inbox ack: lease_ref is required")
	}
	if in.GetAckedByRef() == "" {
		return nil, fmt.Errorf("signal inbox ack: acked_by_ref is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.state.Inbox[in.GetEnvelopeRef()]
	if record == nil {
		return nil, fmt.Errorf("signal inbox ack: %q is not received", in.GetEnvelopeRef())
	}
	if record.Status != "claimed" {
		return nil, fmt.Errorf("signal inbox ack: %q is %s", in.GetEnvelopeRef(), record.Status)
	}
	if record.LeaseRef != in.GetLeaseRef() {
		return nil, fmt.Errorf("signal inbox ack: lease_ref does not match active lease")
	}
	record.Status = "acked"
	record.AckedAtUnix = envelopeUnixTime(in.GetRequestedAtUnix())
	record.LeaseRef = ""
	record.LeaseExpiresAtUnix = 0
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	return cloneEnvelopeRecord(record), nil
}

func (s *envelopeStore) deadLetterInbox(in *contracts.InboxDeadLetterInput) (*envelopeRecord, error) {
	if in.GetEnvelopeRef() == "" {
		return nil, fmt.Errorf("signal inbox dead-letter: envelope_ref is required")
	}
	if in.GetLeaseRef() == "" {
		return nil, fmt.Errorf("signal inbox dead-letter: lease_ref is required")
	}
	if in.GetDeadLetteredByRef() == "" {
		return nil, fmt.Errorf("signal inbox dead-letter: dead_lettered_by_ref is required")
	}
	if in.GetReasonRef() == "" {
		return nil, fmt.Errorf("signal inbox dead-letter: reason_ref is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.state.Inbox[in.GetEnvelopeRef()]
	if record == nil {
		return nil, fmt.Errorf("signal inbox dead-letter: %q is not received", in.GetEnvelopeRef())
	}
	if record.Status != "claimed" {
		return nil, fmt.Errorf("signal inbox dead-letter: %q is %s", in.GetEnvelopeRef(), record.Status)
	}
	if record.LeaseRef != in.GetLeaseRef() {
		return nil, fmt.Errorf("signal inbox dead-letter: lease_ref does not match active lease")
	}
	record.Status = "dead_lettered"
	record.DeadLetteredAtUnix = envelopeUnixTime(in.GetRequestedAtUnix())
	record.DeadLetteredByRef = in.GetDeadLetteredByRef()
	record.ReasonRef = in.GetReasonRef()
	record.LeaseRef = ""
	record.LeaseExpiresAtUnix = 0
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	return cloneEnvelopeRecord(record), nil
}

func (s *envelopeStore) reclaimStaleInbox(in *contracts.InboxReclaimStaleInput) (*envelopeRecord, error) {
	if in.GetEnvelopeRef() == "" {
		return nil, fmt.Errorf("signal inbox reclaim stale: envelope_ref is required")
	}
	if err := requireShapedEnvelopeOperatorRef("signal inbox reclaim stale", "reclaimed_by_ref", in.GetReclaimedByRef()); err != nil {
		return nil, err
	}
	if err := requireShapedEnvelopeOperatorRef("signal inbox reclaim stale", "reason_ref", in.GetReasonRef()); err != nil {
		return nil, err
	}
	now := envelopeUnixTime(in.GetRequestedAtUnix())
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.state.Inbox[in.GetEnvelopeRef()]
	if record == nil {
		return nil, fmt.Errorf("signal inbox reclaim stale: %q is not claimed", in.GetEnvelopeRef())
	}
	if record.Status != "claimed" {
		return nil, fmt.Errorf("signal inbox reclaim stale: %q is %s", in.GetEnvelopeRef(), record.Status)
	}
	if record.LeaseExpiresAtUnix == 0 || record.LeaseExpiresAtUnix > now {
		return nil, fmt.Errorf("signal inbox reclaim stale: active lease has not expired")
	}
	before := cloneEnvelopeRecord(record)
	record.Status = "received"
	record.LeaseRef = ""
	record.LeaseExpiresAtUnix = 0
	record.ClaimedAtUnix = 0
	record.ReleasedAtUnix = now
	record.LastErrorRef = in.GetReasonRef()
	if err := s.persistLocked(); err != nil {
		s.state.Inbox[in.GetEnvelopeRef()] = before
		return nil, err
	}
	return cloneEnvelopeRecord(record), nil
}

func (s *envelopeStore) requeueInbox(in *contracts.InboxRequeueInput) (*envelopeRecord, error) {
	if in.GetEnvelopeRef() == "" {
		return nil, fmt.Errorf("signal inbox requeue: envelope_ref is required")
	}
	requeuedByRef := strings.TrimSpace(in.GetRequeuedByRef())
	reasonRef := strings.TrimSpace(in.GetReasonRef())
	if err := requireShapedEnvelopeOperatorRef("signal inbox requeue", "requeued_by_ref", requeuedByRef); err != nil {
		return nil, err
	}
	if err := requireShapedEnvelopeOperatorRef("signal inbox requeue", "reason_ref", reasonRef); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.state.Inbox[in.GetEnvelopeRef()]
	if record == nil {
		return nil, fmt.Errorf("signal inbox requeue: %q is not dead_lettered", in.GetEnvelopeRef())
	}
	if record.Status != "dead_lettered" {
		return nil, fmt.Errorf("signal inbox requeue: %q is %s", in.GetEnvelopeRef(), record.Status)
	}
	before := cloneEnvelopeRecord(record)
	record.Status = "received"
	record.LeaseRef = ""
	record.LeaseExpiresAtUnix = 0
	record.ClaimedAtUnix = 0
	record.DeadLetteredAtUnix = 0
	record.DeadLetteredByRef = ""
	record.ReleasedAtUnix = 0
	record.ReasonRef = ""
	if in.GetClearLastError() {
		record.LastErrorRef = ""
	}
	record.RequeueCount++
	record.LastRequeuedAtUnix = envelopeUnixTime(in.GetRequestedAtUnix())
	record.LastRequeuedByRef = requeuedByRef
	record.LastRequeueReason = reasonRef
	if err := s.persistLocked(); err != nil {
		s.state.Inbox[in.GetEnvelopeRef()] = before
		return nil, err
	}
	return cloneEnvelopeRecord(record), nil
}

func (s *envelopeStore) inbox(ref, leaseRef string) (*envelopeRecord, error) {
	if ref == "" {
		return nil, fmt.Errorf("signal inbox decrypt: envelope_ref is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.state.Inbox[ref]
	if record == nil {
		return nil, fmt.Errorf("signal inbox decrypt: %q is not received", ref)
	}
	switch record.Status {
	case "received":
		if leaseRef != "" {
			return nil, fmt.Errorf("signal inbox decrypt: lease_ref requires claimed record")
		}
	case "claimed":
		if leaseRef == "" {
			return nil, fmt.Errorf("signal inbox decrypt: lease_ref is required for claimed record")
		}
		if record.LeaseRef != leaseRef {
			return nil, fmt.Errorf("signal inbox decrypt: lease_ref does not match active lease")
		}
	default:
		return nil, fmt.Errorf("signal inbox decrypt: %q is %s", ref, record.Status)
	}
	return cloneEnvelopeRecord(record), nil
}

func (s *envelopeStore) load() error {
	raw, err := os.ReadFile(s.config.GetStoragePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("signal envelope store: read storage: %w", err)
	}
	var state envelopeStoreState
	if err := json.Unmarshal(raw, &state); err != nil {
		return fmt.Errorf("signal envelope store: decode storage: %w", err)
	}
	if state.Version != 1 {
		return fmt.Errorf("signal envelope store: unsupported storage version %d", state.Version)
	}
	if state.Outbox == nil {
		state.Outbox = map[string]*envelopeRecord{}
	}
	if state.Inbox == nil {
		state.Inbox = map[string]*envelopeRecord{}
	}
	s.state = state
	return nil
}

func (s *envelopeStore) openSQLite() error {
	path := s.config.GetStoragePath()
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fmt.Errorf("signal envelope store: create sqlite dir: %w", err)
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return fmt.Errorf("signal envelope store: open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS signal_envelope_store_snapshots (
store_ref TEXT PRIMARY KEY,
version INTEGER NOT NULL,
state_json TEXT NOT NULL,
updated_at_unix INTEGER NOT NULL
)`); err != nil {
		_ = db.Close()
		return fmt.Errorf("signal envelope store: init sqlite schema: %w", err)
	}
	s.db = db
	return nil
}

func (s *envelopeStore) loadSQLite() error {
	if s.db == nil {
		return fmt.Errorf("signal envelope store: sqlite database is not open")
	}
	storeRef := firstNonEmpty(s.config.GetStoreRef(), "default")
	var raw string
	err := s.db.QueryRow(`SELECT state_json FROM signal_envelope_store_snapshots WHERE store_ref = ?`, storeRef).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("signal envelope store: read sqlite snapshot: %w", err)
	}
	var state envelopeStoreState
	if err := json.Unmarshal([]byte(raw), &state); err != nil {
		return fmt.Errorf("signal envelope store: decode sqlite snapshot: %w", err)
	}
	if state.Version != 1 {
		return fmt.Errorf("signal envelope store: unsupported sqlite storage version %d", state.Version)
	}
	if state.Outbox == nil {
		state.Outbox = map[string]*envelopeRecord{}
	}
	if state.Inbox == nil {
		state.Inbox = map[string]*envelopeRecord{}
	}
	s.state = state
	return nil
}

func (s *envelopeStore) loadObjectStore() error {
	root := filepath.Join(s.config.GetStoragePath(), "envelopes")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return fmt.Errorf("signal envelope store: create object store dir: %w", err)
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
		if object.StoreRef != s.storeRef() {
			return nil
		}
		if path != s.objectStoreSnapshotPath() {
			return fmt.Errorf("signal envelope store: object key mismatch for %q", safeEnvelopeStoreRefForError(s.storeRef()))
		}
		if loaded {
			return fmt.Errorf("signal envelope store: object store contains duplicate snapshot for %q", safeEnvelopeStoreRefForError(s.storeRef()))
		}
		if object.Snapshot == nil {
			return fmt.Errorf("signal envelope store: object snapshot is required")
		}
		if err := s.applySnapshot(*object.Snapshot); err != nil {
			return err
		}
		loaded = true
		return nil
	})
	if err != nil {
		return fmt.Errorf("signal envelope store: read object store: %w", err)
	}
	return nil
}

func (s *envelopeStore) loadHTTP(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.httpSnapshotURL(), nil)
	if err != nil {
		return fmt.Errorf("signal envelope store: build http load request: %w", err)
	}
	if err := s.authorizeHTTPRequest(req); err != nil {
		return fmt.Errorf("signal envelope store: %w", err)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("signal envelope store: http load snapshot: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("signal envelope store: read http snapshot: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("signal envelope store: http load snapshot status %d", resp.StatusCode)
	}
	var out envelopeStoreHTTPSnapshotResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return fmt.Errorf("signal envelope store: decode http snapshot: %w", err)
	}
	switch out.Status {
	case "", "ok":
		if out.Snapshot == nil {
			if out.Status == "" {
				return fmt.Errorf("signal envelope store: http snapshot is required")
			}
			return fmt.Errorf("signal envelope store: http snapshot status ok without snapshot")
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
		return fmt.Errorf("signal envelope store: http snapshot status %q", out.Status)
	}
}

func (s *envelopeStore) readObjectStoreSnapshot(path string) (*envelopeStoreObject, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("signal envelope store: read object %q: %w", filepath.Base(path), err)
	}
	var object envelopeStoreObject
	if err := json.Unmarshal(raw, &object); err != nil {
		return nil, fmt.Errorf("signal envelope store: decode object %q: %w", filepath.Base(path), err)
	}
	if object.SchemaVersion != envelopeStoreSchemaVersion {
		return nil, fmt.Errorf("signal envelope store: unsupported object version %d", object.SchemaVersion)
	}
	if object.Backend != envelopeStoreBackendObject {
		return nil, fmt.Errorf("signal envelope store: object backend=%q, want %q", object.Backend, envelopeStoreBackendObject)
	}
	if object.StoreRef == "" {
		return nil, fmt.Errorf("signal envelope store: object store_ref is required")
	}
	return &object, nil
}

func (s *envelopeStore) applySnapshot(snapshot envelopeStorePersistedSnapshot) error {
	if snapshot.SchemaVersion != envelopeStoreSchemaVersion {
		return fmt.Errorf("signal envelope store: unsupported storage version %d", snapshot.SchemaVersion)
	}
	if snapshot.StoreRef != s.storeRef() {
		return fmt.Errorf("signal envelope store: store_ref mismatch expected %q received %q", safeEnvelopeStoreRefForError(s.storeRef()), safeEnvelopeStoreRefForError(snapshot.StoreRef))
	}
	expected, err := envelopeStoreChecksum(snapshot.StoreRef, snapshot.State)
	if err != nil {
		return fmt.Errorf("signal envelope store: checksum storage: %w", err)
	}
	if snapshot.Checksum != expected {
		return fmt.Errorf("signal envelope store: checksum mismatch")
	}
	normalizeEnvelopeStoreState(&snapshot.State)
	s.state = snapshot.State
	return nil
}

func (s *envelopeStore) persistLocked() error {
	switch s.config.GetBackend() {
	case envelopeStoreBackendMemory:
		return nil
	case envelopeStoreBackendLocalFile:
		return s.persistLocalFileLocked()
	case envelopeStoreBackendSQLite:
		return s.persistSQLiteLocked()
	case envelopeStoreBackendObject:
		return s.persistObjectStoreLocked()
	case envelopeStoreBackendHTTP:
		return s.persistHTTPLocked(context.Background())
	default:
		return fmt.Errorf("signal envelope store: unsupported backend %q", s.config.GetBackend())
	}
}

func (s *envelopeStore) persistLocalFileLocked() error {
	raw, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return fmt.Errorf("signal envelope store: encode storage: %w", err)
	}
	path := s.config.GetStoragePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("signal envelope store: create storage dir: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("signal envelope store: write storage temp: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("signal envelope store: replace storage: %w", err)
	}
	return nil
}

func (s *envelopeStore) persistSQLiteLocked() error {
	if s.db == nil {
		return fmt.Errorf("signal envelope store: sqlite database is not open")
	}
	raw, err := json.Marshal(s.state)
	if err != nil {
		return fmt.Errorf("signal envelope store: encode sqlite snapshot: %w", err)
	}
	storeRef := firstNonEmpty(s.config.GetStoreRef(), "default")
	if _, err := s.db.Exec(`INSERT INTO signal_envelope_store_snapshots (store_ref, version, state_json, updated_at_unix)
VALUES (?, ?, ?, ?)
ON CONFLICT(store_ref) DO UPDATE SET version = excluded.version, state_json = excluded.state_json, updated_at_unix = excluded.updated_at_unix`,
		storeRef, s.state.Version, string(raw), time.Now().UTC().Unix()); err != nil {
		return fmt.Errorf("signal envelope store: write sqlite snapshot: %w", err)
	}
	return nil
}

func (s *envelopeStore) persistObjectStoreLocked() error {
	snapshot, err := s.snapshotLocked()
	if err != nil {
		return err
	}
	object := envelopeStoreObject{
		SchemaVersion: envelopeStoreSchemaVersion,
		Backend:       envelopeStoreBackendObject,
		StoreRef:      s.storeRef(),
		Snapshot:      snapshot,
	}
	raw, err := json.MarshalIndent(object, "", "  ")
	if err != nil {
		return fmt.Errorf("signal envelope store: encode object: %w", err)
	}
	objectPath := s.objectStoreSnapshotPath()
	if err := os.MkdirAll(filepath.Dir(objectPath), 0o700); err != nil {
		return fmt.Errorf("signal envelope store: create object dir: %w", err)
	}
	tmp := objectPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("signal envelope store: write object temp: %w", err)
	}
	if err := os.Rename(tmp, objectPath); err != nil {
		return fmt.Errorf("signal envelope store: replace object: %w", err)
	}
	return nil
}

func (s *envelopeStore) persistHTTPLocked(ctx context.Context) error {
	snapshot, err := s.snapshotLocked()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(envelopeStoreHTTPPersistRequest{
		StoreRef:              s.storeRef(),
		PreviousGenerationRef: s.generationRef,
		Snapshot:              snapshot,
	})
	if err != nil {
		return fmt.Errorf("signal envelope store: encode http snapshot: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, s.httpSnapshotURL(), bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("signal envelope store: build http persist request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if err := s.authorizeHTTPRequest(req); err != nil {
		return fmt.Errorf("signal envelope store: %w", err)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("signal envelope store: http persist snapshot: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("signal envelope store: read http persist response: %w", err)
	}
	if resp.StatusCode == http.StatusConflict {
		return fmt.Errorf("signal envelope store: generation conflict")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("signal envelope store: http persist snapshot status %d", resp.StatusCode)
	}
	var out envelopeStoreHTTPPersistResponse
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &out); err != nil {
			return fmt.Errorf("signal envelope store: decode http persist response: %w", err)
		}
	}
	if out.Status != "" && out.Status != "ok" {
		return fmt.Errorf("signal envelope store: http persist status %q", out.Status)
	}
	if out.GenerationRef != "" {
		s.generationRef = out.GenerationRef
	}
	return nil
}

func (s *envelopeStore) snapshotLocked() (*envelopeStorePersistedSnapshot, error) {
	state := cloneEnvelopeStoreState(s.state)
	checksum, err := envelopeStoreChecksum(s.storeRef(), state)
	if err != nil {
		return nil, fmt.Errorf("signal envelope store: checksum storage: %w", err)
	}
	return &envelopeStorePersistedSnapshot{
		SchemaVersion: envelopeStoreSchemaVersion,
		StoreRef:      s.storeRef(),
		Checksum:      checksum,
		State:         state,
	}, nil
}

func (s *envelopeStore) objectStoreSnapshotPath() string {
	sum := sha256.Sum256([]byte(s.storeRef()))
	return filepath.Join(s.config.GetStoragePath(), "envelopes", hex.EncodeToString(sum[:]), "snapshot.json")
}

func (s *envelopeStore) storeRef() string {
	return firstNonEmpty(s.config.GetStoreRef(), "default")
}

func (s *envelopeStore) authorizeHTTPRequest(req *http.Request) error {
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

func (s *envelopeStore) httpSnapshotURL() string {
	next := *s.endpointURL
	next.Path = strings.TrimRight(next.Path, "/") + "/snapshot"
	q := next.Query()
	q.Set("store_ref", s.storeRef())
	next.RawQuery = q.Encode()
	return next.String()
}

func (s *envelopeStore) close() error {
	if s == nil || s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}

func (s *envelopeStore) enforceRetentionLocked(queue map[string]*envelopeRecord) {
	limit := int(s.config.GetRetentionLimit())
	if limit <= 0 || len(queue) <= limit {
		return
	}
	for len(queue) > limit {
		var oldestRef string
		var oldest int64
		for ref, record := range queue {
			ts := record.CreatedAtUnix
			if ts == 0 {
				ts = record.ReceivedAtUnix
			}
			if oldestRef == "" || ts < oldest {
				oldestRef = ref
				oldest = ts
			}
		}
		delete(queue, oldestRef)
	}
}

func envelopeMetadata(record *envelopeRecord) *contracts.EnvelopeQueueMetadata {
	if record == nil {
		return nil
	}
	metadata := &contracts.EnvelopeQueueMetadata{
		EnvelopeRef:          record.EnvelopeRef,
		Queue:                record.Queue,
		Status:               record.Status,
		SenderRef:            record.SenderRef,
		RecipientRef:         record.RecipientRef,
		CustodyRef:           record.CustodyRef,
		AuthzRef:             record.AuthzRef,
		MessageRef:           record.MessageRef,
		CreatedAtUnix:        record.CreatedAtUnix,
		ClaimedAtUnix:        record.ClaimedAtUnix,
		ReceivedAtUnix:       record.ReceivedAtUnix,
		LeaseRef:             record.LeaseRef,
		LeaseExpiresAtUnix:   record.LeaseExpiresAtUnix,
		AckedAtUnix:          record.AckedAtUnix,
		ReleasedAtUnix:       record.ReleasedAtUnix,
		AttemptCount:         record.AttemptCount,
		DeadLetteredAtUnix:   record.DeadLetteredAtUnix,
		DeadLetteredByRef:    record.DeadLetteredByRef,
		RequeueCount:         record.RequeueCount,
		LastRequeuedAtUnix:   record.LastRequeuedAtUnix,
		LastRequeuedByRef:    record.LastRequeuedByRef,
		LastRequeueReasonRef: record.LastRequeueReason,
	}
	metadata.LastErrorRef, metadata.LastErrorRefSha256, metadata.LastErrorRedacted = safeEnvelopeStatusRef(record.LastErrorRef)
	metadata.ReasonRef, metadata.ReasonRefSha256, metadata.ReasonRedacted = safeEnvelopeStatusRef(record.ReasonRef)
	return metadata
}

func envelopeStatusMatches(record *envelopeRecord, in *contracts.EnvelopeStatusInput) bool {
	if record == nil {
		return false
	}
	if in.GetStatus() != "" && record.Status != in.GetStatus() {
		return false
	}
	if in.GetEnvelopeRef() != "" && record.EnvelopeRef != in.GetEnvelopeRef() {
		return false
	}
	if in.GetMessageRef() != "" && record.MessageRef != in.GetMessageRef() {
		return false
	}
	if in.GetSenderRef() != "" && record.SenderRef != in.GetSenderRef() {
		return false
	}
	if in.GetRecipientRef() != "" && record.RecipientRef != in.GetRecipientRef() {
		return false
	}
	return true
}

func envelopeStatusItem(record *envelopeRecord) *contracts.EnvelopeStatusItem {
	if record == nil {
		return nil
	}
	lastErrorRef, lastErrorSHA, lastErrorRedacted := safeEnvelopeStatusRef(record.LastErrorRef)
	reasonRef, reasonSHA, reasonRedacted := safeEnvelopeStatusRef(record.ReasonRef)
	return &contracts.EnvelopeStatusItem{
		EnvelopeRef:          record.EnvelopeRef,
		Queue:                record.Queue,
		Status:               record.Status,
		SenderRef:            record.SenderRef,
		RecipientRef:         record.RecipientRef,
		MessageRef:           record.MessageRef,
		CreatedAtUnix:        record.CreatedAtUnix,
		ClaimedAtUnix:        record.ClaimedAtUnix,
		ReceivedAtUnix:       record.ReceivedAtUnix,
		LeaseExpiresAtUnix:   record.LeaseExpiresAtUnix,
		AckedAtUnix:          record.AckedAtUnix,
		ReleasedAtUnix:       record.ReleasedAtUnix,
		DeadLetteredAtUnix:   record.DeadLetteredAtUnix,
		AttemptCount:         record.AttemptCount,
		LastErrorRef:         lastErrorRef,
		LastErrorRefSha256:   lastErrorSHA,
		LastErrorRedacted:    lastErrorRedacted,
		ReasonRef:            reasonRef,
		ReasonRefSha256:      reasonSHA,
		ReasonRedacted:       reasonRedacted,
		DeadLetteredByRef:    record.DeadLetteredByRef,
		RequeueCount:         record.RequeueCount,
		LastRequeuedAtUnix:   record.LastRequeuedAtUnix,
		LastRequeuedByRef:    record.LastRequeuedByRef,
		LastRequeueReasonRef: record.LastRequeueReason,
	}
}

func envelopePurgeMatches(record *envelopeRecord, in *contracts.EnvelopePurgeInput) bool {
	if record == nil {
		return false
	}
	if in.GetStatus() != "" {
		if record.Status != in.GetStatus() {
			return false
		}
		if !isTerminalEnvelopePurgeStatus(record.Queue, record.Status) {
			return false
		}
	} else if !isTerminalEnvelopePurgeStatus(record.Queue, record.Status) {
		return false
	}
	if in.GetEnvelopeRef() != "" && record.EnvelopeRef != in.GetEnvelopeRef() {
		return false
	}
	if in.GetMessageRef() != "" && record.MessageRef != in.GetMessageRef() {
		return false
	}
	if in.GetSenderRef() != "" && record.SenderRef != in.GetSenderRef() {
		return false
	}
	if in.GetRecipientRef() != "" && record.RecipientRef != in.GetRecipientRef() {
		return false
	}
	if olderThan := in.GetOlderThanUnix(); olderThan > 0 {
		ts := envelopeRecordSortTime(record)
		if ts == 0 || ts >= olderThan {
			return false
		}
	}
	return true
}

func isTerminalEnvelopePurgeStatus(queue, status string) bool {
	switch queue {
	case "outbox":
		return status == "acked" || status == "dead_lettered"
	case "inbox":
		return status == "received" || status == "acked" || status == "dead_lettered"
	case "":
		return status == "acked" || status == "dead_lettered" || status == "received"
	default:
		return false
	}
}

func envelopePurgeItem(record *envelopeRecord) *contracts.EnvelopePurgeItem {
	if record == nil {
		return nil
	}
	return &contracts.EnvelopePurgeItem{
		EnvelopeRef:        record.EnvelopeRef,
		Queue:              record.Queue,
		Status:             record.Status,
		SenderRef:          record.SenderRef,
		RecipientRef:       record.RecipientRef,
		MessageRef:         record.MessageRef,
		CreatedAtUnix:      record.CreatedAtUnix,
		ReceivedAtUnix:     record.ReceivedAtUnix,
		AckedAtUnix:        record.AckedAtUnix,
		DeadLetteredAtUnix: record.DeadLetteredAtUnix,
		AttemptCount:       record.AttemptCount,
	}
}

func outboxBatchResult(record *envelopeRecord, existing bool) *contracts.OutboxEnqueueBatchResult {
	return &contracts.OutboxEnqueueBatchResult{
		EnvelopeRef:    record.EnvelopeRef,
		Status:         record.Status,
		MessageRef:     record.MessageRef,
		SenderRef:      record.SenderRef,
		RecipientRef:   record.RecipientRef,
		IdempotencyKey: record.IdempotencyKey,
		Existing:       existing,
		Metadata:       envelopeMetadata(record),
	}
}

func outboxRecordMatchesBatchItem(record *envelopeRecord, item *contracts.OutboxEnqueueBatchItem) bool {
	if record == nil || item == nil {
		return false
	}
	if record.SenderRef != item.GetSenderRef() || record.RecipientRef != item.GetRecipientRef() || record.MessageRef != item.GetMessageRef() || record.IdempotencyKey != item.GetIdempotencyKey() {
		return false
	}
	if record.CustodyRef != item.GetCustodyRef() || record.AuthzRef != item.GetAuthzRef() {
		return false
	}
	return signalEnvelopeEqual(record.Envelope, item.GetEnvelope())
}

func signalEnvelopeEqual(left, right *contracts.SignalEnvelope) bool {
	if left == nil || right == nil {
		return left == right
	}
	return left.GetSenderId() == right.GetSenderId() &&
		left.GetSenderDeviceId() == right.GetSenderDeviceId() &&
		left.GetRecipientId() == right.GetRecipientId() &&
		left.GetRecipientDeviceId() == right.GetRecipientDeviceId() &&
		left.GetMessageType() == right.GetMessageType() &&
		bytes.Equal(left.GetCiphertext(), right.GetCiphertext())
}

func requireShapedEnvelopeOperatorRef(contextName, field, value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return fmt.Errorf("%s: %s is required", contextName, field)
	}
	if len(value) > maxEnvelopeStatusRefLength || !isShapedEnvelopeStatusRef(value) {
		return fmt.Errorf("%s: %s must be a shaped ref", contextName, field)
	}
	return nil
}

func safeEnvelopeStatusRef(value string) (string, string, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", "", false
	}
	if len(value) <= maxEnvelopeStatusRefLength && isShapedEnvelopeStatusRef(value) {
		return value, "", false
	}
	sum := sha256.Sum256([]byte(value))
	return "", hex.EncodeToString(sum[:]), true
}

func isShapedEnvelopeStatusRef(value string) bool {
	scheme, rest, ok := strings.Cut(value, "://")
	if !ok || scheme == "" || rest == "" {
		return false
	}
	for _, r := range scheme {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '+' || r == '-' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func envelopeRecordSortTime(record *envelopeRecord) int64 {
	if record == nil {
		return 0
	}
	for _, ts := range []int64{record.CreatedAtUnix, record.ReceivedAtUnix, record.ClaimedAtUnix, record.LeaseExpiresAtUnix, record.ReleasedAtUnix, record.AckedAtUnix, record.DeadLetteredAtUnix} {
		if ts != 0 {
			return ts
		}
	}
	return 0
}

func envelopeRef(queue, idempotencyKey, senderRef, recipientRef, messageRef string) string {
	base := firstNonEmpty(idempotencyKey, messageRef, senderRef+"\x00"+recipientRef)
	base = strings.Trim(base, "/")
	base = sanitizeEnvelopeRefPart(base)
	if base == "" {
		base = fmt.Sprint(time.Now().UTC().UnixNano())
	}
	return "signal-envelope://" + queue + "/" + base
}

func sanitizeEnvelopeRefPart(value string) string {
	return strings.NewReplacer("://", "-", "/", "-", "\x00", "-").Replace(strings.Trim(value, "/"))
}

func envelopeUnixTime(ts int64) int64 {
	if ts != 0 {
		return ts
	}
	return time.Now().UTC().Unix()
}

func cloneSignalEnvelope(in *contracts.SignalEnvelope) *contracts.SignalEnvelope {
	if in == nil {
		return nil
	}
	return &contracts.SignalEnvelope{
		SenderId:          in.GetSenderId(),
		SenderDeviceId:    in.GetSenderDeviceId(),
		RecipientId:       in.GetRecipientId(),
		RecipientDeviceId: in.GetRecipientDeviceId(),
		MessageType:       in.GetMessageType(),
		Ciphertext:        bytes.Clone(in.GetCiphertext()),
	}
}

func cloneEnvelopeRecord(in *envelopeRecord) *envelopeRecord {
	if in == nil {
		return nil
	}
	out := *in
	out.Envelope = cloneSignalEnvelope(in.Envelope)
	return &out
}

func cloneEnvelopeStoreState(in envelopeStoreState) envelopeStoreState {
	out := envelopeStoreState{
		Version: in.Version,
		Outbox:  map[string]*envelopeRecord{},
		Inbox:   map[string]*envelopeRecord{},
	}
	for ref, record := range in.Outbox {
		out.Outbox[ref] = cloneEnvelopeRecord(record)
	}
	for ref, record := range in.Inbox {
		out.Inbox[ref] = cloneEnvelopeRecord(record)
	}
	normalizeEnvelopeStoreState(&out)
	return out
}

func normalizeEnvelopeStoreState(state *envelopeStoreState) {
	if state.Version == 0 {
		state.Version = envelopeStoreSchemaVersion
	}
	if state.Outbox == nil {
		state.Outbox = map[string]*envelopeRecord{}
	}
	if state.Inbox == nil {
		state.Inbox = map[string]*envelopeRecord{}
	}
}

func envelopeStoreChecksum(storeRef string, state envelopeStoreState) (string, error) {
	normalizeEnvelopeStoreState(&state)
	raw, err := json.Marshal(struct {
		SchemaVersion int                `json:"schema_version"`
		StoreRef      string             `json:"store_ref"`
		State         envelopeStoreState `json:"state"`
	}{
		SchemaVersion: envelopeStoreSchemaVersion,
		StoreRef:      storeRef,
		State:         state,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func safeEnvelopeStoreRefForError(ref string) string {
	if len(ref) <= 64 {
		return ref
	}
	sum := sha256.Sum256([]byte(ref))
	return "sha256:" + hex.EncodeToString(sum[:8])
}

func envelopeStoreHTTPConfig(cfg *contracts.EnvelopeStoreConfig) (*url.URL, *http.Client, error) {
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
		if !envelopeStoreHTTPLocalHost(parsed.Hostname()) {
			return nil, nil, fmt.Errorf("http backend endpoint_url uses http for non-local host")
		}
	}
	if (strings.TrimSpace(cfg.GetAuthHeaderName()) == "") != (strings.TrimSpace(cfg.GetAuthHeaderEnv()) == "") {
		return nil, nil, fmt.Errorf("http backend auth_header_name and auth_header_env must be set together")
	}
	timeout := defaultEnvelopeStoreHTTPTimeout
	if cfg.GetRequestTimeoutMs() != 0 {
		timeout = time.Duration(cfg.GetRequestTimeoutMs()) * time.Millisecond
	}
	if timeout > maxEnvelopeStoreHTTPTimeout {
		return nil, nil, fmt.Errorf("http backend request_timeout_ms must be <= %d", maxEnvelopeStoreHTTPTimeout.Milliseconds())
	}
	return parsed, &http.Client{Timeout: timeout}, nil
}

func envelopeStoreHTTPLocalHost(host string) bool {
	host = strings.Trim(strings.ToLower(host), "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
