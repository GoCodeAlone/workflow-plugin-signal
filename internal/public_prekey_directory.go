package internal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"
	"google.golang.org/protobuf/proto"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

const (
	publicPreKeyDirectoryBackendMemory = "memory"
	publicPreKeyDirectoryBackendFile   = "file"
	publicPreKeyDirectorySchemaVersion = 1
)

type publicPreKeyDirectoryModule struct {
	lifecycleModule
	name   string
	config *contracts.PublicPreKeyDirectoryConfig
}

type publicPreKeyDirectory struct {
	ref               string
	backend           string
	storagePath       string
	defaultTTLSeconds int64
	maxEntries        uint32

	mu      sync.RWMutex
	entries map[string]publicPreKeyDirectoryEntry
}

type publicPreKeyDirectoryEntry struct {
	bundle                 *contracts.PreKeyBundle
	metadata               *contracts.PublicPreKeyMetadata
	bundleSHA256           string
	identityKeyFingerprint string
}

type publicPreKeyDirectoryFileSnapshot struct {
	SchemaVersion int                                 `json:"schema_version"`
	Backend       string                              `json:"backend"`
	Checksum      string                              `json:"checksum"`
	State         publicPreKeyDirectoryFileSnapshotV1 `json:"state"`
}

type publicPreKeyDirectoryFileSnapshotV1 struct {
	Entries map[string]publicPreKeyDirectoryFileEntry `json:"entries"`
}

type publicPreKeyDirectoryFileEntry struct {
	Bundle                 *contracts.PreKeyBundle         `json:"bundle"`
	PublicMetadata         *contracts.PublicPreKeyMetadata `json:"public_metadata"`
	BundleSHA256           string                          `json:"bundle_sha256"`
	IdentityKeyFingerprint string                          `json:"identity_key_fingerprint"`
}

var (
	publicPreKeyDirectoriesMu sync.RWMutex
	publicPreKeyDirectories   = map[string]*publicPreKeyDirectory{}
)

func newPublicPreKeyDirectoryModule(name string, cfg *contracts.PublicPreKeyDirectoryConfig) *publicPreKeyDirectoryModule {
	return &publicPreKeyDirectoryModule{name: name, config: cfg}
}

func (m *publicPreKeyDirectoryModule) Init() error {
	cfg := m.config
	if cfg == nil {
		cfg = &contracts.PublicPreKeyDirectoryConfig{}
	}
	ref := cfg.GetDirectoryRef()
	if ref == "" {
		return fmt.Errorf("signal public pre-key directory: directory_ref is required")
	}
	backend := strings.ToLower(firstNonEmpty(cfg.GetBackend(), publicPreKeyDirectoryBackendMemory))
	if backend != publicPreKeyDirectoryBackendMemory && backend != publicPreKeyDirectoryBackendFile {
		return fmt.Errorf("signal public pre-key directory: unsupported backend %q", backend)
	}
	if signalProductionPolicyMode(cfg.GetPolicyMode()) {
		return fmt.Errorf("signal public pre-key directory: production policy requires a host-managed backend")
	}
	if backend == publicPreKeyDirectoryBackendFile {
		if !cfg.GetAllowFileBackend() {
			return fmt.Errorf("signal public pre-key directory: file backend requires allow_file_backend")
		}
		if cfg.GetStoragePath() == "" {
			return fmt.Errorf("signal public pre-key directory: file backend requires storage_path")
		}
	}
	directory := &publicPreKeyDirectory{
		ref:               ref,
		backend:           backend,
		storagePath:       cfg.GetStoragePath(),
		defaultTTLSeconds: cfg.GetDefaultTtlSeconds(),
		maxEntries:        cfg.GetMaxEntries(),
		entries:           map[string]publicPreKeyDirectoryEntry{},
	}
	if backend == publicPreKeyDirectoryBackendFile {
		if err := directory.loadFromFile(); err != nil {
			return fmt.Errorf("signal public pre-key directory: %w", err)
		}
	}
	publicPreKeyDirectoriesMu.Lock()
	publicPreKeyDirectories[ref] = directory
	publicPreKeyDirectoriesMu.Unlock()
	return nil
}

func ExecuteSignalPublicPreKeyPublish(
	ctx context.Context,
	req sdk.TypedStepRequest[*contracts.PublicPreKeyPublishConfig, *contracts.PublicPreKeyPublishInput],
) (*sdk.TypedStepResult[*contracts.PublicPreKeyPublishOutput], error) {
	if req.Input == nil {
		return nil, fmt.Errorf("signal public pre-key publish: missing input")
	}
	directoryRef := firstNonEmpty(req.Input.GetDirectoryRef(), req.Config.GetDirectoryRef())
	directory, err := lookupPublicPreKeyDirectory(directoryRef)
	if err != nil {
		return nil, fmt.Errorf("signal public pre-key publish: %w", err)
	}
	intakeRef := req.Input.GetIntakeRef()
	if intakeRef == "" {
		return nil, fmt.Errorf("signal public pre-key publish: intake_ref is required")
	}
	identityRef := req.Input.GetIdentityRef()
	if identityRef == "" {
		return nil, fmt.Errorf("signal public pre-key publish: identity_ref is required")
	}

	prepared, err := ExecuteSignalSessionPrepare(ctx, sdk.TypedStepRequest[*contracts.SessionPrepareConfig, *contracts.SessionPrepareInput]{
		Config: &contracts.SessionPrepareConfig{IdentityRef: identityRef},
		Input:  &contracts.SessionPrepareInput{},
	})
	if err != nil {
		return nil, fmt.Errorf("signal public pre-key publish: prepare bundle: %w", err)
	}
	bundle := clonePreKeyBundle(prepared.Output.GetBundle())
	bundleSHA256, err := hashPreKeyBundle(bundle)
	if err != nil {
		return nil, fmt.Errorf("signal public pre-key publish: hash bundle: %w", err)
	}
	createdAt := req.Input.GetRequestedAtUnix()
	if createdAt == 0 {
		createdAt = time.Now().Unix()
	}
	expiresAt := req.Input.GetExpiresAtUnix()
	if expiresAt == 0 && directory.defaultTTLSeconds > 0 {
		expiresAt = createdAt + directory.defaultTTLSeconds
	}
	metadata := &contracts.PublicPreKeyMetadata{
		DirectoryRef:   directory.ref,
		IntakeRef:      intakeRef,
		AudienceRef:    req.Input.GetAudienceRef(),
		IdentityRef:    identityRef,
		AllowedPurpose: publicMetadataValue(req.Input.GetAllowedPurpose()),
		MetadataRefs:   publicMetadataRefs(req.Input.GetMetadataRefs()),
		CreatedAtUnix:  createdAt,
		ExpiresAtUnix:  expiresAt,
		Status:         "published",
	}
	entry := publicPreKeyDirectoryEntry{
		bundle:                 bundle,
		metadata:               clonePublicPreKeyMetadata(metadata),
		bundleSHA256:           bundleSHA256,
		identityKeyFingerprint: identityKeyFingerprint(bundle.GetIdentityKey()),
	}

	directory.mu.Lock()
	previous, hadPrevious := directory.entries[intakeRef]
	if _, ok := directory.entries[intakeRef]; !ok && directory.maxEntries > 0 && uint32(len(directory.entries)) >= directory.maxEntries {
		directory.mu.Unlock()
		return nil, fmt.Errorf("signal public pre-key publish: directory %q max_entries reached", directory.ref)
	}
	directory.entries[intakeRef] = entry
	if err := directory.persistLocked(); err != nil {
		if hadPrevious {
			directory.entries[intakeRef] = previous
		} else {
			delete(directory.entries, intakeRef)
		}
		directory.mu.Unlock()
		return nil, fmt.Errorf("signal public pre-key publish: persist directory: %w", err)
	}
	directory.mu.Unlock()

	return &sdk.TypedStepResult[*contracts.PublicPreKeyPublishOutput]{
		Output: &contracts.PublicPreKeyPublishOutput{
			DirectoryRef:           directory.ref,
			IntakeRef:              intakeRef,
			AudienceRef:            metadata.GetAudienceRef(),
			Status:                 "published",
			Bundle:                 clonePreKeyBundle(bundle),
			PublicMetadata:         clonePublicPreKeyMetadata(metadata),
			BundleSha256:           bundleSHA256,
			IdentityKeyFingerprint: entry.identityKeyFingerprint,
		},
	}, nil
}

func ExecuteSignalPublicPreKeyResolve(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.PublicPreKeyResolveConfig, *contracts.PublicPreKeyResolveInput],
) (*sdk.TypedStepResult[*contracts.PublicPreKeyResolveOutput], error) {
	if req.Input == nil {
		return nil, fmt.Errorf("signal public pre-key resolve: missing input")
	}
	directoryRef := firstNonEmpty(req.Input.GetDirectoryRef(), req.Config.GetDirectoryRef())
	directory, err := lookupPublicPreKeyDirectory(directoryRef)
	if err != nil {
		return nil, fmt.Errorf("signal public pre-key resolve: %w", err)
	}
	intakeRef := req.Input.GetIntakeRef()
	if intakeRef == "" {
		return nil, fmt.Errorf("signal public pre-key resolve: intake_ref is required")
	}
	requestedAt := req.Input.GetRequestedAtUnix()
	if requestedAt == 0 {
		requestedAt = time.Now().Unix()
	}

	directory.mu.RLock()
	entry, ok := directory.entries[intakeRef]
	directory.mu.RUnlock()
	if !ok {
		return publicPreKeyResolveDenied(directory.ref, intakeRef, req.Input.GetAudienceRef(), "not_found", nil), nil
	}
	metadata := clonePublicPreKeyMetadata(entry.metadata)
	if metadata.GetExpiresAtUnix() > 0 && requestedAt > metadata.GetExpiresAtUnix() {
		metadata.Status = "expired"
		return publicPreKeyResolveDenied(directory.ref, intakeRef, req.Input.GetAudienceRef(), "expired", metadata), nil
	}
	if req.Input.GetAudienceRef() != "" && metadata.GetAudienceRef() != "" && req.Input.GetAudienceRef() != metadata.GetAudienceRef() {
		metadata.Status = "audience_mismatch"
		return publicPreKeyResolveDenied(directory.ref, intakeRef, req.Input.GetAudienceRef(), "audience_mismatch", metadata), nil
	}
	metadata.Status = "resolved"
	return &sdk.TypedStepResult[*contracts.PublicPreKeyResolveOutput]{
		Output: &contracts.PublicPreKeyResolveOutput{
			DirectoryRef:           directory.ref,
			IntakeRef:              intakeRef,
			AudienceRef:            metadata.GetAudienceRef(),
			Status:                 "resolved",
			Bundle:                 clonePreKeyBundle(entry.bundle),
			PublicMetadata:         metadata,
			BundleSha256:           entry.bundleSHA256,
			IdentityKeyFingerprint: entry.identityKeyFingerprint,
		},
	}, nil
}

func lookupPublicPreKeyDirectory(ref string) (*publicPreKeyDirectory, error) {
	if ref == "" {
		return nil, fmt.Errorf("directory_ref is required")
	}
	publicPreKeyDirectoriesMu.RLock()
	directory := publicPreKeyDirectories[ref]
	publicPreKeyDirectoriesMu.RUnlock()
	if directory == nil {
		return nil, fmt.Errorf("directory %q is not registered", ref)
	}
	return directory, nil
}

func (d *publicPreKeyDirectory) loadFromFile() error {
	raw, err := os.ReadFile(d.storagePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read public directory file: %w", err)
	}
	var snapshot publicPreKeyDirectoryFileSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return fmt.Errorf("decode public directory file: %w", err)
	}
	if snapshot.SchemaVersion != publicPreKeyDirectorySchemaVersion {
		return fmt.Errorf("unsupported public directory file schema_version=%d", snapshot.SchemaVersion)
	}
	if snapshot.Backend != publicPreKeyDirectoryBackendFile {
		return fmt.Errorf("public directory file backend=%q, want %q", snapshot.Backend, publicPreKeyDirectoryBackendFile)
	}
	if snapshot.Checksum == "" {
		return fmt.Errorf("public directory file checksum is required")
	}
	expected, err := publicPreKeyDirectoryChecksum(snapshot.SchemaVersion, snapshot.Backend, snapshot.State)
	if err != nil {
		return err
	}
	if snapshot.Checksum != expected {
		return fmt.Errorf("public directory file checksum mismatch")
	}
	loaded := make(map[string]publicPreKeyDirectoryEntry, len(snapshot.State.Entries))
	for intakeRef, fileEntry := range snapshot.State.Entries {
		if intakeRef == "" || fileEntry.PublicMetadata == nil || fileEntry.PublicMetadata.GetIntakeRef() != intakeRef {
			return fmt.Errorf("public directory file contains invalid intake ref %q", intakeRef)
		}
		if fileEntry.Bundle == nil {
			return fmt.Errorf("public directory file contains nil bundle for %q", intakeRef)
		}
		bundleSHA256, err := hashPreKeyBundle(fileEntry.Bundle)
		if err != nil {
			return fmt.Errorf("hash public directory bundle %q: %w", intakeRef, err)
		}
		if fileEntry.BundleSHA256 == "" || fileEntry.BundleSHA256 != bundleSHA256 {
			return fmt.Errorf("public directory file bundle_sha256 mismatch for %q", intakeRef)
		}
		identityFingerprint := identityKeyFingerprint(fileEntry.Bundle.GetIdentityKey())
		if fileEntry.IdentityKeyFingerprint == "" || fileEntry.IdentityKeyFingerprint != identityFingerprint {
			return fmt.Errorf("public directory file identity_key_fingerprint mismatch for %q", intakeRef)
		}
		loaded[intakeRef] = publicPreKeyDirectoryEntry{
			bundle:                 clonePreKeyBundle(fileEntry.Bundle),
			metadata:               clonePublicPreKeyMetadata(fileEntry.PublicMetadata),
			bundleSHA256:           fileEntry.BundleSHA256,
			identityKeyFingerprint: fileEntry.IdentityKeyFingerprint,
		}
	}
	if d.maxEntries > 0 && uint32(len(loaded)) > d.maxEntries {
		return fmt.Errorf("public directory file contains %d entries, max_entries=%d", len(loaded), d.maxEntries)
	}
	d.entries = loaded
	return nil
}

func (d *publicPreKeyDirectory) persistLocked() error {
	if d.backend != publicPreKeyDirectoryBackendFile {
		return nil
	}
	snapshot := publicPreKeyDirectoryFileSnapshot{
		SchemaVersion: publicPreKeyDirectorySchemaVersion,
		Backend:       publicPreKeyDirectoryBackendFile,
		State:         d.fileSnapshotLocked(),
	}
	checksum, err := publicPreKeyDirectoryChecksum(snapshot.SchemaVersion, snapshot.Backend, snapshot.State)
	if err != nil {
		return err
	}
	snapshot.Checksum = checksum
	raw, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return fmt.Errorf("encode public directory file: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(d.storagePath), 0o700); err != nil {
		return fmt.Errorf("create public directory file dir: %w", err)
	}
	tmp := d.storagePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write public directory temp file: %w", err)
	}
	if err := os.Rename(tmp, d.storagePath); err != nil {
		return fmt.Errorf("replace public directory file: %w", err)
	}
	return nil
}

func (d *publicPreKeyDirectory) fileSnapshotLocked() publicPreKeyDirectoryFileSnapshotV1 {
	state := publicPreKeyDirectoryFileSnapshotV1{Entries: make(map[string]publicPreKeyDirectoryFileEntry, len(d.entries))}
	for intakeRef, entry := range d.entries {
		state.Entries[intakeRef] = publicPreKeyDirectoryFileEntry{
			Bundle:                 clonePreKeyBundle(entry.bundle),
			PublicMetadata:         clonePublicPreKeyMetadata(entry.metadata),
			BundleSHA256:           entry.bundleSHA256,
			IdentityKeyFingerprint: entry.identityKeyFingerprint,
		}
	}
	return state
}

func publicPreKeyDirectoryChecksum(schemaVersion int, backend string, state publicPreKeyDirectoryFileSnapshotV1) (string, error) {
	canonical := struct {
		SchemaVersion int                                 `json:"schema_version"`
		Backend       string                              `json:"backend"`
		State         publicPreKeyDirectoryFileSnapshotV1 `json:"state"`
	}{
		SchemaVersion: schemaVersion,
		Backend:       backend,
		State:         state,
	}
	raw, err := json.Marshal(canonical)
	if err != nil {
		return "", fmt.Errorf("checksum public directory file: %w", err)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func publicPreKeyResolveDenied(directoryRef, intakeRef, audienceRef, status string, metadata *contracts.PublicPreKeyMetadata) *sdk.TypedStepResult[*contracts.PublicPreKeyResolveOutput] {
	if metadata != nil {
		metadata = clonePublicPreKeyMetadata(metadata)
		metadata.Status = status
	}
	return &sdk.TypedStepResult[*contracts.PublicPreKeyResolveOutput]{
		Output: &contracts.PublicPreKeyResolveOutput{
			DirectoryRef:   directoryRef,
			IntakeRef:      intakeRef,
			AudienceRef:    audienceRef,
			Status:         status,
			PublicMetadata: metadata,
		},
	}
}

func signalProductionPolicyMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "production", "prod":
		return true
	default:
		return false
	}
}

func hashPreKeyBundle(bundle *contracts.PreKeyBundle) (string, error) {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(bundle)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func identityKeyFingerprint(identityKey string) string {
	key, err := hex.DecodeString(identityKey)
	if err != nil {
		key = []byte(identityKey)
	}
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])
}

func clonePreKeyBundle(bundle *contracts.PreKeyBundle) *contracts.PreKeyBundle {
	if bundle == nil {
		return nil
	}
	return proto.Clone(bundle).(*contracts.PreKeyBundle)
}

func clonePublicPreKeyMetadata(metadata *contracts.PublicPreKeyMetadata) *contracts.PublicPreKeyMetadata {
	if metadata == nil {
		return nil
	}
	return proto.Clone(metadata).(*contracts.PublicPreKeyMetadata)
}

func publicMetadataRefs(refs []string) []string {
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		if publicMetadataValue(ref) == "" {
			continue
		}
		out = append(out, ref)
	}
	return out
}

func publicMetadataValue(value string) string {
	lower := strings.ToLower(value)
	for _, token := range []string{"custody://", "credential://", "private", "secret", "token", "plaintext"} {
		if strings.Contains(lower, token) {
			return ""
		}
	}
	return value
}

func resetPublicPreKeyDirectoriesForTest() {
	publicPreKeyDirectoriesMu.Lock()
	clear(publicPreKeyDirectories)
	publicPreKeyDirectoriesMu.Unlock()
}
