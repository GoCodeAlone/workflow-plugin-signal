package internal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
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
	publicPreKeyDirectoryBackendHTTP   = "http"
	publicPreKeyDirectoryBackendObject = "object_store"
	publicPreKeyDirectorySchemaVersion = 1

	defaultPublicPreKeyDirectoryHTTPTimeout = 5 * time.Second
	maxPublicPreKeyDirectoryHTTPTimeout     = 60 * time.Second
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
	endpointURL       *url.URL
	authHeaderName    string
	authHeaderEnv     string
	httpClient        *http.Client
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

type publicPreKeyDirectoryObject struct {
	SchemaVersion int                            `json:"schema_version"`
	Backend       string                         `json:"backend"`
	DirectoryRef  string                         `json:"directory_ref"`
	IntakeRef     string                         `json:"intake_ref"`
	Checksum      string                         `json:"checksum"`
	Entry         publicPreKeyDirectoryFileEntry `json:"entry"`
}

type publicPreKeyDirectoryHTTPPublishRequest struct {
	DirectoryRef string                         `json:"directory_ref"`
	IntakeRef    string                         `json:"intake_ref"`
	Entry        publicPreKeyDirectoryHTTPEntry `json:"entry"`
}

type publicPreKeyDirectoryHTTPEntry struct {
	Bundle                 *contracts.PreKeyBundle         `json:"bundle"`
	PublicMetadata         *contracts.PublicPreKeyMetadata `json:"public_metadata"`
	BundleSHA256           string                          `json:"bundle_sha256"`
	IdentityKeyFingerprint string                          `json:"identity_key_fingerprint"`
}

type publicPreKeyDirectoryHTTPResolveResponse struct {
	Status         string                          `json:"status"`
	Entry          *publicPreKeyDirectoryHTTPEntry `json:"entry,omitzero"`
	PublicMetadata *contracts.PublicPreKeyMetadata `json:"public_metadata,omitzero"`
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
	if backend != publicPreKeyDirectoryBackendMemory && backend != publicPreKeyDirectoryBackendFile && backend != publicPreKeyDirectoryBackendHTTP && backend != publicPreKeyDirectoryBackendObject {
		return fmt.Errorf("signal public pre-key directory: unsupported backend %q", backend)
	}
	if signalProductionPolicyMode(cfg.GetPolicyMode()) && backend != publicPreKeyDirectoryBackendHTTP {
		return fmt.Errorf("signal public pre-key directory: production policy requires a host-managed backend")
	}
	var endpointURL *url.URL
	var httpClient *http.Client
	if backend == publicPreKeyDirectoryBackendFile {
		if !cfg.GetAllowFileBackend() {
			return fmt.Errorf("signal public pre-key directory: file backend requires allow_file_backend")
		}
		if cfg.GetStoragePath() == "" {
			return fmt.Errorf("signal public pre-key directory: file backend requires storage_path")
		}
	}
	if backend == publicPreKeyDirectoryBackendObject {
		if !cfg.GetAllowObjectStoreBackend() {
			return fmt.Errorf("signal public pre-key directory: object_store backend requires allow_object_store_backend")
		}
		if cfg.GetStoragePath() == "" {
			return fmt.Errorf("signal public pre-key directory: object_store backend requires storage_path")
		}
	}
	if backend == publicPreKeyDirectoryBackendHTTP {
		parsed, client, err := publicPreKeyHTTPConfig(cfg)
		if err != nil {
			return fmt.Errorf("signal public pre-key directory: %w", err)
		}
		endpointURL = parsed
		httpClient = client
	}
	directory := &publicPreKeyDirectory{
		ref:               ref,
		backend:           backend,
		storagePath:       cfg.GetStoragePath(),
		endpointURL:       endpointURL,
		authHeaderName:    strings.TrimSpace(cfg.GetAuthHeaderName()),
		authHeaderEnv:     strings.TrimSpace(cfg.GetAuthHeaderEnv()),
		httpClient:        httpClient,
		defaultTTLSeconds: cfg.GetDefaultTtlSeconds(),
		maxEntries:        cfg.GetMaxEntries(),
		entries:           map[string]publicPreKeyDirectoryEntry{},
	}
	if backend == publicPreKeyDirectoryBackendFile {
		if err := directory.loadFromFile(); err != nil {
			return fmt.Errorf("signal public pre-key directory: %w", err)
		}
	}
	if backend == publicPreKeyDirectoryBackendObject {
		if err := directory.loadFromObjectStore(); err != nil {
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

	if directory.backend == publicPreKeyDirectoryBackendHTTP {
		if err := directory.publishHTTP(ctx, intakeRef, entry); err != nil {
			return nil, fmt.Errorf("signal public pre-key publish: publish directory: %w", err)
		}
		directory.mu.Lock()
		directory.entries[intakeRef] = entry
		directory.mu.Unlock()
		return publicPreKeyPublishOutput(directory, intakeRef, metadata, bundle, bundleSHA256, entry.identityKeyFingerprint), nil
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

	return publicPreKeyPublishOutput(directory, intakeRef, metadata, bundle, bundleSHA256, entry.identityKeyFingerprint), nil
}

func ExecuteSignalPublicPreKeyResolve(
	ctx context.Context,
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

	if directory.backend == publicPreKeyDirectoryBackendHTTP {
		return directory.resolveHTTP(ctx, req.Input, requestedAt)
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

func publicPreKeyPublishOutput(directory *publicPreKeyDirectory, intakeRef string, metadata *contracts.PublicPreKeyMetadata, bundle *contracts.PreKeyBundle, bundleSHA256 string, identityKeyFingerprint string) *sdk.TypedStepResult[*contracts.PublicPreKeyPublishOutput] {
	return &sdk.TypedStepResult[*contracts.PublicPreKeyPublishOutput]{
		Output: &contracts.PublicPreKeyPublishOutput{
			DirectoryRef:           directory.ref,
			IntakeRef:              intakeRef,
			AudienceRef:            metadata.GetAudienceRef(),
			Status:                 "published",
			Bundle:                 clonePreKeyBundle(bundle),
			PublicMetadata:         clonePublicPreKeyMetadata(metadata),
			BundleSha256:           bundleSHA256,
			IdentityKeyFingerprint: identityKeyFingerprint,
		},
	}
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
	switch d.backend {
	case publicPreKeyDirectoryBackendFile:
		return d.persistFileLocked()
	case publicPreKeyDirectoryBackendObject:
		return d.persistObjectStoreLocked()
	default:
		return nil
	}
}

func (d *publicPreKeyDirectory) persistFileLocked() error {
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

func (d *publicPreKeyDirectory) loadFromObjectStore() error {
	if err := os.MkdirAll(d.objectStoreEntriesDir(), 0o700); err != nil {
		return fmt.Errorf("create public directory object store dir: %w", err)
	}
	loaded := map[string]publicPreKeyDirectoryEntry{}
	err := filepath.WalkDir(d.objectStoreEntriesDir(), func(path string, dirEntry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if dirEntry.IsDir() {
			return nil
		}
		if !strings.HasSuffix(dirEntry.Name(), ".json") {
			return nil
		}
		object, entry, err := d.readObjectStoreEntry(path)
		if err != nil {
			return err
		}
		if _, exists := loaded[object.IntakeRef]; exists {
			return fmt.Errorf("public directory object store contains duplicate intake ref %q", object.IntakeRef)
		}
		loaded[object.IntakeRef] = entry
		return nil
	})
	if err != nil {
		return fmt.Errorf("read public directory object store: %w", err)
	}
	if d.maxEntries > 0 && uint32(len(loaded)) > d.maxEntries {
		return fmt.Errorf("public directory object store contains %d entries, max_entries=%d", len(loaded), d.maxEntries)
	}
	d.entries = loaded
	return nil
}

func (d *publicPreKeyDirectory) persistObjectStoreLocked() error {
	if err := os.MkdirAll(d.objectStoreEntriesDir(), 0o700); err != nil {
		return fmt.Errorf("create public directory object store dir: %w", err)
	}
	for intakeRef, entry := range d.entries {
		if err := d.writeObjectStoreEntry(intakeRef, entry); err != nil {
			return err
		}
	}
	return nil
}

func (d *publicPreKeyDirectory) writeObjectStoreEntry(intakeRef string, entry publicPreKeyDirectoryEntry) error {
	object := publicPreKeyDirectoryObject{
		SchemaVersion: publicPreKeyDirectorySchemaVersion,
		Backend:       publicPreKeyDirectoryBackendObject,
		DirectoryRef:  d.ref,
		IntakeRef:     intakeRef,
		Entry: publicPreKeyDirectoryFileEntry{
			Bundle:                 clonePreKeyBundle(entry.bundle),
			PublicMetadata:         clonePublicPreKeyMetadata(entry.metadata),
			BundleSHA256:           entry.bundleSHA256,
			IdentityKeyFingerprint: entry.identityKeyFingerprint,
		},
	}
	checksum, err := publicPreKeyDirectoryObjectChecksum(object)
	if err != nil {
		return err
	}
	object.Checksum = checksum
	raw, err := json.MarshalIndent(object, "", "  ")
	if err != nil {
		return fmt.Errorf("encode public directory object: %w", err)
	}
	objectPath := d.objectStoreEntryPath(intakeRef)
	tmp := objectPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write public directory temp object: %w", err)
	}
	if err := os.Rename(tmp, objectPath); err != nil {
		return fmt.Errorf("replace public directory object: %w", err)
	}
	return nil
}

func (d *publicPreKeyDirectory) readObjectStoreEntry(path string) (publicPreKeyDirectoryObject, publicPreKeyDirectoryEntry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return publicPreKeyDirectoryObject{}, publicPreKeyDirectoryEntry{}, fmt.Errorf("read public directory object %q: %w", filepath.Base(path), err)
	}
	var object publicPreKeyDirectoryObject
	if err := json.Unmarshal(raw, &object); err != nil {
		return publicPreKeyDirectoryObject{}, publicPreKeyDirectoryEntry{}, fmt.Errorf("decode public directory object %q: %w", filepath.Base(path), err)
	}
	entry, err := d.validateObjectStoreEntry(object)
	if err != nil {
		return publicPreKeyDirectoryObject{}, publicPreKeyDirectoryEntry{}, fmt.Errorf("validate public directory object %q: %w", filepath.Base(path), err)
	}
	if path != d.objectStoreEntryPath(object.IntakeRef) {
		return publicPreKeyDirectoryObject{}, publicPreKeyDirectoryEntry{}, fmt.Errorf("public directory object key mismatch for %q", object.IntakeRef)
	}
	return object, entry, nil
}

func (d *publicPreKeyDirectory) validateObjectStoreEntry(object publicPreKeyDirectoryObject) (publicPreKeyDirectoryEntry, error) {
	if object.SchemaVersion != publicPreKeyDirectorySchemaVersion {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("unsupported schema_version=%d", object.SchemaVersion)
	}
	if object.Backend != publicPreKeyDirectoryBackendObject {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("backend=%q, want %q", object.Backend, publicPreKeyDirectoryBackendObject)
	}
	if object.DirectoryRef != d.ref {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("directory_ref mismatch")
	}
	if object.IntakeRef == "" {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("intake_ref is required")
	}
	if object.Checksum == "" {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("checksum is required")
	}
	expected, err := publicPreKeyDirectoryObjectChecksum(object)
	if err != nil {
		return publicPreKeyDirectoryEntry{}, err
	}
	if object.Checksum != expected {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("checksum mismatch")
	}
	fileEntry := object.Entry
	if fileEntry.PublicMetadata == nil || fileEntry.PublicMetadata.GetIntakeRef() != object.IntakeRef {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("metadata intake_ref mismatch")
	}
	if fileEntry.PublicMetadata.GetDirectoryRef() != d.ref {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("metadata directory_ref mismatch")
	}
	if fileEntry.Bundle == nil {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("bundle is required")
	}
	bundleSHA256, err := hashPreKeyBundle(fileEntry.Bundle)
	if err != nil {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("hash bundle: %w", err)
	}
	if fileEntry.BundleSHA256 == "" || fileEntry.BundleSHA256 != bundleSHA256 {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("bundle_sha256 mismatch")
	}
	identityFingerprint := identityKeyFingerprint(fileEntry.Bundle.GetIdentityKey())
	if fileEntry.IdentityKeyFingerprint == "" || fileEntry.IdentityKeyFingerprint != identityFingerprint {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("identity_key_fingerprint mismatch")
	}
	return publicPreKeyDirectoryEntry{
		bundle:                 clonePreKeyBundle(fileEntry.Bundle),
		metadata:               clonePublicPreKeyMetadata(fileEntry.PublicMetadata),
		bundleSHA256:           fileEntry.BundleSHA256,
		identityKeyFingerprint: fileEntry.IdentityKeyFingerprint,
	}, nil
}

func (d *publicPreKeyDirectory) objectStoreEntriesDir() string {
	sum := sha256.Sum256([]byte(d.ref))
	return filepath.Join(d.storagePath, "entries", hex.EncodeToString(sum[:]))
}

func (d *publicPreKeyDirectory) objectStoreEntryPath(intakeRef string) string {
	sum := sha256.Sum256([]byte(d.ref + "\x00" + intakeRef))
	return filepath.Join(d.objectStoreEntriesDir(), hex.EncodeToString(sum[:])+".json")
}

func publicPreKeyDirectoryObjectChecksum(object publicPreKeyDirectoryObject) (string, error) {
	object.Checksum = ""
	raw, err := json.Marshal(object)
	if err != nil {
		return "", fmt.Errorf("checksum public directory object: %w", err)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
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

func publicPreKeyHTTPConfig(cfg *contracts.PublicPreKeyDirectoryConfig) (*url.URL, *http.Client, error) {
	rawEndpoint := strings.TrimSpace(cfg.GetEndpointUrl())
	if rawEndpoint == "" {
		return nil, nil, fmt.Errorf("http backend requires endpoint_url")
	}
	parsed, err := url.Parse(rawEndpoint)
	if err != nil {
		return nil, nil, fmt.Errorf("parse endpoint_url: %w", err)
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
	if parsed.Scheme == "http" && !cfg.GetAllowInsecureHttp() {
		return nil, nil, fmt.Errorf("http backend endpoint_url uses http; set allow_insecure_http only for local fixtures")
	}
	authHeaderName := strings.TrimSpace(cfg.GetAuthHeaderName())
	authHeaderEnv := strings.TrimSpace(cfg.GetAuthHeaderEnv())
	if (authHeaderName == "") != (authHeaderEnv == "") {
		return nil, nil, fmt.Errorf("http backend auth_header_name and auth_header_env must be set together")
	}
	timeout := defaultPublicPreKeyDirectoryHTTPTimeout
	if cfg.GetRequestTimeoutMs() > 0 {
		timeout = time.Duration(cfg.GetRequestTimeoutMs()) * time.Millisecond
	}
	if timeout > maxPublicPreKeyDirectoryHTTPTimeout {
		return nil, nil, fmt.Errorf("http backend request_timeout_ms must be <= %d", maxPublicPreKeyDirectoryHTTPTimeout.Milliseconds())
	}
	return parsed, &http.Client{Timeout: timeout}, nil
}

func (d *publicPreKeyDirectory) publishHTTP(ctx context.Context, intakeRef string, entry publicPreKeyDirectoryEntry) error {
	payload := publicPreKeyDirectoryHTTPPublishRequest{
		DirectoryRef: d.ref,
		IntakeRef:    intakeRef,
		Entry:        publicPreKeyHTTPEntry(entry),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode HTTP publish request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.httpEntriesURL(), bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("create HTTP publish request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if err := d.authorizeHTTPRequest(req); err != nil {
		return err
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("HTTP publish request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("HTTP publish returned status %d", resp.StatusCode)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	return nil
}

func (d *publicPreKeyDirectory) resolveHTTP(ctx context.Context, input *contracts.PublicPreKeyResolveInput, requestedAt int64) (*sdk.TypedStepResult[*contracts.PublicPreKeyResolveOutput], error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.httpResolveURL(input.GetIntakeRef(), input.GetAudienceRef(), requestedAt), nil)
	if err != nil {
		return nil, fmt.Errorf("signal public pre-key resolve: create HTTP resolve request: %w", err)
	}
	if err := d.authorizeHTTPRequest(req); err != nil {
		return nil, fmt.Errorf("signal public pre-key resolve: %w", err)
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("signal public pre-key resolve: HTTP resolve request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("signal public pre-key resolve: HTTP resolve returned status %d", resp.StatusCode)
	}
	var decoded publicPreKeyDirectoryHTTPResolveResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&decoded); err != nil {
		return nil, fmt.Errorf("signal public pre-key resolve: decode HTTP response: %w", err)
	}
	status := strings.ToLower(strings.TrimSpace(decoded.Status))
	switch status {
	case "resolved":
		if decoded.Entry == nil {
			return nil, fmt.Errorf("signal public pre-key resolve: HTTP resolved response missing entry")
		}
		entry, err := d.validateHTTPResolvedEntry(input, requestedAt, decoded.Entry)
		if err != nil {
			return nil, fmt.Errorf("signal public pre-key resolve: %w", err)
		}
		metadata := clonePublicPreKeyMetadata(entry.metadata)
		metadata.Status = "resolved"
		return &sdk.TypedStepResult[*contracts.PublicPreKeyResolveOutput]{
			Output: &contracts.PublicPreKeyResolveOutput{
				DirectoryRef:           d.ref,
				IntakeRef:              input.GetIntakeRef(),
				AudienceRef:            metadata.GetAudienceRef(),
				Status:                 "resolved",
				Bundle:                 clonePreKeyBundle(entry.bundle),
				PublicMetadata:         metadata,
				BundleSha256:           entry.bundleSHA256,
				IdentityKeyFingerprint: entry.identityKeyFingerprint,
			},
		}, nil
	case "not_found", "expired", "audience_mismatch":
		if decoded.Entry != nil {
			return nil, fmt.Errorf("signal public pre-key resolve: HTTP denial %q included entry", status)
		}
		metadata, err := d.validateHTTPDeniedMetadata(input.GetIntakeRef(), decoded.PublicMetadata)
		if err != nil {
			return nil, fmt.Errorf("signal public pre-key resolve: %w", err)
		}
		return publicPreKeyResolveDenied(d.ref, input.GetIntakeRef(), input.GetAudienceRef(), status, metadata), nil
	default:
		return nil, fmt.Errorf("signal public pre-key resolve: HTTP response status %q is unsupported", decoded.Status)
	}
}

func (d *publicPreKeyDirectory) authorizeHTTPRequest(req *http.Request) error {
	if d.authHeaderName == "" {
		return nil
	}
	value, ok := os.LookupEnv(d.authHeaderEnv)
	if !ok || value == "" {
		return fmt.Errorf("http backend auth_header_env %q is not set", d.authHeaderEnv)
	}
	req.Header.Set(d.authHeaderName, value)
	return nil
}

func (d *publicPreKeyDirectory) validateHTTPResolvedEntry(input *contracts.PublicPreKeyResolveInput, requestedAt int64, httpEntry *publicPreKeyDirectoryHTTPEntry) (publicPreKeyDirectoryEntry, error) {
	entry, err := d.validateHTTPEntry(input.GetIntakeRef(), httpEntry)
	if err != nil {
		return publicPreKeyDirectoryEntry{}, err
	}
	metadata := entry.metadata
	if metadata.GetExpiresAtUnix() > 0 && requestedAt > metadata.GetExpiresAtUnix() {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("HTTP resolved response included expired entry")
	}
	if input.GetAudienceRef() != "" && metadata.GetAudienceRef() != "" && input.GetAudienceRef() != metadata.GetAudienceRef() {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("HTTP resolved response audience_ref mismatch")
	}
	return entry, nil
}

func (d *publicPreKeyDirectory) validateHTTPEntry(intakeRef string, httpEntry *publicPreKeyDirectoryHTTPEntry) (publicPreKeyDirectoryEntry, error) {
	if httpEntry == nil {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("HTTP entry is required")
	}
	if httpEntry.Bundle == nil {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("HTTP entry bundle is required")
	}
	if httpEntry.PublicMetadata == nil {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("HTTP entry public_metadata is required")
	}
	metadata := clonePublicPreKeyMetadata(httpEntry.PublicMetadata)
	if metadata.GetDirectoryRef() != d.ref {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("HTTP entry directory_ref mismatch")
	}
	if metadata.GetIntakeRef() != intakeRef {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("HTTP entry intake_ref mismatch")
	}
	bundleSHA256, err := hashPreKeyBundle(httpEntry.Bundle)
	if err != nil {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("hash HTTP entry bundle: %w", err)
	}
	if httpEntry.BundleSHA256 == "" || httpEntry.BundleSHA256 != bundleSHA256 {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("HTTP entry bundle_sha256 mismatch")
	}
	fingerprint := identityKeyFingerprint(httpEntry.Bundle.GetIdentityKey())
	if httpEntry.IdentityKeyFingerprint == "" || httpEntry.IdentityKeyFingerprint != fingerprint {
		return publicPreKeyDirectoryEntry{}, fmt.Errorf("HTTP entry identity_key_fingerprint mismatch")
	}
	return publicPreKeyDirectoryEntry{
		bundle:                 clonePreKeyBundle(httpEntry.Bundle),
		metadata:               metadata,
		bundleSHA256:           httpEntry.BundleSHA256,
		identityKeyFingerprint: httpEntry.IdentityKeyFingerprint,
	}, nil
}

func (d *publicPreKeyDirectory) validateHTTPDeniedMetadata(intakeRef string, metadata *contracts.PublicPreKeyMetadata) (*contracts.PublicPreKeyMetadata, error) {
	if metadata == nil {
		return nil, nil
	}
	metadata = clonePublicPreKeyMetadata(metadata)
	if metadata.GetDirectoryRef() != "" && metadata.GetDirectoryRef() != d.ref {
		return nil, fmt.Errorf("HTTP denial metadata directory_ref mismatch")
	}
	if metadata.GetIntakeRef() != "" && metadata.GetIntakeRef() != intakeRef {
		return nil, fmt.Errorf("HTTP denial metadata intake_ref mismatch")
	}
	return metadata, nil
}

func (d *publicPreKeyDirectory) httpEntriesURL() string {
	endpoint := *d.endpointURL
	endpoint.Path = strings.TrimRight(endpoint.Path, "/") + "/entries"
	endpoint.RawQuery = ""
	endpoint.Fragment = ""
	return endpoint.String()
}

func (d *publicPreKeyDirectory) httpResolveURL(intakeRef, audienceRef string, requestedAt int64) string {
	endpoint := *d.endpointURL
	endpoint.Path = strings.TrimRight(endpoint.Path, "/") + "/entries/" + url.PathEscape(intakeRef)
	query := endpoint.Query()
	if audienceRef != "" {
		query.Set("audience_ref", audienceRef)
	}
	if requestedAt > 0 {
		query.Set("requested_at_unix", strconv.FormatInt(requestedAt, 10))
	}
	endpoint.RawQuery = query.Encode()
	endpoint.Fragment = ""
	return endpoint.String()
}

func publicPreKeyHTTPEntry(entry publicPreKeyDirectoryEntry) publicPreKeyDirectoryHTTPEntry {
	return publicPreKeyDirectoryHTTPEntry{
		Bundle:                 clonePreKeyBundle(entry.bundle),
		PublicMetadata:         clonePublicPreKeyMetadata(entry.metadata),
		BundleSHA256:           entry.bundleSHA256,
		IdentityKeyFingerprint: entry.identityKeyFingerprint,
	}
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
