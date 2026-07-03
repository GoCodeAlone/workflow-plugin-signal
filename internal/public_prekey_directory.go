package internal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"
	"google.golang.org/protobuf/proto"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

type publicPreKeyDirectoryModule struct {
	lifecycleModule
	name   string
	config *contracts.PublicPreKeyDirectoryConfig
}

type publicPreKeyDirectory struct {
	ref               string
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
	backend := strings.ToLower(firstNonEmpty(cfg.GetBackend(), "memory"))
	if backend != "memory" {
		return fmt.Errorf("signal public pre-key directory: unsupported backend %q", backend)
	}
	if strings.ToLower(cfg.GetPolicyMode()) == "production" {
		return fmt.Errorf("signal public pre-key directory: production policy requires a durable backend")
	}
	directory := &publicPreKeyDirectory{
		ref:               ref,
		defaultTTLSeconds: cfg.GetDefaultTtlSeconds(),
		maxEntries:        cfg.GetMaxEntries(),
		entries:           map[string]publicPreKeyDirectoryEntry{},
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
	if _, ok := directory.entries[intakeRef]; !ok && directory.maxEntries > 0 && uint32(len(directory.entries)) >= directory.maxEntries {
		directory.mu.Unlock()
		return nil, fmt.Errorf("signal public pre-key publish: directory %q max_entries reached", directory.ref)
	}
	directory.entries[intakeRef] = entry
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
