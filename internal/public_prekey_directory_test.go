package internal

import (
	"context"
	"strings"
	"testing"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"
	"google.golang.org/protobuf/encoding/protojson"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

func TestPublicPreKeyPublishResolveRoundTrip(t *testing.T) {
	resetPublicPreKeyFixtures(t)
	registerPublicPreKeyIdentity(t)
	initPublicPreKeyDirectory(t, &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef:      "directory://intake",
		Backend:           "memory",
		DefaultTtlSeconds: 60,
	})

	published := publishPublicPreKey(t, &contracts.PublicPreKeyPublishInput{
		DirectoryRef:    "directory://intake",
		IntakeRef:       "intake://support",
		IdentityRef:     "host",
		AudienceRef:     "audience://public",
		AllowedPurpose:  "support",
		MetadataRefs:    []string{"public://case-form"},
		RequestedAtUnix: 100,
	})
	if published.Output.GetStatus() != "published" {
		t.Fatalf("publish status = %q", published.Output.GetStatus())
	}
	if published.Output.GetBundle() == nil {
		t.Fatal("publish did not return a public pre-key bundle")
	}
	if published.Output.GetBundleSha256() == "" {
		t.Fatal("publish did not return bundle_sha256")
	}
	if published.Output.GetIdentityKeyFingerprint() == "" {
		t.Fatal("publish did not return identity_key_fingerprint")
	}
	if published.Output.GetPublicMetadata().GetExpiresAtUnix() != 160 {
		t.Fatalf("expires_at_unix = %d, want default ttl applied", published.Output.GetPublicMetadata().GetExpiresAtUnix())
	}

	resolved, err := ExecuteSignalPublicPreKeyResolve(context.Background(), sdk.TypedStepRequest[*contracts.PublicPreKeyResolveConfig, *contracts.PublicPreKeyResolveInput]{
		Config: &contracts.PublicPreKeyResolveConfig{DirectoryRef: "directory://intake"},
		Input: &contracts.PublicPreKeyResolveInput{
			IntakeRef:       "intake://support",
			AudienceRef:     "audience://public",
			RequestedAtUnix: 120,
		},
	})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if resolved.Output.GetStatus() != "resolved" {
		t.Fatalf("resolve status = %q", resolved.Output.GetStatus())
	}
	if resolved.Output.GetBundle() == nil {
		t.Fatal("resolve did not return bundle")
	}
	if resolved.Output.GetBundleSha256() != published.Output.GetBundleSha256() {
		t.Fatalf("resolved bundle hash = %q, want %q", resolved.Output.GetBundleSha256(), published.Output.GetBundleSha256())
	}
	if resolved.Output.GetIdentityKeyFingerprint() != published.Output.GetIdentityKeyFingerprint() {
		t.Fatalf("resolved identity fingerprint = %q, want %q", resolved.Output.GetIdentityKeyFingerprint(), published.Output.GetIdentityKeyFingerprint())
	}
}

func TestPublicPreKeyPublishRequiresRegisteredDirectory(t *testing.T) {
	resetPublicPreKeyFixtures(t)
	registerPublicPreKeyIdentity(t)

	_, err := ExecuteSignalPublicPreKeyPublish(context.Background(), sdk.TypedStepRequest[*contracts.PublicPreKeyPublishConfig, *contracts.PublicPreKeyPublishInput]{
		Config: &contracts.PublicPreKeyPublishConfig{DirectoryRef: "directory://missing"},
		Input: &contracts.PublicPreKeyPublishInput{
			IntakeRef:   "intake://support",
			IdentityRef: "host",
		},
	})
	if err == nil {
		t.Fatal("publish against missing directory succeeded")
	}
}

func TestPublicPreKeyDirectoryRejectsProductionMemoryBackend(t *testing.T) {
	resetPublicPreKeyFixtures(t)

	module := newPublicPreKeyDirectoryModule("public-intake", &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef: "directory://intake",
		Backend:      "MEMORY",
		PolicyMode:   "PRODUCTION",
	})
	if err := module.Init(); err == nil {
		t.Fatal("production policy accepted memory public pre-key directory")
	}
}

func TestPublicPreKeyResolveDenialsReturnNoBundle(t *testing.T) {
	resetPublicPreKeyFixtures(t)
	registerPublicPreKeyIdentity(t)
	initPublicPreKeyDirectory(t, &contracts.PublicPreKeyDirectoryConfig{DirectoryRef: "directory://intake", Backend: "memory"})

	missing := resolvePublicPreKey(t, &contracts.PublicPreKeyResolveInput{
		DirectoryRef:    "directory://intake",
		IntakeRef:       "intake://missing",
		RequestedAtUnix: 100,
	})
	if missing.Output.GetStatus() != "not_found" || missing.Output.GetBundle() != nil {
		t.Fatalf("missing resolve = status %q bundle %v", missing.Output.GetStatus(), missing.Output.GetBundle())
	}

	publishPublicPreKey(t, &contracts.PublicPreKeyPublishInput{
		DirectoryRef:    "directory://intake",
		IntakeRef:       "intake://support",
		IdentityRef:     "host",
		AudienceRef:     "audience://public",
		ExpiresAtUnix:   120,
		RequestedAtUnix: 100,
	})

	expired := resolvePublicPreKey(t, &contracts.PublicPreKeyResolveInput{
		DirectoryRef:    "directory://intake",
		IntakeRef:       "intake://support",
		AudienceRef:     "audience://public",
		RequestedAtUnix: 121,
	})
	if expired.Output.GetStatus() != "expired" || expired.Output.GetBundle() != nil {
		t.Fatalf("expired resolve = status %q bundle %v", expired.Output.GetStatus(), expired.Output.GetBundle())
	}

	mismatch := resolvePublicPreKey(t, &contracts.PublicPreKeyResolveInput{
		DirectoryRef:    "directory://intake",
		IntakeRef:       "intake://support",
		AudienceRef:     "audience://internal",
		RequestedAtUnix: 110,
	})
	if mismatch.Output.GetStatus() != "audience_mismatch" || mismatch.Output.GetBundle() != nil {
		t.Fatalf("audience mismatch resolve = status %q bundle %v", mismatch.Output.GetStatus(), mismatch.Output.GetBundle())
	}
}

func TestPublicPreKeyDirectoryMaxEntriesAllowsUpdatesOnly(t *testing.T) {
	resetPublicPreKeyFixtures(t)
	registerPublicPreKeyIdentity(t)
	initPublicPreKeyDirectory(t, &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef: "directory://limited",
		Backend:      "memory",
		MaxEntries:   1,
	})

	publishPublicPreKey(t, &contracts.PublicPreKeyPublishInput{
		DirectoryRef: "directory://limited",
		IntakeRef:    "intake://one",
		IdentityRef:  "host",
	})
	if _, err := ExecuteSignalPublicPreKeyPublish(context.Background(), sdk.TypedStepRequest[*contracts.PublicPreKeyPublishConfig, *contracts.PublicPreKeyPublishInput]{
		Config: &contracts.PublicPreKeyPublishConfig{DirectoryRef: "directory://limited"},
		Input: &contracts.PublicPreKeyPublishInput{
			IntakeRef:   "intake://two",
			IdentityRef: "host",
		},
	}); err == nil {
		t.Fatal("publish over max_entries succeeded for new intake ref")
	}
	publishPublicPreKey(t, &contracts.PublicPreKeyPublishInput{
		DirectoryRef: "directory://limited",
		IntakeRef:    "intake://one",
		IdentityRef:  "host",
	})
}

func TestPublicPreKeyOutputRedactsPrivateRefs(t *testing.T) {
	resetPublicPreKeyFixtures(t)
	registerPublicPreKeyIdentity(t)
	initPublicPreKeyDirectory(t, &contracts.PublicPreKeyDirectoryConfig{DirectoryRef: "directory://intake", Backend: "memory"})

	published := publishPublicPreKey(t, &contracts.PublicPreKeyPublishInput{
		DirectoryRef:    "directory://intake",
		IntakeRef:       "intake://support",
		IdentityRef:     "host",
		MetadataRefs:    []string{"public://form", "custody://host/private", "credential://operator/token"},
		AllowedPurpose:  "support-private-marker",
		RequestedAtUnix: 100,
	})
	raw := protojson.Format(published.Output)
	for _, forbidden := range []string{"custody://", "credential://", "support-private-marker"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("public pre-key output leaked %q: %s", forbidden, raw)
		}
	}
}

func resetPublicPreKeyFixtures(t *testing.T) {
	t.Helper()
	resetIdentityStoresForTest()
	resetPublicPreKeyDirectoriesForTest()
}

func registerPublicPreKeyIdentity(t *testing.T) {
	t.Helper()
	registerIdentityForTest(t, "host-store", &contracts.IdentityStoreConfig{
		IdentityRef:    "host",
		LocalId:        "host@example.test",
		DeviceId:       1,
		RegistrationId: 2001,
	})
}

func initPublicPreKeyDirectory(t *testing.T, cfg *contracts.PublicPreKeyDirectoryConfig) {
	t.Helper()
	module := newPublicPreKeyDirectoryModule("public-intake", cfg)
	if err := module.Init(); err != nil {
		t.Fatalf("init public pre-key directory: %v", err)
	}
}

func publishPublicPreKey(t *testing.T, input *contracts.PublicPreKeyPublishInput) *sdk.TypedStepResult[*contracts.PublicPreKeyPublishOutput] {
	t.Helper()
	published, err := ExecuteSignalPublicPreKeyPublish(context.Background(), sdk.TypedStepRequest[*contracts.PublicPreKeyPublishConfig, *contracts.PublicPreKeyPublishInput]{
		Config: &contracts.PublicPreKeyPublishConfig{DirectoryRef: input.GetDirectoryRef()},
		Input:  input,
	})
	if err != nil {
		t.Fatalf("publish public pre-key: %v", err)
	}
	return published
}

func resolvePublicPreKey(t *testing.T, input *contracts.PublicPreKeyResolveInput) *sdk.TypedStepResult[*contracts.PublicPreKeyResolveOutput] {
	t.Helper()
	resolved, err := ExecuteSignalPublicPreKeyResolve(context.Background(), sdk.TypedStepRequest[*contracts.PublicPreKeyResolveConfig, *contracts.PublicPreKeyResolveInput]{
		Config: &contracts.PublicPreKeyResolveConfig{DirectoryRef: input.GetDirectoryRef()},
		Input:  input,
	})
	if err != nil {
		t.Fatalf("resolve public pre-key: %v", err)
	}
	return resolved
}
