package internal

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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

func TestPublicPreKeyDirectoryFileBackendPersistsAndReloads(t *testing.T) {
	resetPublicPreKeyFixtures(t)
	registerPublicPreKeyIdentity(t)
	path := filepath.Join(t.TempDir(), "public-directory.json")
	initPublicPreKeyDirectory(t, &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef:      "directory://file",
		Backend:           "file",
		StoragePath:       path,
		AllowFileBackend:  true,
		DefaultTtlSeconds: 60,
	})

	published := publishPublicPreKey(t, &contracts.PublicPreKeyPublishInput{
		DirectoryRef:    "directory://file",
		IntakeRef:       "intake://durable",
		IdentityRef:     "host",
		AudienceRef:     "audience://public",
		RequestedAtUnix: 100,
	})
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read public directory file: %v", err)
	}
	var snapshot map[string]any
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatalf("decode public directory file: %v", err)
	}
	if got := snapshot["schema_version"]; got != float64(1) {
		t.Fatalf("schema_version = %v, want 1", got)
	}
	if got := snapshot["backend"]; got != "file" {
		t.Fatalf("backend = %v, want file", got)
	}
	checksum, _ := snapshot["checksum"].(string)
	if !strings.HasPrefix(checksum, "sha256:") {
		t.Fatalf("checksum = %q, want sha256 prefix", checksum)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temp public directory file still exists after save: %v", err)
	}
	for _, forbidden := range [][]byte{[]byte("custody://"), []byte("credential://"), []byte("plaintext"), []byte("private-key-material")} {
		if bytes.Contains(raw, forbidden) {
			t.Fatalf("public directory file leaked forbidden marker %q: %s", forbidden, raw)
		}
	}

	resetPublicPreKeyDirectoriesForTest()
	reloaded := newPublicPreKeyDirectoryModule("public-file-reloaded", &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef:     "directory://file",
		Backend:          "file",
		StoragePath:      path,
		AllowFileBackend: true,
	})
	if err := reloaded.Init(); err != nil {
		t.Fatalf("reload file public directory: %v", err)
	}
	resolved := resolvePublicPreKey(t, &contracts.PublicPreKeyResolveInput{
		DirectoryRef:    "directory://file",
		IntakeRef:       "intake://durable",
		AudienceRef:     "audience://public",
		RequestedAtUnix: 120,
	})
	if resolved.Output.GetStatus() != "resolved" {
		t.Fatalf("resolve after reload status = %q", resolved.Output.GetStatus())
	}
	if resolved.Output.GetBundleSha256() != published.Output.GetBundleSha256() {
		t.Fatalf("reloaded bundle hash = %q, want %q", resolved.Output.GetBundleSha256(), published.Output.GetBundleSha256())
	}
}

func TestPublicPreKeyDirectoryFileBackendRejectsUnsafeConfig(t *testing.T) {
	resetPublicPreKeyFixtures(t)
	path := filepath.Join(t.TempDir(), "public-directory.json")

	for _, tc := range []struct {
		name string
		cfg  *contracts.PublicPreKeyDirectoryConfig
	}{
		{
			name: "requires allow flag",
			cfg: &contracts.PublicPreKeyDirectoryConfig{
				DirectoryRef: "directory://file",
				Backend:      "file",
				StoragePath:  path,
			},
		},
		{
			name: "requires storage path",
			cfg: &contracts.PublicPreKeyDirectoryConfig{
				DirectoryRef:     "directory://file",
				Backend:          "file",
				AllowFileBackend: true,
			},
		},
		{
			name: "production rejects file",
			cfg: &contracts.PublicPreKeyDirectoryConfig{
				DirectoryRef:     "directory://file",
				Backend:          "file",
				StoragePath:      path,
				AllowFileBackend: true,
				PolicyMode:       "production",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			module := newPublicPreKeyDirectoryModule("public-file-invalid", tc.cfg)
			if err := module.Init(); err == nil {
				t.Fatal("unsafe file public directory config succeeded")
			}
		})
	}
}

func TestPublicPreKeyDirectoryRejectsCorruptFileSnapshots(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, path string)
	}{
		{
			name: "checksum mismatch",
			mutate: func(t *testing.T, path string) {
				t.Helper()
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("read public directory file: %v", err)
				}
				raw = bytes.Replace(raw, []byte("intake://durable"), []byte("intake://tampered"), 1)
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatalf("write corrupted public directory file: %v", err)
				}
			},
		},
		{
			name: "unknown schema",
			mutate: func(t *testing.T, path string) {
				t.Helper()
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("read public directory file: %v", err)
				}
				raw = bytes.Replace(raw, []byte(`"schema_version": 1`), []byte(`"schema_version": 999`), 1)
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatalf("write unknown schema public directory file: %v", err)
				}
			},
		},
		{
			name: "truncated",
			mutate: func(t *testing.T, path string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(`{"schema_version":`), 0o600); err != nil {
					t.Fatalf("write truncated public directory file: %v", err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetPublicPreKeyFixtures(t)
			registerPublicPreKeyIdentity(t)
			path := filepath.Join(t.TempDir(), "public-directory.json")
			initPublicPreKeyDirectory(t, &contracts.PublicPreKeyDirectoryConfig{
				DirectoryRef:     "directory://file",
				Backend:          "file",
				StoragePath:      path,
				AllowFileBackend: true,
			})
			publishPublicPreKey(t, &contracts.PublicPreKeyPublishInput{
				DirectoryRef: "directory://file",
				IntakeRef:    "intake://durable",
				IdentityRef:  "host",
			})
			resetPublicPreKeyDirectoriesForTest()
			tc.mutate(t, path)

			module := newPublicPreKeyDirectoryModule("public-file-corrupt", &contracts.PublicPreKeyDirectoryConfig{
				DirectoryRef:     "directory://file",
				Backend:          "file",
				StoragePath:      path,
				AllowFileBackend: true,
			})
			if err := module.Init(); err == nil {
				t.Fatal("start with corrupt public directory file succeeded")
			}
		})
	}
}

func TestPublicPreKeyDirectoryFileBackendIgnoresPartialTempSnapshot(t *testing.T) {
	resetPublicPreKeyFixtures(t)
	registerPublicPreKeyIdentity(t)
	path := filepath.Join(t.TempDir(), "public-directory.json")
	initPublicPreKeyDirectory(t, &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef:     "directory://file",
		Backend:          "file",
		StoragePath:      path,
		AllowFileBackend: true,
	})
	publishPublicPreKey(t, &contracts.PublicPreKeyPublishInput{
		DirectoryRef: "directory://file",
		IntakeRef:    "intake://old",
		IdentityRef:  "host",
	})
	if err := os.WriteFile(path+".tmp", []byte(`{"schema_version": 1, "backend": "file", "state":`), 0o600); err != nil {
		t.Fatalf("write partial temp public directory file: %v", err)
	}

	resetPublicPreKeyDirectoriesForTest()
	restarted := newPublicPreKeyDirectoryModule("public-file-restart", &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef:     "directory://file",
		Backend:          "file",
		StoragePath:      path,
		AllowFileBackend: true,
	})
	if err := restarted.Init(); err != nil {
		t.Fatalf("restart public directory with partial temp file: %v", err)
	}
	resolved := resolvePublicPreKey(t, &contracts.PublicPreKeyResolveInput{
		DirectoryRef: "directory://file",
		IntakeRef:    "intake://old",
	})
	if resolved.Output.GetStatus() != "resolved" {
		t.Fatalf("resolve after partial temp restart = %q", resolved.Output.GetStatus())
	}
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
