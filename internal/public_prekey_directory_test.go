package internal

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

	resolved, err := ExecuteSignalPublicPreKeyResolve(t.Context(), sdk.TypedStepRequest[*contracts.PublicPreKeyResolveConfig, *contracts.PublicPreKeyResolveInput]{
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

	_, err := ExecuteSignalPublicPreKeyPublish(t.Context(), sdk.TypedStepRequest[*contracts.PublicPreKeyPublishConfig, *contracts.PublicPreKeyPublishInput]{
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
	if _, err := ExecuteSignalPublicPreKeyPublish(t.Context(), sdk.TypedStepRequest[*contracts.PublicPreKeyPublishConfig, *contracts.PublicPreKeyPublishInput]{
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

func TestPublicPreKeyDirectoryObjectStoreBackendPersistsReloadsAndHidesRawIntakeRefs(t *testing.T) {
	resetPublicPreKeyFixtures(t)
	registerPublicPreKeyIdentity(t)
	storeRoot := filepath.Join(t.TempDir(), "objects")
	initPublicPreKeyDirectory(t, &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef:            "directory://object",
		Backend:                 "object_store",
		StoragePath:             storeRoot,
		AllowObjectStoreBackend: true,
		DefaultTtlSeconds:       60,
	})

	published := publishPublicPreKey(t, &contracts.PublicPreKeyPublishInput{
		DirectoryRef:    "directory://object",
		IntakeRef:       "intake://support/object",
		IdentityRef:     "host",
		AudienceRef:     "audience://public",
		MetadataRefs:    []string{"public://case-form", "custody://private"},
		RequestedAtUnix: 100,
	})
	objects := publicPreKeyObjectStoreFilesForTest(t, storeRoot)
	if len(objects) != 1 {
		t.Fatalf("object store wrote %d objects, want 1: %v", len(objects), objects)
	}
	if strings.Contains(objects[0], "intake") || strings.Contains(objects[0], "support") {
		t.Fatalf("object key leaked raw intake ref: %s", objects[0])
	}
	raw, err := os.ReadFile(objects[0])
	if err != nil {
		t.Fatalf("read public directory object: %v", err)
	}
	for _, forbidden := range [][]byte{[]byte("custody://"), []byte("credential://"), []byte("plaintext"), []byte("private-key-material")} {
		if bytes.Contains(raw, forbidden) {
			t.Fatalf("public directory object leaked forbidden marker %q: %s", forbidden, raw)
		}
	}

	resetPublicPreKeyDirectoriesForTest()
	reloaded := newPublicPreKeyDirectoryModule("public-object-reloaded", &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef:            "directory://object",
		Backend:                 "object_store",
		StoragePath:             storeRoot,
		AllowObjectStoreBackend: true,
	})
	if err := reloaded.Init(); err != nil {
		t.Fatalf("reload object public directory: %v", err)
	}
	resolved := resolvePublicPreKey(t, &contracts.PublicPreKeyResolveInput{
		DirectoryRef:    "directory://object",
		IntakeRef:       "intake://support/object",
		AudienceRef:     "audience://public",
		RequestedAtUnix: 120,
	})
	if resolved.Output.GetStatus() != "resolved" {
		t.Fatalf("resolve after object reload status = %q", resolved.Output.GetStatus())
	}
	if resolved.Output.GetBundleSha256() != published.Output.GetBundleSha256() {
		t.Fatalf("object reloaded bundle hash = %q, want %q", resolved.Output.GetBundleSha256(), published.Output.GetBundleSha256())
	}
}

func TestPublicPreKeyDirectoryObjectStoreBackendRejectsUnsafeConfig(t *testing.T) {
	resetPublicPreKeyFixtures(t)
	storeRoot := filepath.Join(t.TempDir(), "objects")

	for _, tc := range []struct {
		name string
		cfg  *contracts.PublicPreKeyDirectoryConfig
	}{
		{
			name: "requires allow flag",
			cfg: &contracts.PublicPreKeyDirectoryConfig{
				DirectoryRef: "directory://object",
				Backend:      "object_store",
				StoragePath:  storeRoot,
			},
		},
		{
			name: "requires storage path",
			cfg: &contracts.PublicPreKeyDirectoryConfig{
				DirectoryRef:            "directory://object",
				Backend:                 "object_store",
				AllowObjectStoreBackend: true,
			},
		},
		{
			name: "production rejects local object store",
			cfg: &contracts.PublicPreKeyDirectoryConfig{
				DirectoryRef:            "directory://object",
				Backend:                 "object_store",
				StoragePath:             storeRoot,
				AllowObjectStoreBackend: true,
				PolicyMode:              "production",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			module := newPublicPreKeyDirectoryModule("public-object-invalid", tc.cfg)
			if err := module.Init(); err == nil {
				t.Fatal("unsafe object public directory config succeeded")
			}
		})
	}
}

func TestPublicPreKeyDirectoryObjectStoreBackendRejectsTamperedObjects(t *testing.T) {
	resetPublicPreKeyFixtures(t)
	registerPublicPreKeyIdentity(t)
	storeRoot := filepath.Join(t.TempDir(), "objects")
	initPublicPreKeyDirectory(t, &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef:            "directory://object",
		Backend:                 "object_store",
		StoragePath:             storeRoot,
		AllowObjectStoreBackend: true,
	})
	publishPublicPreKey(t, &contracts.PublicPreKeyPublishInput{
		DirectoryRef: "directory://object",
		IntakeRef:    "intake://tamper",
		IdentityRef:  "host",
	})
	objects := publicPreKeyObjectStoreFilesForTest(t, storeRoot)
	if len(objects) != 1 {
		t.Fatalf("object store wrote %d objects, want 1: %v", len(objects), objects)
	}
	raw, err := os.ReadFile(objects[0])
	if err != nil {
		t.Fatalf("read public directory object: %v", err)
	}
	raw = bytes.Replace(raw, []byte("intake://tamper"), []byte("intake://altered"), 1)
	if err := os.WriteFile(objects[0], raw, 0o600); err != nil {
		t.Fatalf("write tampered public directory object: %v", err)
	}

	resetPublicPreKeyDirectoriesForTest()
	if err := newPublicPreKeyDirectoryModule("public-object-corrupt", &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef:            "directory://object",
		Backend:                 "object_store",
		StoragePath:             storeRoot,
		AllowObjectStoreBackend: true,
	}).Init(); err == nil {
		t.Fatal("start with tampered public directory object succeeded")
	}
}

func TestPublicPreKeyDirectoryObjectStoreBackendMaxEntriesAllowsUpdatesOnly(t *testing.T) {
	resetPublicPreKeyFixtures(t)
	registerPublicPreKeyIdentity(t)
	storeRoot := filepath.Join(t.TempDir(), "objects")
	initPublicPreKeyDirectory(t, &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef:            "directory://object-limited",
		Backend:                 "object_store",
		StoragePath:             storeRoot,
		AllowObjectStoreBackend: true,
		MaxEntries:              1,
	})

	publishPublicPreKey(t, &contracts.PublicPreKeyPublishInput{
		DirectoryRef: "directory://object-limited",
		IntakeRef:    "intake://one",
		IdentityRef:  "host",
	})
	if _, err := ExecuteSignalPublicPreKeyPublish(t.Context(), sdk.TypedStepRequest[*contracts.PublicPreKeyPublishConfig, *contracts.PublicPreKeyPublishInput]{
		Config: &contracts.PublicPreKeyPublishConfig{DirectoryRef: "directory://object-limited"},
		Input: &contracts.PublicPreKeyPublishInput{
			IntakeRef:   "intake://two",
			IdentityRef: "host",
		},
	}); err == nil {
		t.Fatal("object publish over max_entries succeeded for new intake ref")
	}
	publishPublicPreKey(t, &contracts.PublicPreKeyPublishInput{
		DirectoryRef: "directory://object-limited",
		IntakeRef:    "intake://one",
		IdentityRef:  "host",
	})
}

func TestPublicPreKeyDirectoryHTTPBackendPublishResolve(t *testing.T) {
	resetPublicPreKeyFixtures(t)
	registerPublicPreKeyIdentity(t)
	t.Setenv("SIGNAL_HTTP_DIRECTORY_TOKEN", "directory-secret")
	fake := newTestHTTPPublicPreKeyDirectory(t, "directory-secret")
	initPublicPreKeyDirectory(t, &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef:      "directory://http",
		Backend:           "http",
		EndpointUrl:       fake.server.URL,
		AllowInsecureHttp: true,
		AuthHeaderName:    "X-Directory-Token",
		AuthHeaderEnv:     "SIGNAL_HTTP_DIRECTORY_TOKEN",
		DefaultTtlSeconds: 60,
		RequestTimeoutMs:  5000,
	})

	published := publishPublicPreKey(t, &contracts.PublicPreKeyPublishInput{
		DirectoryRef:    "directory://http",
		IntakeRef:       "intake://support/http",
		IdentityRef:     "host",
		AudienceRef:     "audience://public",
		AllowedPurpose:  "support",
		MetadataRefs:    []string{"public://case-form", "custody://private"},
		RequestedAtUnix: 100,
	})
	fake.assertPublishBodyDoesNotContain(t, "custody://", "credential://", "plaintext", "directory-secret")

	resetPublicPreKeyDirectoriesForTest()
	initPublicPreKeyDirectory(t, &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef:      "directory://http",
		Backend:           "http",
		EndpointUrl:       fake.server.URL,
		AllowInsecureHttp: true,
		AuthHeaderName:    "X-Directory-Token",
		AuthHeaderEnv:     "SIGNAL_HTTP_DIRECTORY_TOKEN",
	})
	resolved := resolvePublicPreKey(t, &contracts.PublicPreKeyResolveInput{
		DirectoryRef:    "directory://http",
		IntakeRef:       "intake://support/http",
		AudienceRef:     "audience://public",
		RequestedAtUnix: 120,
	})
	if resolved.Output.GetStatus() != "resolved" {
		t.Fatalf("resolve status = %q", resolved.Output.GetStatus())
	}
	if resolved.Output.GetBundleSha256() != published.Output.GetBundleSha256() {
		t.Fatalf("resolved bundle hash = %q, want %q", resolved.Output.GetBundleSha256(), published.Output.GetBundleSha256())
	}
	if resolved.Output.GetIdentityKeyFingerprint() != published.Output.GetIdentityKeyFingerprint() {
		t.Fatalf("resolved identity fingerprint = %q, want %q", resolved.Output.GetIdentityKeyFingerprint(), published.Output.GetIdentityKeyFingerprint())
	}
	if got := fake.lastResolveQuery().Get("audience_ref"); got != "audience://public" {
		t.Fatalf("resolve audience_ref query = %q", got)
	}
}

func TestPublicPreKeyDirectoryHTTPBackendRejectsUnsafeConfig(t *testing.T) {
	resetPublicPreKeyFixtures(t)
	t.Setenv("SIGNAL_HTTP_DIRECTORY_TOKEN", "directory-secret")
	fake := newTestHTTPPublicPreKeyDirectory(t, "directory-secret")
	unsafeURL := strings.Replace(fake.server.URL, "http://", "http://user:pass@", 1)

	for _, tc := range []struct {
		name string
		cfg  *contracts.PublicPreKeyDirectoryConfig
	}{
		{
			name: "missing endpoint",
			cfg: &contracts.PublicPreKeyDirectoryConfig{
				DirectoryRef:      "directory://http",
				Backend:           "http",
				AllowInsecureHttp: true,
			},
		},
		{
			name: "http requires explicit insecure opt in",
			cfg: &contracts.PublicPreKeyDirectoryConfig{
				DirectoryRef: "directory://http",
				Backend:      "http",
				EndpointUrl:  fake.server.URL,
			},
		},
		{
			name: "userinfo rejected",
			cfg: &contracts.PublicPreKeyDirectoryConfig{
				DirectoryRef:      "directory://http",
				Backend:           "http",
				EndpointUrl:       unsafeURL,
				AllowInsecureHttp: true,
			},
		},
		{
			name: "partial auth header rejected",
			cfg: &contracts.PublicPreKeyDirectoryConfig{
				DirectoryRef:      "directory://http",
				Backend:           "http",
				EndpointUrl:       fake.server.URL,
				AllowInsecureHttp: true,
				AuthHeaderName:    "X-Directory-Token",
			},
		},
		{
			name: "timeout capped",
			cfg: &contracts.PublicPreKeyDirectoryConfig{
				DirectoryRef:      "directory://http",
				Backend:           "http",
				EndpointUrl:       fake.server.URL,
				AllowInsecureHttp: true,
				RequestTimeoutMs:  60001,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := newPublicPreKeyDirectoryModule("public-http-invalid", tc.cfg).Init(); err == nil {
				t.Fatal("unsafe HTTP public directory config succeeded")
			}
		})
	}

	if err := newPublicPreKeyDirectoryModule("public-http-production", &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef:      "directory://http-production",
		Backend:           "http",
		EndpointUrl:       fake.server.URL,
		AllowInsecureHttp: true,
		AuthHeaderName:    "X-Directory-Token",
		AuthHeaderEnv:     "SIGNAL_HTTP_DIRECTORY_TOKEN",
		PolicyMode:        "production",
	}).Init(); err != nil {
		t.Fatalf("production HTTP public directory config rejected: %v", err)
	}
}

func TestPublicPreKeyDirectoryHTTPBackendRejectsTamperedResponses(t *testing.T) {
	resetPublicPreKeyFixtures(t)
	registerPublicPreKeyIdentity(t)
	fake := newTestHTTPPublicPreKeyDirectory(t, "")
	fake.mutateResolve = func(response *testPublicPreKeyDirectoryHTTPResolveResponse) {
		if response.Entry != nil {
			response.Entry.BundleSHA256 = "tampered"
		}
	}
	initPublicPreKeyDirectory(t, &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef:      "directory://http",
		Backend:           "http",
		EndpointUrl:       fake.server.URL,
		AllowInsecureHttp: true,
	})
	publishPublicPreKey(t, &contracts.PublicPreKeyPublishInput{
		DirectoryRef: "directory://http",
		IntakeRef:    "intake://tamper",
		IdentityRef:  "host",
	})

	_, err := ExecuteSignalPublicPreKeyResolve(t.Context(), sdk.TypedStepRequest[*contracts.PublicPreKeyResolveConfig, *contracts.PublicPreKeyResolveInput]{
		Config: &contracts.PublicPreKeyResolveConfig{DirectoryRef: "directory://http"},
		Input: &contracts.PublicPreKeyResolveInput{
			IntakeRef: "intake://tamper",
		},
	})
	if err == nil {
		t.Fatal("tampered HTTP public directory response succeeded")
	}
}

func TestPublicPreKeyDirectoryHTTPBackendDenialsReturnNoBundle(t *testing.T) {
	resetPublicPreKeyFixtures(t)
	registerPublicPreKeyIdentity(t)
	fake := newTestHTTPPublicPreKeyDirectory(t, "")
	initPublicPreKeyDirectory(t, &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef:      "directory://http",
		Backend:           "http",
		EndpointUrl:       fake.server.URL,
		AllowInsecureHttp: true,
	})

	missing := resolvePublicPreKey(t, &contracts.PublicPreKeyResolveInput{
		DirectoryRef: "directory://http",
		IntakeRef:    "intake://missing",
	})
	if missing.Output.GetStatus() != "not_found" || missing.Output.GetBundle() != nil {
		t.Fatalf("missing resolve = status %q bundle %v", missing.Output.GetStatus(), missing.Output.GetBundle())
	}

	publishPublicPreKey(t, &contracts.PublicPreKeyPublishInput{
		DirectoryRef: "directory://http",
		IntakeRef:    "intake://audience",
		IdentityRef:  "host",
		AudienceRef:  "audience://one",
	})
	mismatch := resolvePublicPreKey(t, &contracts.PublicPreKeyResolveInput{
		DirectoryRef: "directory://http",
		IntakeRef:    "intake://audience",
		AudienceRef:  "audience://two",
	})
	if mismatch.Output.GetStatus() != "audience_mismatch" || mismatch.Output.GetBundle() != nil {
		t.Fatalf("mismatch resolve = status %q bundle %v", mismatch.Output.GetStatus(), mismatch.Output.GetBundle())
	}

	fake.includeBundleOnDenial = true
	_, err := ExecuteSignalPublicPreKeyResolve(t.Context(), sdk.TypedStepRequest[*contracts.PublicPreKeyResolveConfig, *contracts.PublicPreKeyResolveInput]{
		Config: &contracts.PublicPreKeyResolveConfig{DirectoryRef: "directory://http"},
		Input: &contracts.PublicPreKeyResolveInput{
			IntakeRef:   "intake://audience",
			AudienceRef: "audience://two",
		},
	})
	if err == nil {
		t.Fatal("HTTP denial with bundle succeeded")
	}
}

func TestPublicPreKeyDirectoryHTTPBackendUsesEnvAuthHeaderWithoutLeakingValue(t *testing.T) {
	resetPublicPreKeyFixtures(t)
	registerPublicPreKeyIdentity(t)
	t.Setenv("SIGNAL_HTTP_DIRECTORY_TOKEN", "super-secret-directory-token")
	fake := newTestHTTPPublicPreKeyDirectory(t, "super-secret-directory-token")
	fake.failPublishesWith = http.StatusInternalServerError
	fake.failPublishBody = "upstream body leaked super-secret-directory-token"
	initPublicPreKeyDirectory(t, &contracts.PublicPreKeyDirectoryConfig{
		DirectoryRef:      "directory://http",
		Backend:           "http",
		EndpointUrl:       fake.server.URL,
		AllowInsecureHttp: true,
		AuthHeaderName:    "X-Directory-Token",
		AuthHeaderEnv:     "SIGNAL_HTTP_DIRECTORY_TOKEN",
	})

	_, err := ExecuteSignalPublicPreKeyPublish(t.Context(), sdk.TypedStepRequest[*contracts.PublicPreKeyPublishConfig, *contracts.PublicPreKeyPublishInput]{
		Config: &contracts.PublicPreKeyPublishConfig{DirectoryRef: "directory://http"},
		Input: &contracts.PublicPreKeyPublishInput{
			IntakeRef:   "intake://support",
			IdentityRef: "host",
		},
	})
	if err == nil {
		t.Fatal("HTTP publish with upstream failure succeeded")
	}
	if strings.Contains(err.Error(), "super-secret-directory-token") || strings.Contains(err.Error(), fake.failPublishBody) {
		t.Fatalf("HTTP publish error leaked secret/body: %v", err)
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
	published, err := ExecuteSignalPublicPreKeyPublish(t.Context(), sdk.TypedStepRequest[*contracts.PublicPreKeyPublishConfig, *contracts.PublicPreKeyPublishInput]{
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
	resolved, err := ExecuteSignalPublicPreKeyResolve(t.Context(), sdk.TypedStepRequest[*contracts.PublicPreKeyResolveConfig, *contracts.PublicPreKeyResolveInput]{
		Config: &contracts.PublicPreKeyResolveConfig{DirectoryRef: input.GetDirectoryRef()},
		Input:  input,
	})
	if err != nil {
		t.Fatalf("resolve public pre-key: %v", err)
	}
	return resolved
}

func publicPreKeyObjectStoreFilesForTest(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	if err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".json") {
			return nil
		}
		if strings.HasSuffix(path, ".tmp") {
			return nil
		}
		files = append(files, path)
		return nil
	}); err != nil {
		t.Fatalf("walk public directory object store: %v", err)
	}
	return files
}

type testHTTPPublicPreKeyDirectory struct {
	t                     *testing.T
	server                *httptest.Server
	token                 string
	mu                    sync.Mutex
	entries               map[string]testPublicPreKeyDirectoryHTTPEntry
	publishBodies         [][]byte
	resolveQueries        []url.Values
	mutateResolve         func(*testPublicPreKeyDirectoryHTTPResolveResponse)
	includeBundleOnDenial bool
	failPublishesWith     int
	failPublishBody       string
}

type testPublicPreKeyDirectoryHTTPPublishRequest struct {
	DirectoryRef string                             `json:"directory_ref"`
	IntakeRef    string                             `json:"intake_ref"`
	Entry        testPublicPreKeyDirectoryHTTPEntry `json:"entry"`
}

type testPublicPreKeyDirectoryHTTPEntry struct {
	Bundle                 *contracts.PreKeyBundle         `json:"bundle"`
	PublicMetadata         *contracts.PublicPreKeyMetadata `json:"public_metadata"`
	BundleSHA256           string                          `json:"bundle_sha256"`
	IdentityKeyFingerprint string                          `json:"identity_key_fingerprint"`
}

type testPublicPreKeyDirectoryHTTPResolveResponse struct {
	Status         string                              `json:"status"`
	Entry          *testPublicPreKeyDirectoryHTTPEntry `json:"entry,omitzero"`
	PublicMetadata *contracts.PublicPreKeyMetadata     `json:"public_metadata,omitzero"`
}

func newTestHTTPPublicPreKeyDirectory(t *testing.T, token string) *testHTTPPublicPreKeyDirectory {
	t.Helper()
	fake := &testHTTPPublicPreKeyDirectory{
		t:       t,
		token:   token,
		entries: map[string]testPublicPreKeyDirectoryHTTPEntry{},
	}
	fake.server = httptest.NewServer(http.HandlerFunc(fake.serveHTTP))
	t.Cleanup(fake.server.Close)
	return fake
}

func (f *testHTTPPublicPreKeyDirectory) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if f.token != "" && r.Header.Get("X-Directory-Token") != f.token {
		http.Error(w, "bad token", http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/entries":
		f.servePublish(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/entries/"):
		f.serveResolve(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (f *testHTTPPublicPreKeyDirectory) servePublish(w http.ResponseWriter, r *http.Request) {
	if f.failPublishesWith != 0 {
		http.Error(w, f.failPublishBody, f.failPublishesWith)
		return
	}
	raw := readAllForTest(f.t, r)
	var req testPublicPreKeyDirectoryHTTPPublishRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.publishBodies = append(f.publishBodies, bytes.Clone(raw))
	f.entries[req.IntakeRef] = req.Entry
	f.mu.Unlock()
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"status":"accepted"}`))
}

func (f *testHTTPPublicPreKeyDirectory) serveResolve(w http.ResponseWriter, r *http.Request) {
	intakeRef, err := url.PathUnescape(strings.TrimPrefix(r.URL.Path, "/entries/"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.resolveQueries = append(f.resolveQueries, r.URL.Query())
	entry, ok := f.entries[intakeRef]
	f.mu.Unlock()
	response := testPublicPreKeyDirectoryHTTPResolveResponse{Status: "not_found"}
	if ok {
		metadata := clonePublicPreKeyMetadata(entry.PublicMetadata)
		if got := r.URL.Query().Get("audience_ref"); got != "" && metadata.GetAudienceRef() != "" && got != metadata.GetAudienceRef() {
			metadata.Status = "audience_mismatch"
			response = testPublicPreKeyDirectoryHTTPResolveResponse{Status: "audience_mismatch", PublicMetadata: metadata}
			if f.includeBundleOnDenial {
				response.Entry = &entry
			}
		} else {
			metadata.Status = "resolved"
			entry.PublicMetadata = metadata
			response = testPublicPreKeyDirectoryHTTPResolveResponse{Status: "resolved", Entry: &entry, PublicMetadata: metadata}
		}
	}
	if f.mutateResolve != nil {
		f.mutateResolve(&response)
	}
	raw, err := json.Marshal(response)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func (f *testHTTPPublicPreKeyDirectory) assertPublishBodyDoesNotContain(t *testing.T, markers ...string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.publishBodies) == 0 {
		t.Fatal("fake HTTP directory did not receive a publish body")
	}
	for _, marker := range markers {
		for _, body := range f.publishBodies {
			if bytes.Contains(body, []byte(marker)) {
				t.Fatalf("fake HTTP directory publish body leaked %q: %s", marker, body)
			}
		}
	}
}

func (f *testHTTPPublicPreKeyDirectory) lastResolveQuery() url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.resolveQueries) == 0 {
		return nil
	}
	return f.resolveQueries[len(f.resolveQueries)-1]
}

func readAllForTest(t *testing.T, r *http.Request) []byte {
	t.Helper()
	raw := new(bytes.Buffer)
	if _, err := raw.ReadFrom(r.Body); err != nil {
		t.Fatalf("read request body: %v", err)
	}
	return raw.Bytes()
}
