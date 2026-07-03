package internal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

func TestSignalBlobEncryptDecryptHybridRoundTrip(t *testing.T) {
	resetIdentityStoresForTest()
	ctx := context.Background()
	registerBlobIdentityFixtures(t)
	bobBundle := prepareBlobRecipient(t, ctx)

	plaintext := []byte("private attachment marker p4-blob-secret")
	plaintextDigest := sha256.Sum256(plaintext)
	encrypted, err := ExecuteSignalBlobEncrypt(ctx, sdk.TypedStepRequest[*contracts.BlobEncryptConfig, *contracts.BlobEncryptInput]{
		Config: &contracts.BlobEncryptConfig{IdentityRef: "alice"},
		Input: &contracts.BlobEncryptInput{
			RemoteId:       "bob@example.test",
			RemoteDeviceId: 1,
			RemoteBundle:   bobBundle,
			BlobRef:        "blob://ratchet/run/1",
			Filename:       "run-bundle.json",
			ContentType:    "application/json",
			Plaintext:      plaintext,
			AadContext:     "scenario://signal/blob/p4",
		},
	})
	if err != nil {
		t.Fatalf("blob encrypt: %v", err)
	}
	if encrypted.Output.GetBlob().GetAlgorithm() != "signal.blob.aes-256-gcm.v1" {
		t.Fatalf("algorithm = %q", encrypted.Output.GetBlob().GetAlgorithm())
	}
	if bytes.Contains(encrypted.Output.GetBlob().GetCiphertext(), plaintext) {
		t.Fatal("blob ciphertext exposed plaintext")
	}
	if bytes.Contains(encrypted.Output.GetManifestEnvelope().GetCiphertext(), plaintext) {
		t.Fatal("manifest envelope exposed plaintext")
	}
	rawOutput, err := json.Marshal(encrypted.Output)
	if err != nil {
		t.Fatalf("marshal output: %v", err)
	}
	if bytes.Contains(rawOutput, plaintext) {
		t.Fatalf("encrypt output exposed plaintext: %s", rawOutput)
	}
	if bytes.Contains(rawOutput, []byte(hex.EncodeToString(plaintextDigest[:]))) {
		t.Fatalf("encrypt output exposed plaintext digest: %s", rawOutput)
	}

	decrypted, err := ExecuteSignalBlobDecrypt(ctx, sdk.TypedStepRequest[*contracts.BlobDecryptConfig, *contracts.BlobDecryptInput]{
		Config: &contracts.BlobDecryptConfig{IdentityRef: "bob", RequiredPrincipal: "principal://bob"},
		Input: &contracts.BlobDecryptInput{
			Principal:        "principal://bob",
			CustodyRef:       "custody://bob/device-1",
			AuthzRef:         "authz://signal/blob/read/1",
			ManifestEnvelope: encrypted.Output.GetManifestEnvelope(),
			Blob:             encrypted.Output.GetBlob(),
		},
	})
	if err != nil {
		t.Fatalf("blob decrypt: %v", err)
	}
	if decrypted.Output.GetDenied() {
		t.Fatalf("blob decrypt denied: %s", decrypted.Output.GetError())
	}
	if !decrypted.Output.GetVerified() {
		t.Fatal("blob decrypt did not verify manifest and ciphertext")
	}
	if !bytes.Equal(decrypted.Output.GetPlaintext(), plaintext) {
		t.Fatalf("plaintext = %q, want %q", decrypted.Output.GetPlaintext(), plaintext)
	}
	if decrypted.Output.GetFilename() != "run-bundle.json" || decrypted.Output.GetContentType() != "application/json" {
		t.Fatalf("metadata = filename %q content-type %q", decrypted.Output.GetFilename(), decrypted.Output.GetContentType())
	}
	if decrypted.Output.GetPlaintextSha256() != hex.EncodeToString(plaintextDigest[:]) {
		t.Fatalf("plaintext digest = %q", decrypted.Output.GetPlaintextSha256())
	}
}

func TestSignalBlobDecryptRequiresCustodyAndAuthz(t *testing.T) {
	resetIdentityStoresForTest()
	ctx := context.Background()
	registerBlobIdentityFixtures(t)
	encrypted := encryptBlobForBob(t, ctx, []byte("private blob"))

	if _, err := ExecuteSignalBlobDecrypt(ctx, sdk.TypedStepRequest[*contracts.BlobDecryptConfig, *contracts.BlobDecryptInput]{
		Config: &contracts.BlobDecryptConfig{IdentityRef: "bob"},
		Input: &contracts.BlobDecryptInput{
			Principal:        "principal://bob",
			ManifestEnvelope: encrypted.Output.GetManifestEnvelope(),
			Blob:             encrypted.Output.GetBlob(),
		},
	}); err == nil {
		t.Fatal("blob decrypt without custody/authz succeeded")
	}
}

func TestSignalBlobDecryptDeniesUnauthorizedPrincipalWithoutPlaintext(t *testing.T) {
	resetIdentityStoresForTest()
	ctx := context.Background()
	registerBlobIdentityFixtures(t)
	encrypted := encryptBlobForBob(t, ctx, []byte("do not reveal blob"))

	decrypted, err := ExecuteSignalBlobDecrypt(ctx, sdk.TypedStepRequest[*contracts.BlobDecryptConfig, *contracts.BlobDecryptInput]{
		Config: &contracts.BlobDecryptConfig{IdentityRef: "bob", RequiredPrincipal: "principal://bob"},
		Input: &contracts.BlobDecryptInput{
			Principal:        "principal://mallory",
			CustodyRef:       "custody://bob/device-1",
			AuthzRef:         "authz://signal/blob/read/1",
			ManifestEnvelope: encrypted.Output.GetManifestEnvelope(),
			Blob:             encrypted.Output.GetBlob(),
		},
	})
	if err != nil {
		t.Fatalf("blob decrypt unauthorized: %v", err)
	}
	if !decrypted.Output.GetDenied() {
		t.Fatal("unauthorized blob decrypt was not denied")
	}
	if len(decrypted.Output.GetPlaintext()) != 0 {
		t.Fatalf("unauthorized blob decrypt leaked plaintext: %q", decrypted.Output.GetPlaintext())
	}
}

func TestSignalBlobDecryptRejectsTamperedCiphertext(t *testing.T) {
	resetIdentityStoresForTest()
	ctx := context.Background()
	registerBlobIdentityFixtures(t)
	encrypted := encryptBlobForBob(t, ctx, []byte("tamper-sensitive blob"))

	tampered := cloneBlobCiphertext(encrypted.Output.GetBlob())
	tampered.Ciphertext[0] ^= 0x80
	if _, err := ExecuteSignalBlobDecrypt(ctx, sdk.TypedStepRequest[*contracts.BlobDecryptConfig, *contracts.BlobDecryptInput]{
		Config: &contracts.BlobDecryptConfig{IdentityRef: "bob"},
		Input: &contracts.BlobDecryptInput{
			Principal:        "principal://bob",
			CustodyRef:       "custody://bob/device-1",
			AuthzRef:         "authz://signal/blob/read/1",
			ManifestEnvelope: encrypted.Output.GetManifestEnvelope(),
			Blob:             tampered,
		},
	}); err == nil {
		t.Fatal("blob decrypt accepted tampered ciphertext")
	}
}

func registerBlobIdentityFixtures(t *testing.T) {
	t.Helper()
	registerIdentityForTest(t, "alice-store", &contracts.IdentityStoreConfig{
		IdentityRef:    "alice",
		LocalId:        "alice@example.test",
		DeviceId:       1,
		RegistrationId: 1001,
	})
	registerIdentityForTest(t, "bob-store", &contracts.IdentityStoreConfig{
		IdentityRef:    "bob",
		LocalId:        "bob@example.test",
		DeviceId:       1,
		RegistrationId: 2002,
	})
}

func prepareBlobRecipient(t *testing.T, ctx context.Context) *contracts.PreKeyBundle {
	t.Helper()
	prepared, err := ExecuteSignalSessionPrepare(ctx, sdk.TypedStepRequest[*contracts.SessionPrepareConfig, *contracts.SessionPrepareInput]{
		Config: &contracts.SessionPrepareConfig{IdentityRef: "bob"},
		Input:  &contracts.SessionPrepareInput{},
	})
	if err != nil {
		t.Fatalf("prepare bob: %v", err)
	}
	return prepared.Output.GetBundle()
}

func encryptBlobForBob(t *testing.T, ctx context.Context, plaintext []byte) *sdk.TypedStepResult[*contracts.BlobEncryptOutput] {
	t.Helper()
	encrypted, err := ExecuteSignalBlobEncrypt(ctx, sdk.TypedStepRequest[*contracts.BlobEncryptConfig, *contracts.BlobEncryptInput]{
		Config: &contracts.BlobEncryptConfig{IdentityRef: "alice"},
		Input: &contracts.BlobEncryptInput{
			RemoteId:       "bob@example.test",
			RemoteDeviceId: 1,
			RemoteBundle:   prepareBlobRecipient(t, ctx),
			BlobRef:        "blob://fixture/1",
			Plaintext:      plaintext,
			AadContext:     "test://blob",
		},
	})
	if err != nil {
		t.Fatalf("blob encrypt fixture: %v", err)
	}
	return encrypted
}

func cloneBlobCiphertext(blob *contracts.BlobCiphertext) *contracts.BlobCiphertext {
	if blob == nil {
		return nil
	}
	return &contracts.BlobCiphertext{
		BlobRef:          blob.GetBlobRef(),
		Algorithm:        blob.GetAlgorithm(),
		Nonce:            append([]byte(nil), blob.GetNonce()...),
		Ciphertext:       append([]byte(nil), blob.GetCiphertext()...),
		CiphertextSha256: blob.GetCiphertextSha256(),
		Size:             blob.GetSize(),
	}
}
