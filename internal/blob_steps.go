package internal

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

const (
	blobAlgorithm = "signal.blob.aes-256-gcm.v1"
	blobKeySize   = 32
	blobNonceSize = 12
)

type encryptedBlobManifest struct {
	Version          uint32 `json:"version"`
	Algorithm        string `json:"algorithm"`
	BlobRef          string `json:"blob_ref"`
	Filename         string `json:"filename,omitempty"`
	ContentType      string `json:"content_type,omitempty"`
	AADContext       string `json:"aad_context,omitempty"`
	Size             uint64 `json:"size"`
	PlaintextSHA256  string `json:"plaintext_sha256"`
	CiphertextSHA256 string `json:"ciphertext_sha256"`
	Key              string `json:"key"`
	Nonce            string `json:"nonce"`
	RequestedAtUnix  int64  `json:"requested_at_unix,omitempty"`
}

func ExecuteSignalBlobEncrypt(
	ctx context.Context,
	req sdk.TypedStepRequest[*contracts.BlobEncryptConfig, *contracts.BlobEncryptInput],
) (*sdk.TypedStepResult[*contracts.BlobEncryptOutput], error) {
	if req.Input == nil {
		return nil, fmt.Errorf("signal blob encrypt: missing input")
	}
	if req.Input.GetBlobRef() == "" {
		return nil, fmt.Errorf("signal blob encrypt: blob_ref is required")
	}
	if len(req.Input.GetPlaintext()) == 0 {
		return nil, fmt.Errorf("signal blob encrypt: plaintext is required")
	}
	key := make([]byte, blobKeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("signal blob encrypt: content key: %w", err)
	}
	nonce := make([]byte, blobNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("signal blob encrypt: nonce: %w", err)
	}

	aead, err := blobAEAD(key)
	if err != nil {
		return nil, fmt.Errorf("signal blob encrypt: aead: %w", err)
	}
	ciphertext := aead.Seal(nil, nonce, req.Input.GetPlaintext(), blobAAD(req.Input.GetBlobRef(), req.Input.GetAadContext()))
	plaintextDigest := sha256.Sum256(req.Input.GetPlaintext())
	ciphertextDigest := sha256.Sum256(ciphertext)
	manifest := encryptedBlobManifest{
		Version:          1,
		Algorithm:        blobAlgorithm,
		BlobRef:          req.Input.GetBlobRef(),
		Filename:         req.Input.GetFilename(),
		ContentType:      req.Input.GetContentType(),
		AADContext:       req.Input.GetAadContext(),
		Size:             uint64(len(req.Input.GetPlaintext())),
		PlaintextSHA256:  hex.EncodeToString(plaintextDigest[:]),
		CiphertextSHA256: hex.EncodeToString(ciphertextDigest[:]),
		Key:              base64.StdEncoding.EncodeToString(key),
		Nonce:            base64.StdEncoding.EncodeToString(nonce),
		RequestedAtUnix:  req.Input.GetRequestedAtUnix(),
	}
	manifestPlaintext, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("signal blob encrypt: manifest: %w", err)
	}
	manifestEnvelope, err := ExecuteSignalEncrypt(ctx, sdk.TypedStepRequest[*contracts.SignalEncryptConfig, *contracts.SignalEncryptInput]{
		Config: &contracts.SignalEncryptConfig{IdentityRef: firstNonEmpty(req.Input.GetIdentityRef(), req.Config.GetIdentityRef())},
		Input: &contracts.SignalEncryptInput{
			RemoteId:       req.Input.GetRemoteId(),
			RemoteDeviceId: req.Input.GetRemoteDeviceId(),
			RemoteBundle:   req.Input.GetRemoteBundle(),
			Plaintext:      manifestPlaintext,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("signal blob encrypt: manifest envelope: %w", err)
	}
	manifestDigest := sha256.Sum256(manifestEnvelope.Output.GetEnvelope().GetCiphertext())
	return &sdk.TypedStepResult[*contracts.BlobEncryptOutput]{
		Output: &contracts.BlobEncryptOutput{
			Blob: &contracts.BlobCiphertext{
				BlobRef:          req.Input.GetBlobRef(),
				Algorithm:        blobAlgorithm,
				Nonce:            cloneBytes(nonce),
				Ciphertext:       cloneBytes(ciphertext),
				CiphertextSha256: hex.EncodeToString(ciphertextDigest[:]),
				Size:             uint64(len(req.Input.GetPlaintext())),
			},
			ManifestEnvelope: manifestEnvelope.Output.GetEnvelope(),
			ManifestRef:      "manifest://signal/blob/" + hex.EncodeToString(manifestDigest[:16]),
		},
	}, nil
}

func ExecuteSignalBlobDecrypt(
	ctx context.Context,
	req sdk.TypedStepRequest[*contracts.BlobDecryptConfig, *contracts.BlobDecryptInput],
) (*sdk.TypedStepResult[*contracts.BlobDecryptOutput], error) {
	if req.Input == nil {
		return nil, fmt.Errorf("signal blob decrypt: missing input")
	}
	requiredPrincipal := req.Config.GetRequiredPrincipal()
	if requiredPrincipal != "" && req.Input.GetPrincipal() != requiredPrincipal {
		return blobDecryptDenied("principal is not authorized"), nil
	}
	if req.Input.GetCustodyRef() == "" {
		return nil, fmt.Errorf("signal blob decrypt: custody_ref is required")
	}
	if req.Input.GetAuthzRef() == "" {
		return nil, fmt.Errorf("signal blob decrypt: authz_ref is required")
	}
	if req.Input.GetManifestEnvelope() == nil {
		return nil, fmt.Errorf("signal blob decrypt: manifest_envelope is required")
	}
	blob := req.Input.GetBlob()
	if blob == nil {
		return nil, fmt.Errorf("signal blob decrypt: blob is required")
	}
	if len(blob.GetCiphertext()) == 0 {
		return nil, fmt.Errorf("signal blob decrypt: blob ciphertext is required")
	}

	decryptedManifest, err := ExecuteSignalDecrypt(ctx, sdk.TypedStepRequest[*contracts.SignalDecryptConfig, *contracts.SignalDecryptInput]{
		Config: &contracts.SignalDecryptConfig{IdentityRef: firstNonEmpty(req.Input.GetIdentityRef(), req.Config.GetIdentityRef())},
		Input: &contracts.SignalDecryptInput{
			Principal: req.Input.GetPrincipal(),
			Envelope:  req.Input.GetManifestEnvelope(),
		},
	})
	if err != nil {
		return nil, fmt.Errorf("signal blob decrypt: manifest envelope: %w", err)
	}
	if decryptedManifest.Output.GetDenied() {
		return blobDecryptDenied(decryptedManifest.Output.GetError()), nil
	}
	var manifest encryptedBlobManifest
	if err := json.Unmarshal(decryptedManifest.Output.GetPlaintext(), &manifest); err != nil {
		return nil, fmt.Errorf("signal blob decrypt: manifest decode: %w", err)
	}
	if err := validateBlobManifest(manifest, blob); err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(manifest.Key)
	if err != nil {
		return nil, fmt.Errorf("signal blob decrypt: manifest key decode: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(manifest.Nonce)
	if err != nil {
		return nil, fmt.Errorf("signal blob decrypt: manifest nonce decode: %w", err)
	}
	aead, err := blobAEAD(key)
	if err != nil {
		return nil, fmt.Errorf("signal blob decrypt: aead: %w", err)
	}
	plaintext, err := aead.Open(nil, nonce, blob.GetCiphertext(), blobAAD(manifest.BlobRef, manifest.AADContext))
	if err != nil {
		return nil, fmt.Errorf("signal blob decrypt: open blob: %w", err)
	}
	plaintextDigest := sha256.Sum256(plaintext)
	if got := hex.EncodeToString(plaintextDigest[:]); got != manifest.PlaintextSHA256 {
		return nil, fmt.Errorf("signal blob decrypt: plaintext digest mismatch")
	}
	return &sdk.TypedStepResult[*contracts.BlobDecryptOutput]{
		Output: &contracts.BlobDecryptOutput{
			Plaintext:        plaintext,
			BlobRef:          manifest.BlobRef,
			Filename:         manifest.Filename,
			ContentType:      manifest.ContentType,
			PlaintextSha256:  manifest.PlaintextSHA256,
			CiphertextSha256: manifest.CiphertextSHA256,
			Verified:         true,
		},
	}, nil
}

func validateBlobManifest(manifest encryptedBlobManifest, blob *contracts.BlobCiphertext) error {
	if manifest.Version != 1 {
		return fmt.Errorf("signal blob decrypt: unsupported manifest version %d", manifest.Version)
	}
	if manifest.Algorithm != blobAlgorithm || blob.GetAlgorithm() != blobAlgorithm {
		return fmt.Errorf("signal blob decrypt: unsupported algorithm")
	}
	if manifest.BlobRef == "" || manifest.BlobRef != blob.GetBlobRef() {
		return fmt.Errorf("signal blob decrypt: blob_ref mismatch")
	}
	if manifest.Size != blob.GetSize() {
		return fmt.Errorf("signal blob decrypt: blob size mismatch")
	}
	nonce, err := base64.StdEncoding.DecodeString(manifest.Nonce)
	if err != nil {
		return fmt.Errorf("signal blob decrypt: manifest nonce decode: %w", err)
	}
	if !bytes.Equal(nonce, blob.GetNonce()) {
		return fmt.Errorf("signal blob decrypt: nonce mismatch")
	}
	ciphertextDigest := sha256.Sum256(blob.GetCiphertext())
	if got := hex.EncodeToString(ciphertextDigest[:]); got != manifest.CiphertextSHA256 || got != blob.GetCiphertextSha256() {
		return fmt.Errorf("signal blob decrypt: ciphertext digest mismatch")
	}
	return nil
}

func blobAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != blobKeySize {
		return nil, fmt.Errorf("content key length = %d, want %d", len(key), blobKeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func blobAAD(blobRef, context string) []byte {
	return []byte(blobAlgorithm + "\x00" + blobRef + "\x00" + context)
}

func blobDecryptDenied(reason string) *sdk.TypedStepResult[*contracts.BlobDecryptOutput] {
	return &sdk.TypedStepResult[*contracts.BlobDecryptOutput]{
		Output: &contracts.BlobDecryptOutput{
			Denied: true,
			Error:  reason,
		},
	}
}
