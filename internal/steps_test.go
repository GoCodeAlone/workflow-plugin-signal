package internal

import (
	"bytes"
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

func TestExecuteSignalFingerprint(t *testing.T) {
	got, err := ExecuteSignalFingerprint(context.Background(), sdk.TypedStepRequest[*contracts.SignalFingerprintConfig, *contracts.SignalFingerprintInput]{
		Config: &contracts.SignalFingerprintConfig{Version: 1, Iterations: 5200},
		Input: &contracts.SignalFingerprintInput{
			LocalId:   "+14152222222",
			LocalKey:  "0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868",
			RemoteId:  "+14153333333",
			RemoteKey: "05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b",
		},
	})
	if err != nil {
		t.Fatalf("ExecuteSignalFingerprint: %v", err)
	}

	if got.Output.GetDisplay() != "300354477692869396892869876765458257569162576843440918079131" {
		t.Fatalf("display = %q", got.Output.GetDisplay())
	}
	if got.Output.GetScannableHex() != "080112220a201e301a0353dce3dbe7684cb8336e85136cdc0ee96219494ada305d62a7bd61df1a220a20d62cbf73a11592015b6b9f1682ac306fea3aaf3885b84d12bca631e9d4fb3a4d" {
		t.Fatalf("scannable = %q", got.Output.GetScannableHex())
	}
}

func TestExecuteSignalFingerprintAssertMatchesDisplayAndScannable(t *testing.T) {
	input := &contracts.SignalFingerprintAssertInput{
		LocalId:              "+14152222222",
		LocalKey:             "0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868",
		RemoteId:             "+14153333333",
		RemoteKey:            "05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b",
		ExpectedDisplay:      "30035 44776 92869 39689 28698 76765 45825 75691 62576 84344 09180 79131",
		ExpectedScannableHex: strings.ToUpper("080112220a201e301a0353dce3dbe7684cb8336e85136cdc0ee96219494ada305d62a7bd61df1a220a20d62cbf73a11592015b6b9f1682ac306fea3aaf3885b84d12bca631e9d4fb3a4d"),
	}
	got, err := ExecuteSignalFingerprintAssert(context.Background(), sdk.TypedStepRequest[*contracts.SignalFingerprintAssertConfig, *contracts.SignalFingerprintAssertInput]{
		Config: &contracts.SignalFingerprintAssertConfig{Version: 1, Iterations: 5200},
		Input:  input,
	})
	if err != nil {
		t.Fatalf("ExecuteSignalFingerprintAssert: %v", err)
	}
	if !got.Output.GetVerified() {
		t.Fatal("verified = false")
	}
	if !got.Output.GetMatchedDisplay() || !got.Output.GetMatchedScannable() {
		t.Fatalf("matched display/scannable = %v/%v", got.Output.GetMatchedDisplay(), got.Output.GetMatchedScannable())
	}
	if got.Output.GetDisplay() != "300354477692869396892869876765458257569162576843440918079131" {
		t.Fatalf("display = %q", got.Output.GetDisplay())
	}
}

func TestExecuteSignalFingerprintAssertInputExpectedOverridesConfig(t *testing.T) {
	got, err := ExecuteSignalFingerprintAssert(context.Background(), sdk.TypedStepRequest[*contracts.SignalFingerprintAssertConfig, *contracts.SignalFingerprintAssertInput]{
		Config: &contracts.SignalFingerprintAssertConfig{
			Version:         1,
			Iterations:      5200,
			ExpectedDisplay: "000000",
		},
		Input: &contracts.SignalFingerprintAssertInput{
			LocalId:         "+14152222222",
			LocalKey:        "0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868",
			RemoteId:        "+14153333333",
			RemoteKey:       "05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b",
			ExpectedDisplay: "300354477692869396892869876765458257569162576843440918079131",
		},
	})
	if err != nil {
		t.Fatalf("ExecuteSignalFingerprintAssert: %v", err)
	}
	if !got.Output.GetVerified() || !got.Output.GetMatchedDisplay() {
		t.Fatalf("verified/matched display = %v/%v", got.Output.GetVerified(), got.Output.GetMatchedDisplay())
	}
}

func TestExecuteSignalFingerprintAssertRejectsMismatch(t *testing.T) {
	_, err := ExecuteSignalFingerprintAssert(context.Background(), sdk.TypedStepRequest[*contracts.SignalFingerprintAssertConfig, *contracts.SignalFingerprintAssertInput]{
		Config: &contracts.SignalFingerprintAssertConfig{Version: 1, Iterations: 5200},
		Input: &contracts.SignalFingerprintAssertInput{
			LocalId:         "+14152222222",
			LocalKey:        "0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868",
			RemoteId:        "+14153333333",
			RemoteKey:       "05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b",
			ExpectedDisplay: "999999",
		},
	})
	if err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected mismatch error, got %v", err)
	}
}

func TestExecuteSignalFingerprintAssertRequiresExpectedEvidence(t *testing.T) {
	_, err := ExecuteSignalFingerprintAssert(context.Background(), sdk.TypedStepRequest[*contracts.SignalFingerprintAssertConfig, *contracts.SignalFingerprintAssertInput]{
		Config: &contracts.SignalFingerprintAssertConfig{Version: 1, Iterations: 5200},
		Input: &contracts.SignalFingerprintAssertInput{
			LocalId:   "+14152222222",
			LocalKey:  "0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868",
			RemoteId:  "+14153333333",
			RemoteKey: "05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b",
		},
	})
	if err == nil || !strings.Contains(err.Error(), "expected_display or expected_scannable_hex is required") {
		t.Fatalf("expected missing evidence error, got %v", err)
	}
}

func TestExecuteSignalAccountKeys(t *testing.T) {
	aci := mustHex(t, "659aa5f4a28dfcc11ea1b997537a3d95")
	salt := mustHex(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	got, err := ExecuteSignalAccountKeys(context.Background(), sdk.TypedStepRequest[*contracts.AccountKeysConfig, *contracts.AccountKeysInput]{
		Config: &contracts.AccountKeysConfig{},
		Input: &contracts.AccountKeysInput{
			EntropyPool: "dtjs858asj6tv0jzsqrsmj0ubp335pisj98e9ssnss8myoc08drhtcktyawvx45l",
			Aci:         aci,
			Pin:         "password",
			PinSalt:     salt,
		},
	})
	if err != nil {
		t.Fatalf("ExecuteSignalAccountKeys: %v", err)
	}
	if got.Output.GetEntropyPool() == "" {
		t.Fatal("empty entropy pool")
	}
	if !bytes.Equal(got.Output.GetSvrKey(), mustHex(t, "cdfecb856b148ca1c7f7557904f1ec698d0ccc4d4d68ed4c58c74a21e5c1c6c1")) {
		t.Fatalf("svr key = %x", got.Output.GetSvrKey())
	}
	if !bytes.Equal(got.Output.GetBackupKey(), mustHex(t, "ea26a2ddb5dba5ef9e34e1b8dea1f5ae7f255306a6d2d883e542306eaa9fe985")) {
		t.Fatalf("backup key = %x", got.Output.GetBackupKey())
	}
	if !bytes.Equal(got.Output.GetBackupId(), mustHex(t, "8a624fbc45379043f39f1391cddc5fe8")) {
		t.Fatalf("backup id = %x", got.Output.GetBackupId())
	}
	if !bytes.Equal(got.Output.GetPinAccessKey(), mustHex(t, "ab7e8499d21f80a6600b3b9ee349ac6d72c07e3359fe885a934ba7aa844429f8")) {
		t.Fatalf("pin access key = %x", got.Output.GetPinAccessKey())
	}
	if len(got.Output.GetPinEncryptionKey()) != 32 {
		t.Fatalf("pin encryption key length = %d", len(got.Output.GetPinEncryptionKey()))
	}
}

func TestExecuteSignalUsernameLinkRoundTrip(t *testing.T) {
	entropy := mustHex(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	created, err := ExecuteSignalUsernameLinkCreate(context.Background(), sdk.TypedStepRequest[*contracts.UsernameLinkCreateConfig, *contracts.UsernameLinkCreateInput]{
		Config: &contracts.UsernameLinkCreateConfig{},
		Input: &contracts.UsernameLinkCreateInput{
			Username: "test_username.42",
			Entropy:  entropy,
		},
	})
	if err != nil {
		t.Fatalf("ExecuteSignalUsernameLinkCreate: %v", err)
	}
	if !bytes.Equal(created.Output.GetEntropy(), entropy) {
		t.Fatalf("entropy = %x, want %x", created.Output.GetEntropy(), entropy)
	}
	if len(created.Output.GetEncryptedUsername()) == 0 || len(created.Output.GetLinkBuffer()) == 0 {
		t.Fatal("username link create returned empty encrypted payload")
	}

	decrypted, err := ExecuteSignalUsernameLinkDecrypt(context.Background(), sdk.TypedStepRequest[*contracts.UsernameLinkDecryptConfig, *contracts.UsernameLinkDecryptInput]{
		Config: &contracts.UsernameLinkDecryptConfig{},
		Input: &contracts.UsernameLinkDecryptInput{
			LinkBuffer: created.Output.GetLinkBuffer(),
		},
	})
	if err != nil {
		t.Fatalf("ExecuteSignalUsernameLinkDecrypt: %v", err)
	}
	if decrypted.Output.GetUsername() != "test_username.42" {
		t.Fatalf("username = %q", decrypted.Output.GetUsername())
	}
}

func TestExecuteSignalUsernameArtifactPrepareExactUsername(t *testing.T) {
	entropy := mustHex(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	got, err := ExecuteSignalUsernameArtifactPrepare(context.Background(), sdk.TypedStepRequest[*contracts.UsernameArtifactPrepareConfig, *contracts.UsernameArtifactPrepareInput]{
		Config: &contracts.UsernameArtifactPrepareConfig{},
		Input: &contracts.UsernameArtifactPrepareInput{
			Username:    "test_username.42",
			IncludeLink: true,
			LinkEntropy: entropy,
		},
	})
	if err != nil {
		t.Fatalf("ExecuteSignalUsernameArtifactPrepare: %v", err)
	}
	if got.Output.GetUsername() != "test_username.42" {
		t.Fatalf("username = %q", got.Output.GetUsername())
	}
	if got.Output.GetUsernameHashHex() != "9cdd889c3ae89a345c5ebfce990212485ec43974a67a26ee30bc4efb67049c7a" {
		t.Fatalf("username hash hex = %q", got.Output.GetUsernameHashHex())
	}
	if !bytes.Equal(got.Output.GetUsernameHash(), mustHex(t, "9cdd889c3ae89a345c5ebfce990212485ec43974a67a26ee30bc4efb67049c7a")) {
		t.Fatalf("username hash bytes = %x", got.Output.GetUsernameHash())
	}
	if got.Output.GetAlgorithm() != "signal-username-ristretto-v1" || got.Output.GetUpstreamTag() != "v0.96.4" {
		t.Fatalf("algorithm/upstream = %q/%q", got.Output.GetAlgorithm(), got.Output.GetUpstreamTag())
	}
	if got.Output.GetProofStatus() != "deferred" || !got.Output.GetProofRequiredForConfirm() {
		t.Fatalf("proof fields = %q/%v", got.Output.GetProofStatus(), got.Output.GetProofRequiredForConfirm())
	}
	if !bytes.Equal(got.Output.GetLinkEntropy(), entropy) || len(got.Output.GetEncryptedUsername()) == 0 || len(got.Output.GetLinkBuffer()) == 0 {
		t.Fatalf("link artifacts missing: entropy=%x encrypted=%d buffer=%d", got.Output.GetLinkEntropy(), len(got.Output.GetEncryptedUsername()), len(got.Output.GetLinkBuffer()))
	}
	decrypted, err := ExecuteSignalUsernameLinkDecrypt(context.Background(), sdk.TypedStepRequest[*contracts.UsernameLinkDecryptConfig, *contracts.UsernameLinkDecryptInput]{
		Config: &contracts.UsernameLinkDecryptConfig{},
		Input:  &contracts.UsernameLinkDecryptInput{LinkBuffer: got.Output.GetLinkBuffer()},
	})
	if err != nil {
		t.Fatalf("decrypt artifact link: %v", err)
	}
	if decrypted.Output.GetUsername() != "test_username.42" {
		t.Fatalf("decrypted username = %q", decrypted.Output.GetUsername())
	}
}

func TestExecuteSignalUsernameArtifactPrepareCandidates(t *testing.T) {
	got, err := ExecuteSignalUsernameArtifactPrepare(context.Background(), sdk.TypedStepRequest[*contracts.UsernameArtifactPrepareConfig, *contracts.UsernameArtifactPrepareInput]{
		Config: &contracts.UsernameArtifactPrepareConfig{},
		Input: &contracts.UsernameArtifactPrepareInput{
			CandidateNickname: "_SiGNA1",
			CandidateCount:    3,
		},
	})
	if err != nil {
		t.Fatalf("ExecuteSignalUsernameArtifactPrepare candidates: %v", err)
	}
	if got.Output.GetUsername() != "" || len(got.Output.GetUsernameHash()) != 0 || got.Output.GetUsernameHashHex() != "" {
		t.Fatalf("exact username fields should be empty for candidate-only output: %#v", got.Output)
	}
	if got, want := len(got.Output.GetCandidates()), 3; got != want {
		t.Fatalf("candidates = %d, want %d", got, want)
	}
	for _, candidate := range got.Output.GetCandidates() {
		if candidate.GetUsername() == "" || len(candidate.GetUsernameHash()) != 32 || len(candidate.GetUsernameHashHex()) != 64 {
			t.Fatalf("invalid candidate artifact: %#v", candidate)
		}
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
