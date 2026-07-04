package internal

import (
	"bytes"
	"context"
	"testing"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

func TestSignalSenderSealUnsealHidesSenderUntilRecipientOpens(t *testing.T) {
	resetIdentityStoresForTest()
	ctx := context.Background()
	fixture := prepareSealedSenderFixture(t, ctx)

	cert, err := ExecuteSignalSenderCertificateIssue(ctx, sdk.TypedStepRequest[*contracts.SenderCertificateIssueConfig, *contracts.SenderCertificateIssueInput]{
		Config: &contracts.SenderCertificateIssueConfig{IdentityRef: "alice", TtlSeconds: 3600},
		Input:  &contracts.SenderCertificateIssueInput{},
	})
	if err != nil {
		t.Fatalf("issue sender certificate: %v", err)
	}
	if len(cert.Output.GetTrustRootPublicKey()) == 0 {
		t.Fatal("issue returned empty trust root")
	}
	if cert.Output.GetSenderId() != "alice@example.test" {
		t.Fatalf("certificate sender id = %q", cert.Output.GetSenderId())
	}

	sealed, err := ExecuteSignalSenderSeal(ctx, sdk.TypedStepRequest[*contracts.SenderSealConfig, *contracts.SenderSealInput]{
		Config: &contracts.SenderSealConfig{IdentityRef: "alice", ContentHint: "resendable"},
		Input: &contracts.SenderSealInput{
			Envelope:             fixture.envelope,
			SenderCertificate:    cert.Output.GetSenderCertificate(),
			RecipientIdentityKey: fixture.bobBundle.GetIdentityKey(),
		},
	})
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if sealed.Output.GetSealedMessage().GetRecipientId() != "bob@example.test" {
		t.Fatalf("sealed recipient = %q", sealed.Output.GetSealedMessage().GetRecipientId())
	}
	if bytes.Contains(sealed.Output.GetSealedMessage().GetSealedMessage(), []byte("alice@example.test")) {
		t.Fatal("sealed transport bytes contain sender id")
	}

	unsealed, err := ExecuteSignalSenderUnseal(ctx, sdk.TypedStepRequest[*contracts.SenderUnsealConfig, *contracts.SenderUnsealInput]{
		Config: &contracts.SenderUnsealConfig{IdentityRef: "bob", RequiredPrincipal: "principal://bob"},
		Input: &contracts.SenderUnsealInput{
			Principal:          "principal://bob",
			SealedMessage:      sealed.Output.GetSealedMessage(),
			TrustRootPublicKey: cert.Output.GetTrustRootPublicKey(),
		},
	})
	if err != nil {
		t.Fatalf("unseal: %v", err)
	}
	if unsealed.Output.GetDenied() {
		t.Fatalf("unseal denied: %s", unsealed.Output.GetError())
	}
	if unsealed.Output.GetSenderId() != "alice@example.test" {
		t.Fatalf("unsealed sender id = %q", unsealed.Output.GetSenderId())
	}
	if unsealed.Output.GetEnvelope().GetSenderId() != "alice@example.test" {
		t.Fatalf("restored envelope sender = %q", unsealed.Output.GetEnvelope().GetSenderId())
	}

	decrypted, err := ExecuteSignalDecrypt(ctx, sdk.TypedStepRequest[*contracts.SignalDecryptConfig, *contracts.SignalDecryptInput]{
		Config: &contracts.SignalDecryptConfig{IdentityRef: "bob", RequiredPrincipal: "principal://bob"},
		Input: &contracts.SignalDecryptInput{
			Principal: "principal://bob",
			Envelope:  unsealed.Output.GetEnvelope(),
		},
	})
	if err != nil {
		t.Fatalf("decrypt unsealed envelope: %v", err)
	}
	if !bytes.Equal(decrypted.Output.GetPlaintext(), fixture.plaintext) {
		t.Fatalf("plaintext = %q, want %q", decrypted.Output.GetPlaintext(), fixture.plaintext)
	}
}

func TestSignalSenderUnsealRejectsPrincipalTamperWrongRecipientAndWrongTrustRoot(t *testing.T) {
	resetIdentityStoresForTest()
	ctx := context.Background()
	fixture := prepareSealedSenderFixture(t, ctx)
	registerIdentityForTest(t, "mallory-store", &contracts.IdentityStoreConfig{
		IdentityRef:    "mallory",
		LocalId:        "mallory@example.test",
		DeviceId:       1,
		RegistrationId: 3003,
	})

	cert, err := ExecuteSignalSenderCertificateIssue(ctx, sdk.TypedStepRequest[*contracts.SenderCertificateIssueConfig, *contracts.SenderCertificateIssueInput]{
		Config: &contracts.SenderCertificateIssueConfig{IdentityRef: "alice", TtlSeconds: 3600},
		Input:  &contracts.SenderCertificateIssueInput{},
	})
	if err != nil {
		t.Fatalf("issue sender certificate: %v", err)
	}
	sealed, err := ExecuteSignalSenderSeal(ctx, sdk.TypedStepRequest[*contracts.SenderSealConfig, *contracts.SenderSealInput]{
		Config: &contracts.SenderSealConfig{IdentityRef: "alice"},
		Input: &contracts.SenderSealInput{
			Envelope:             fixture.envelope,
			SenderCertificate:    cert.Output.GetSenderCertificate(),
			RecipientIdentityKey: fixture.bobBundle.GetIdentityKey(),
		},
	})
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	denied, err := ExecuteSignalSenderUnseal(ctx, sdk.TypedStepRequest[*contracts.SenderUnsealConfig, *contracts.SenderUnsealInput]{
		Config: &contracts.SenderUnsealConfig{IdentityRef: "bob", RequiredPrincipal: "principal://bob"},
		Input: &contracts.SenderUnsealInput{
			Principal:          "principal://mallory",
			SealedMessage:      sealed.Output.GetSealedMessage(),
			TrustRootPublicKey: cert.Output.GetTrustRootPublicKey(),
		},
	})
	if err != nil {
		t.Fatalf("principal denial returned error: %v", err)
	}
	if !denied.Output.GetDenied() || denied.Output.GetEnvelope() != nil {
		t.Fatalf("principal denial leaked envelope: %+v", denied.Output)
	}

	tampered := cloneSealedSenderMessage(sealed.Output.GetSealedMessage())
	tampered.SealedMessage[len(tampered.GetSealedMessage())-1] ^= 0x01
	if _, err := ExecuteSignalSenderUnseal(ctx, sdk.TypedStepRequest[*contracts.SenderUnsealConfig, *contracts.SenderUnsealInput]{
		Config: &contracts.SenderUnsealConfig{IdentityRef: "bob"},
		Input: &contracts.SenderUnsealInput{
			SealedMessage:      tampered,
			TrustRootPublicKey: cert.Output.GetTrustRootPublicKey(),
		},
	}); err == nil {
		t.Fatal("tampered sealed message unsealed successfully")
	}

	if _, err := ExecuteSignalSenderUnseal(ctx, sdk.TypedStepRequest[*contracts.SenderUnsealConfig, *contracts.SenderUnsealInput]{
		Config: &contracts.SenderUnsealConfig{IdentityRef: "mallory"},
		Input: &contracts.SenderUnsealInput{
			SealedMessage:      sealed.Output.GetSealedMessage(),
			TrustRootPublicKey: cert.Output.GetTrustRootPublicKey(),
		},
	}); err == nil {
		t.Fatal("wrong recipient unsealed successfully")
	}

	wrongRouting := cloneSealedSenderMessage(sealed.Output.GetSealedMessage())
	wrongRouting.RecipientId = "mallory@example.test"
	if _, err := ExecuteSignalSenderUnseal(ctx, sdk.TypedStepRequest[*contracts.SenderUnsealConfig, *contracts.SenderUnsealInput]{
		Config: &contracts.SenderUnsealConfig{IdentityRef: "bob"},
		Input: &contracts.SenderUnsealInput{
			SealedMessage:      wrongRouting,
			TrustRootPublicKey: cert.Output.GetTrustRootPublicKey(),
		},
	}); err == nil {
		t.Fatal("tampered recipient routing unsealed successfully")
	}

	wrongRoot, err := ExecuteSignalSenderCertificateIssue(ctx, sdk.TypedStepRequest[*contracts.SenderCertificateIssueConfig, *contracts.SenderCertificateIssueInput]{
		Config: &contracts.SenderCertificateIssueConfig{IdentityRef: "alice", TtlSeconds: 3600},
		Input:  &contracts.SenderCertificateIssueInput{},
	})
	if err != nil {
		t.Fatalf("issue wrong root: %v", err)
	}
	if _, err := ExecuteSignalSenderUnseal(ctx, sdk.TypedStepRequest[*contracts.SenderUnsealConfig, *contracts.SenderUnsealInput]{
		Config: &contracts.SenderUnsealConfig{IdentityRef: "bob"},
		Input: &contracts.SenderUnsealInput{
			SealedMessage:      sealed.Output.GetSealedMessage(),
			TrustRootPublicKey: wrongRoot.Output.GetTrustRootPublicKey(),
		},
	}); err == nil {
		t.Fatal("wrong trust root validated successfully")
	}
}

type sealedSenderFixture struct {
	bobBundle *contracts.PreKeyBundle
	envelope  *contracts.SignalEnvelope
	plaintext []byte
}

func prepareSealedSenderFixture(t *testing.T, ctx context.Context) sealedSenderFixture {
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

	prepared, err := ExecuteSignalSessionPrepare(ctx, sdk.TypedStepRequest[*contracts.SessionPrepareConfig, *contracts.SessionPrepareInput]{
		Config: &contracts.SessionPrepareConfig{IdentityRef: "bob"},
		Input:  &contracts.SessionPrepareInput{},
	})
	if err != nil {
		t.Fatalf("prepare bob: %v", err)
	}
	plaintext := []byte("sealed sender workflow message")
	encrypted, err := ExecuteSignalEncrypt(ctx, sdk.TypedStepRequest[*contracts.SignalEncryptConfig, *contracts.SignalEncryptInput]{
		Config: &contracts.SignalEncryptConfig{IdentityRef: "alice"},
		Input: &contracts.SignalEncryptInput{
			RemoteId:       "bob@example.test",
			RemoteDeviceId: 1,
			RemoteBundle:   prepared.Output.GetBundle(),
			Plaintext:      plaintext,
		},
	})
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	return sealedSenderFixture{
		bobBundle: prepared.Output.GetBundle(),
		envelope:  encrypted.Output.GetEnvelope(),
		plaintext: plaintext,
	}
}

func cloneSealedSenderMessage(in *contracts.SealedSenderMessage) *contracts.SealedSenderMessage {
	if in == nil {
		return nil
	}
	return &contracts.SealedSenderMessage{
		RecipientId:       in.GetRecipientId(),
		RecipientDeviceId: in.GetRecipientDeviceId(),
		Version:           in.GetVersion(),
		ContentHint:       in.GetContentHint(),
		SealedMessage:     bytes.Clone(in.GetSealedMessage()),
	}
}
