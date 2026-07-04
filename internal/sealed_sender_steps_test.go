package internal

import (
	"bytes"
	"context"
	"math"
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

func TestSignalSenderSealFanoutSealsForMultipleRecipients(t *testing.T) {
	resetIdentityStoresForTest()
	ctx := context.Background()
	fixture := prepareSealedSenderFanoutFixture(t, ctx)

	cert, err := ExecuteSignalSenderCertificateIssue(ctx, sdk.TypedStepRequest[*contracts.SenderCertificateIssueConfig, *contracts.SenderCertificateIssueInput]{
		Config: &contracts.SenderCertificateIssueConfig{IdentityRef: "alice", TtlSeconds: 3600},
		Input:  &contracts.SenderCertificateIssueInput{},
	})
	if err != nil {
		t.Fatalf("issue sender certificate: %v", err)
	}
	groupID := []byte("group://incident-room/42")
	fanout, err := ExecuteSignalSenderSealFanout(ctx, sdk.TypedStepRequest[*contracts.SenderSealFanoutConfig, *contracts.SenderSealFanoutInput]{
		Config: &contracts.SenderSealFanoutConfig{IdentityRef: "alice", ContentHint: "resendable"},
		Input: &contracts.SenderSealFanoutInput{
			SenderCertificate: cert.Output.GetSenderCertificate(),
			GroupId:           groupID,
			Recipients: []*contracts.SenderFanoutRecipient{
				{
					RecipientRef:         "principal://bob",
					Envelope:             fixture.bobEnvelope,
					RecipientIdentityKey: fixture.bobBundle.GetIdentityKey(),
				},
				{
					RecipientRef:         "principal://carol",
					Envelope:             fixture.carolEnvelope,
					RecipientIdentityKey: fixture.carolBundle.GetIdentityKey(),
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("fanout seal: %v", err)
	}
	if fanout.Output.GetMessageCount() != 2 {
		t.Fatalf("message count = %d, want 2", fanout.Output.GetMessageCount())
	}
	if len(fanout.Output.GetMessages()) != 2 {
		t.Fatalf("messages len = %d, want 2", len(fanout.Output.GetMessages()))
	}
	if fanout.Output.GetSealedMessageTotalSize() == 0 {
		t.Fatal("sealed total size is zero")
	}
	if fanout.Output.GetMessages()[0].GetRecipientRef() != "principal://bob" {
		t.Fatalf("first recipient ref = %q", fanout.Output.GetMessages()[0].GetRecipientRef())
	}
	if fanout.Output.GetMessages()[1].GetRecipientRef() != "principal://carol" {
		t.Fatalf("second recipient ref = %q", fanout.Output.GetMessages()[1].GetRecipientRef())
	}

	for _, tc := range []struct {
		identityRef string
		principal   string
		message     *contracts.SenderSealFanoutMessage
		plaintext   []byte
	}{
		{"bob", "principal://bob", fanout.Output.GetMessages()[0], fixture.plaintext},
		{"carol", "principal://carol", fanout.Output.GetMessages()[1], fixture.plaintext},
	} {
		t.Run(tc.identityRef, func(t *testing.T) {
			if bytes.Contains(tc.message.GetSealedMessage().GetSealedMessage(), []byte("alice@example.test")) {
				t.Fatal("sealed transport bytes contain sender id")
			}
			unsealed, err := ExecuteSignalSenderUnseal(ctx, sdk.TypedStepRequest[*contracts.SenderUnsealConfig, *contracts.SenderUnsealInput]{
				Config: &contracts.SenderUnsealConfig{IdentityRef: tc.identityRef, RequiredPrincipal: tc.principal},
				Input: &contracts.SenderUnsealInput{
					Principal:          tc.principal,
					SealedMessage:      tc.message.GetSealedMessage(),
					TrustRootPublicKey: cert.Output.GetTrustRootPublicKey(),
				},
			})
			if err != nil {
				t.Fatalf("unseal: %v", err)
			}
			if unsealed.Output.GetDenied() {
				t.Fatalf("unseal denied: %s", unsealed.Output.GetError())
			}
			if !bytes.Equal(unsealed.Output.GetGroupId(), groupID) {
				t.Fatalf("group id = %q, want %q", unsealed.Output.GetGroupId(), groupID)
			}
			decrypted, err := ExecuteSignalDecrypt(ctx, sdk.TypedStepRequest[*contracts.SignalDecryptConfig, *contracts.SignalDecryptInput]{
				Config: &contracts.SignalDecryptConfig{IdentityRef: tc.identityRef, RequiredPrincipal: tc.principal},
				Input: &contracts.SignalDecryptInput{
					Principal: tc.principal,
					Envelope:  unsealed.Output.GetEnvelope(),
				},
			})
			if err != nil {
				t.Fatalf("decrypt: %v", err)
			}
			if !bytes.Equal(decrypted.Output.GetPlaintext(), tc.plaintext) {
				t.Fatalf("plaintext = %q, want %q", decrypted.Output.GetPlaintext(), tc.plaintext)
			}
		})
	}
}

func TestSignalSenderSealFanoutRejectsInvalidRecipientsWithoutPartialOutput(t *testing.T) {
	resetIdentityStoresForTest()
	ctx := context.Background()
	fixture := prepareSealedSenderFanoutFixture(t, ctx)
	cert, err := ExecuteSignalSenderCertificateIssue(ctx, sdk.TypedStepRequest[*contracts.SenderCertificateIssueConfig, *contracts.SenderCertificateIssueInput]{
		Config: &contracts.SenderCertificateIssueConfig{IdentityRef: "alice", TtlSeconds: 3600},
		Input:  &contracts.SenderCertificateIssueInput{},
	})
	if err != nil {
		t.Fatalf("issue sender certificate: %v", err)
	}
	validBob := &contracts.SenderFanoutRecipient{
		RecipientRef:         "principal://bob",
		Envelope:             fixture.bobEnvelope,
		RecipientIdentityKey: fixture.bobBundle.GetIdentityKey(),
	}
	validCarol := &contracts.SenderFanoutRecipient{
		RecipientRef:         "principal://carol",
		Envelope:             fixture.carolEnvelope,
		RecipientIdentityKey: fixture.carolBundle.GetIdentityKey(),
	}
	cases := []struct {
		name       string
		recipients []*contracts.SenderFanoutRecipient
	}{
		{
			name:       "single recipient",
			recipients: []*contracts.SenderFanoutRecipient{validBob},
		},
		{
			name: "duplicate recipient ref",
			recipients: []*contracts.SenderFanoutRecipient{
				validBob,
				{
					RecipientRef:         "principal://bob",
					Envelope:             fixture.carolEnvelope,
					RecipientIdentityKey: fixture.carolBundle.GetIdentityKey(),
				},
			},
		},
		{
			name: "missing envelope after valid first recipient",
			recipients: []*contracts.SenderFanoutRecipient{
				validBob,
				{
					RecipientRef:         "principal://carol",
					RecipientIdentityKey: fixture.carolBundle.GetIdentityKey(),
				},
			},
		},
		{
			name: "malformed key after valid first recipient",
			recipients: []*contracts.SenderFanoutRecipient{
				validBob,
				{
					RecipientRef:         "principal://carol",
					Envelope:             fixture.carolEnvelope,
					RecipientIdentityKey: "not-a-public-key",
				},
			},
		},
		{
			name: "valid control",
			recipients: []*contracts.SenderFanoutRecipient{
				validBob,
				validCarol,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := ExecuteSignalSenderSealFanout(ctx, sdk.TypedStepRequest[*contracts.SenderSealFanoutConfig, *contracts.SenderSealFanoutInput]{
				Config: &contracts.SenderSealFanoutConfig{IdentityRef: "alice"},
				Input: &contracts.SenderSealFanoutInput{
					SenderCertificate: cert.Output.GetSenderCertificate(),
					Recipients:        tc.recipients,
				},
			})
			if tc.name == "valid control" {
				if err != nil {
					t.Fatalf("valid fanout returned error: %v", err)
				}
				if result.Output.GetMessageCount() != 2 {
					t.Fatalf("valid message count = %d, want 2", result.Output.GetMessageCount())
				}
				return
			}
			if err == nil {
				t.Fatal("invalid fanout succeeded")
			}
			if result != nil && result.Output != nil && len(result.Output.GetMessages()) != 0 {
				t.Fatalf("invalid fanout returned partial messages: %+v", result.Output.GetMessages())
			}
		})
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

func TestAddUint32CheckedRejectsOverflow(t *testing.T) {
	got, err := addUint32Checked(math.MaxUint32-1, 1)
	if err != nil {
		t.Fatalf("add within limit: %v", err)
	}
	if got != math.MaxUint32 {
		t.Fatalf("add within limit = %d, want %d", got, uint32(math.MaxUint32))
	}
	if _, err := addUint32Checked(math.MaxUint32, 1); err == nil {
		t.Fatal("expected overflow error")
	}
}

type sealedSenderFanoutFixture struct {
	bobBundle     *contracts.PreKeyBundle
	carolBundle   *contracts.PreKeyBundle
	bobEnvelope   *contracts.SignalEnvelope
	carolEnvelope *contracts.SignalEnvelope
	plaintext     []byte
}

func prepareSealedSenderFanoutFixture(t *testing.T, ctx context.Context) sealedSenderFanoutFixture {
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
	registerIdentityForTest(t, "carol-store", &contracts.IdentityStoreConfig{
		IdentityRef:    "carol",
		LocalId:        "carol@example.test",
		DeviceId:       1,
		RegistrationId: 3003,
	})
	bobPrepared, err := ExecuteSignalSessionPrepare(ctx, sdk.TypedStepRequest[*contracts.SessionPrepareConfig, *contracts.SessionPrepareInput]{
		Config: &contracts.SessionPrepareConfig{IdentityRef: "bob"},
		Input:  &contracts.SessionPrepareInput{},
	})
	if err != nil {
		t.Fatalf("prepare bob: %v", err)
	}
	carolPrepared, err := ExecuteSignalSessionPrepare(ctx, sdk.TypedStepRequest[*contracts.SessionPrepareConfig, *contracts.SessionPrepareInput]{
		Config: &contracts.SessionPrepareConfig{IdentityRef: "carol"},
		Input:  &contracts.SessionPrepareInput{},
	})
	if err != nil {
		t.Fatalf("prepare carol: %v", err)
	}
	plaintext := []byte("sealed sender fanout workflow message")
	bobEncrypted, err := ExecuteSignalEncrypt(ctx, sdk.TypedStepRequest[*contracts.SignalEncryptConfig, *contracts.SignalEncryptInput]{
		Config: &contracts.SignalEncryptConfig{IdentityRef: "alice"},
		Input: &contracts.SignalEncryptInput{
			RemoteId:       "bob@example.test",
			RemoteDeviceId: 1,
			RemoteBundle:   bobPrepared.Output.GetBundle(),
			Plaintext:      plaintext,
		},
	})
	if err != nil {
		t.Fatalf("encrypt bob: %v", err)
	}
	carolEncrypted, err := ExecuteSignalEncrypt(ctx, sdk.TypedStepRequest[*contracts.SignalEncryptConfig, *contracts.SignalEncryptInput]{
		Config: &contracts.SignalEncryptConfig{IdentityRef: "alice"},
		Input: &contracts.SignalEncryptInput{
			RemoteId:       "carol@example.test",
			RemoteDeviceId: 1,
			RemoteBundle:   carolPrepared.Output.GetBundle(),
			Plaintext:      plaintext,
		},
	})
	if err != nil {
		t.Fatalf("encrypt carol: %v", err)
	}
	return sealedSenderFanoutFixture{
		bobBundle:     bobPrepared.Output.GetBundle(),
		carolBundle:   carolPrepared.Output.GetBundle(),
		bobEnvelope:   bobEncrypted.Output.GetEnvelope(),
		carolEnvelope: carolEncrypted.Output.GetEnvelope(),
		plaintext:     plaintext,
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
