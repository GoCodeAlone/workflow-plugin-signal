package internal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
	_ "modernc.org/sqlite"
)

func TestEnvelopeStoreQueuesCiphertextAndDecryptRequiresCustodyAndAuthz(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	store, err := newEnvelopeStoreModule("envelopes", &contracts.EnvelopeStoreConfig{
		StoreRef:       "envelopes",
		Backend:        "memory",
		RetentionLimit: 16,
	})
	if err != nil {
		t.Fatalf("newEnvelopeStoreModule: %v", err)
	}
	if err := store.Init(); err != nil {
		t.Fatalf("store init: %v", err)
	}

	plaintext := []byte("private workflow message")
	envelope := &contracts.SignalEnvelope{
		SenderId:          "alice@example.test",
		SenderDeviceId:    1,
		RecipientId:       "bob@example.test",
		RecipientDeviceId: 1,
		MessageType:       "signal",
		Ciphertext:        []byte("ciphertext-only"),
	}
	enqueued, err := ExecuteSignalOutboxEnqueue(context.Background(), sdk.TypedStepRequest[*contracts.OutboxEnqueueConfig, *contracts.OutboxEnqueueInput]{
		Config: &contracts.OutboxEnqueueConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxEnqueueInput{
			Envelope:       envelope,
			MessageRef:     "message://fixture/1",
			SenderRef:      "principal://alice",
			RecipientRef:   "principal://bob",
			CustodyRef:     "custody://alice/device-1",
			AuthzRef:       "authz://send/1",
			IdempotencyKey: "send-1",
		},
	})
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	if enqueued.Output.GetEnvelopeRef() == "" || enqueued.Output.GetStatus() != "queued" {
		t.Fatalf("enqueue output = %+v", enqueued.Output)
	}

	claim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: enqueued.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox",
			LeaseId:     "lease-1",
		},
	})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if !bytes.Equal(claim.Output.GetEnvelope().GetCiphertext(), []byte("ciphertext-only")) {
		t.Fatalf("claim envelope = %+v", claim.Output.GetEnvelope())
	}
	if claim.Output.GetLeaseRef() == "" || !bytes.Contains([]byte(claim.Output.GetLeaseRef()), []byte("lease-1")) {
		t.Fatalf("claim lease ref = %q, want lease id", claim.Output.GetLeaseRef())
	}
	if _, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: enqueued.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox/second",
			LeaseId:     "lease-2",
		},
	}); err == nil {
		t.Fatal("second claim of already claimed envelope succeeded")
	}

	received, err := ExecuteSignalInboxReceive(context.Background(), sdk.TypedStepRequest[*contracts.InboxReceiveConfig, *contracts.InboxReceiveInput]{
		Config: &contracts.InboxReceiveConfig{StoreRef: "envelopes"},
		Input: &contracts.InboxReceiveInput{
			Envelope:       claim.Output.GetEnvelope(),
			EnvelopeRef:    claim.Output.GetEnvelopeRef(),
			RecipientRef:   "principal://bob",
			IdempotencyKey: "receive-1",
		},
	})
	if err != nil {
		t.Fatalf("receive: %v", err)
	}
	if received.Output.GetStatus() != "received" {
		t.Fatalf("receive output = %+v", received.Output)
	}

	if _, err := ExecuteSignalInboxDecrypt(context.Background(), sdk.TypedStepRequest[*contracts.InboxDecryptConfig, *contracts.InboxDecryptInput]{
		Config: &contracts.InboxDecryptConfig{StoreRef: "envelopes", IdentityRef: "bob"},
		Input: &contracts.InboxDecryptInput{
			EnvelopeRef: received.Output.GetEnvelopeRef(),
			Principal:   "principal://bob",
		},
	}); err == nil {
		t.Fatal("decrypt without custody/authz context succeeded")
	}

	raw, err := envelopeStoreSnapshot("envelopes")
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if bytes.Contains(raw, plaintext) || bytes.Contains(raw, []byte("private workflow message")) {
		t.Fatalf("envelope store snapshot exposed plaintext: %s", raw)
	}
}

func TestEnvelopeStoreRejectsAmbiguousEnvelopeAndClaimRefs(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	store, err := newEnvelopeStoreModule("envelopes", &contracts.EnvelopeStoreConfig{StoreRef: "envelopes", Backend: "memory"})
	if err != nil {
		t.Fatalf("newEnvelopeStoreModule: %v", err)
	}
	if err := store.Init(); err != nil {
		t.Fatalf("store init: %v", err)
	}
	envelope := &contracts.SignalEnvelope{
		SenderId:          "alice@example.test",
		SenderDeviceId:    1,
		RecipientId:       "bob@example.test",
		RecipientDeviceId: 1,
		MessageType:       "signal",
		Ciphertext:        []byte("ciphertext-only"),
	}
	if _, err := ExecuteSignalOutboxEnqueue(context.Background(), sdk.TypedStepRequest[*contracts.OutboxEnqueueConfig, *contracts.OutboxEnqueueInput]{
		Config: &contracts.OutboxEnqueueConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxEnqueueInput{
			Envelope:     envelope,
			SenderRef:    "principal://alice",
			RecipientRef: "principal://bob",
			CustodyRef:   "custody://alice/device-1",
			AuthzRef:     "authz://send/1",
		},
	}); err == nil {
		t.Fatal("enqueue without idempotency_key or message_ref succeeded")
	}
	enqueued, err := ExecuteSignalOutboxEnqueue(context.Background(), sdk.TypedStepRequest[*contracts.OutboxEnqueueConfig, *contracts.OutboxEnqueueInput]{
		Config: &contracts.OutboxEnqueueConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxEnqueueInput{
			Envelope:       envelope,
			SenderRef:      "principal://alice",
			RecipientRef:   "principal://bob",
			CustodyRef:     "custody://alice/device-1",
			AuthzRef:       "authz://send/1",
			IdempotencyKey: "send-1",
		},
	})
	if err != nil {
		t.Fatalf("enqueue with stable refs: %v", err)
	}
	if _, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input:  &contracts.OutboxClaimInput{EnvelopeRef: enqueued.Output.GetEnvelopeRef()},
	}); err == nil {
		t.Fatal("claim without claimant_ref succeeded")
	}
}

func TestEnvelopeStoreOutboxAckAndReleaseLifecycle(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	store, err := newEnvelopeStoreModule("envelopes", &contracts.EnvelopeStoreConfig{StoreRef: "envelopes", Backend: "memory"})
	if err != nil {
		t.Fatalf("newEnvelopeStoreModule: %v", err)
	}
	if err := store.Init(); err != nil {
		t.Fatalf("store init: %v", err)
	}
	enqueued := enqueueEnvelopeForLifecycleTest(t, "envelopes", "send-release-1", "ciphertext-release")
	claim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: enqueued.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox",
			LeaseId:     "lease-release-1",
		},
	})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if _, err := ExecuteSignalOutboxRelease(context.Background(), sdk.TypedStepRequest[*contracts.OutboxReleaseConfig, *contracts.OutboxReleaseInput]{
		Config: &contracts.OutboxReleaseConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxReleaseInput{
			EnvelopeRef:     claim.Output.GetEnvelopeRef(),
			LeaseRef:        "lease://wrong",
			ReleasedByRef:   "worker://signal/outbox",
			LastErrorRef:    "error://temporary/1",
			RequestedAtUnix: 100,
		},
	}); err == nil {
		t.Fatal("release with mismatched lease succeeded")
	}
	released, err := ExecuteSignalOutboxRelease(context.Background(), sdk.TypedStepRequest[*contracts.OutboxReleaseConfig, *contracts.OutboxReleaseInput]{
		Config: &contracts.OutboxReleaseConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxReleaseInput{
			EnvelopeRef:     claim.Output.GetEnvelopeRef(),
			LeaseRef:        claim.Output.GetLeaseRef(),
			ReleasedByRef:   "worker://signal/outbox",
			LastErrorRef:    "error://temporary/1",
			RequestedAtUnix: 100,
		},
	})
	if err != nil {
		t.Fatalf("release: %v", err)
	}
	if released.Output.GetStatus() != "queued" {
		t.Fatalf("release status = %q, want queued", released.Output.GetStatus())
	}
	if released.Output.GetMetadata().GetAttemptCount() != 1 || released.Output.GetMetadata().GetLastErrorRef() != "error://temporary/1" {
		t.Fatalf("release metadata = %+v", released.Output.GetMetadata())
	}
	reclaimed, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: enqueued.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox/retry",
			LeaseId:     "lease-release-2",
		},
	})
	if err != nil {
		t.Fatalf("reclaim after release: %v", err)
	}
	if reclaimed.Output.GetMetadata().GetAttemptCount() != 1 || reclaimed.Output.GetMetadata().GetLeaseRef() == "" {
		t.Fatalf("reclaim metadata = %+v", reclaimed.Output.GetMetadata())
	}
	acked, err := ExecuteSignalOutboxAck(context.Background(), sdk.TypedStepRequest[*contracts.OutboxAckConfig, *contracts.OutboxAckInput]{
		Config: &contracts.OutboxAckConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxAckInput{
			EnvelopeRef:     reclaimed.Output.GetEnvelopeRef(),
			LeaseRef:        reclaimed.Output.GetLeaseRef(),
			AckedByRef:      "worker://signal/outbox/retry",
			RequestedAtUnix: 200,
		},
	})
	if err != nil {
		t.Fatalf("ack: %v", err)
	}
	if acked.Output.GetStatus() != "acked" || acked.Output.GetMetadata().GetAckedAtUnix() != 200 {
		t.Fatalf("ack output = %+v", acked.Output)
	}
	if _, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: enqueued.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox/after-ack",
			LeaseId:     "lease-after-ack",
		},
	}); err == nil {
		t.Fatal("claim after ack succeeded")
	}
	if _, err := ExecuteSignalOutboxAck(context.Background(), sdk.TypedStepRequest[*contracts.OutboxAckConfig, *contracts.OutboxAckInput]{
		Config: &contracts.OutboxAckConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxAckInput{
			EnvelopeRef: enqueued.Output.GetEnvelopeRef(),
			LeaseRef:    reclaimed.Output.GetLeaseRef(),
			AckedByRef:  "worker://signal/outbox/retry",
		},
	}); err == nil {
		t.Fatal("duplicate ack succeeded")
	}
}

func TestEnvelopeStatusQueriesLifecycleWithoutSensitiveRefs(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	store, err := newEnvelopeStoreModule("envelopes", &contracts.EnvelopeStoreConfig{StoreRef: "envelopes", Backend: "memory"})
	if err != nil {
		t.Fatalf("newEnvelopeStoreModule: %v", err)
	}
	if err := store.Init(); err != nil {
		t.Fatalf("store init: %v", err)
	}

	queued := enqueueEnvelopeForLifecycleTest(t, "envelopes", "status-queued", "status-ciphertext-queued")
	claimed := enqueueEnvelopeForLifecycleTest(t, "envelopes", "status-claimed", "status-ciphertext-claimed")
	claim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: claimed.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox",
			LeaseId:     "status-lease",
		},
	})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	releasedRecord := enqueueEnvelopeForLifecycleTest(t, "envelopes", "status-released", "status-ciphertext-released")
	releasedClaim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: releasedRecord.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox",
			LeaseId:     "status-release-lease",
		},
	})
	if err != nil {
		t.Fatalf("claim released fixture: %v", err)
	}
	released, err := ExecuteSignalOutboxRelease(context.Background(), sdk.TypedStepRequest[*contracts.OutboxReleaseConfig, *contracts.OutboxReleaseInput]{
		Config: &contracts.OutboxReleaseConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxReleaseInput{
			EnvelopeRef:     releasedClaim.Output.GetEnvelopeRef(),
			LeaseRef:        releasedClaim.Output.GetLeaseRef(),
			ReleasedByRef:   "worker://signal/outbox",
			LastErrorRef:    "temporary raw failure text with credentials",
			RequestedAtUnix: 300,
		},
	})
	if err != nil {
		t.Fatalf("release fixture: %v", err)
	}
	ackedRecord := enqueueEnvelopeForLifecycleTest(t, "envelopes", "status-acked", "status-ciphertext-acked")
	ackedClaim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: ackedRecord.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox",
			LeaseId:     "status-ack-lease",
		},
	})
	if err != nil {
		t.Fatalf("claim ack fixture: %v", err)
	}
	acked, err := ExecuteSignalOutboxAck(context.Background(), sdk.TypedStepRequest[*contracts.OutboxAckConfig, *contracts.OutboxAckInput]{
		Config: &contracts.OutboxAckConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxAckInput{
			EnvelopeRef:     ackedClaim.Output.GetEnvelopeRef(),
			LeaseRef:        ackedClaim.Output.GetLeaseRef(),
			AckedByRef:      "worker://signal/outbox",
			RequestedAtUnix: 400,
		},
	})
	if err != nil {
		t.Fatalf("ack fixture: %v", err)
	}
	received, err := ExecuteSignalInboxReceive(context.Background(), sdk.TypedStepRequest[*contracts.InboxReceiveConfig, *contracts.InboxReceiveInput]{
		Config: &contracts.InboxReceiveConfig{StoreRef: "envelopes"},
		Input: &contracts.InboxReceiveInput{
			EnvelopeRef:  "signal-envelope://inbox/status-received",
			RecipientRef: "principal://recipient",
			Envelope: &contracts.SignalEnvelope{
				SenderId:          "sender@example.test",
				SenderDeviceId:    1,
				RecipientId:       "recipient@example.test",
				RecipientDeviceId: 1,
				MessageType:       "signal",
				Ciphertext:        []byte("status-ciphertext-inbox"),
			},
			RequestedAtUnix: 500,
		},
	})
	if err != nil {
		t.Fatalf("receive fixture: %v", err)
	}

	all, err := ExecuteSignalEnvelopeStatus(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopeStatusConfig, *contracts.EnvelopeStatusInput]{
		Config: &contracts.EnvelopeStatusConfig{StoreRef: "envelopes"},
		Input:  &contracts.EnvelopeStatusInput{Limit: 3},
	})
	if err != nil {
		t.Fatalf("status all: %v", err)
	}
	if all.Output.GetCount() != 3 || !all.Output.GetTruncated() {
		t.Fatalf("status all count=%d truncated=%v", all.Output.GetCount(), all.Output.GetTruncated())
	}
	assertStatusOutputDoesNotContain(t, all.Output, "status-ciphertext", "custody://sender/device-1", "authz://send/1", claim.Output.GetLeaseRef(), "temporary raw failure text")

	cases := map[string]struct {
		input       *contracts.EnvelopeStatusInput
		wantRef     string
		wantStatus  string
		wantQueue   string
		wantAttempt uint32
	}{
		"queued by status": {
			input:      &contracts.EnvelopeStatusInput{Status: "queued", EnvelopeRef: queued.Output.GetEnvelopeRef()},
			wantRef:    queued.Output.GetEnvelopeRef(),
			wantStatus: "queued",
			wantQueue:  "outbox",
		},
		"claimed by sender recipient": {
			input:      &contracts.EnvelopeStatusInput{Queue: "outbox", Status: "claimed", SenderRef: "principal://sender", RecipientRef: "principal://recipient"},
			wantRef:    claimed.Output.GetEnvelopeRef(),
			wantStatus: "claimed",
			wantQueue:  "outbox",
		},
		"released by message": {
			input:       &contracts.EnvelopeStatusInput{MessageRef: "message://status-released"},
			wantRef:     released.Output.GetEnvelopeRef(),
			wantStatus:  "queued",
			wantQueue:   "outbox",
			wantAttempt: 1,
		},
		"acked by envelope": {
			input:      &contracts.EnvelopeStatusInput{EnvelopeRef: acked.Output.GetEnvelopeRef()},
			wantRef:    acked.Output.GetEnvelopeRef(),
			wantStatus: "acked",
			wantQueue:  "outbox",
		},
		"received inbox": {
			input:      &contracts.EnvelopeStatusInput{Queue: "inbox", Status: "received", RecipientRef: "principal://recipient"},
			wantRef:    received.Output.GetEnvelopeRef(),
			wantStatus: "received",
			wantQueue:  "inbox",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := ExecuteSignalEnvelopeStatus(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopeStatusConfig, *contracts.EnvelopeStatusInput]{
				Config: &contracts.EnvelopeStatusConfig{StoreRef: "envelopes"},
				Input:  tc.input,
			})
			if err != nil {
				t.Fatalf("status: %v", err)
			}
			if out.Output.GetCount() != 1 {
				t.Fatalf("count = %d, want 1: %+v", out.Output.GetCount(), out.Output.GetItems())
			}
			item := out.Output.GetItems()[0]
			if item.GetEnvelopeRef() != tc.wantRef || item.GetStatus() != tc.wantStatus || item.GetQueue() != tc.wantQueue {
				t.Fatalf("item = %+v", item)
			}
			if item.GetAttemptCount() != tc.wantAttempt {
				t.Fatalf("attempt count = %d, want %d", item.GetAttemptCount(), tc.wantAttempt)
			}
			assertStatusOutputDoesNotContain(t, out.Output, "status-ciphertext", "custody://sender/device-1", "authz://send/1", claim.Output.GetLeaseRef())
		})
	}

	errorStatus, err := ExecuteSignalEnvelopeStatus(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopeStatusConfig, *contracts.EnvelopeStatusInput]{
		Config: &contracts.EnvelopeStatusConfig{StoreRef: "envelopes"},
		Input:  &contracts.EnvelopeStatusInput{EnvelopeRef: released.Output.GetEnvelopeRef()},
	})
	if err != nil {
		t.Fatalf("status released: %v", err)
	}
	item := errorStatus.Output.GetItems()[0]
	if item.GetLastErrorRef() != "" || !item.GetLastErrorRedacted() || item.GetLastErrorRefSha256() != sha256Hex("temporary raw failure text with credentials") {
		t.Fatalf("unsafe error metadata = %+v", item)
	}
}

func TestEnvelopeStoreReleaseRejectsMaxAttempts(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	store, err := newEnvelopeStoreModule("envelopes", &contracts.EnvelopeStoreConfig{StoreRef: "envelopes", Backend: "memory"})
	if err != nil {
		t.Fatalf("newEnvelopeStoreModule: %v", err)
	}
	if err := store.Init(); err != nil {
		t.Fatalf("store init: %v", err)
	}
	enqueued := enqueueEnvelopeForLifecycleTest(t, "envelopes", "send-max-1", "ciphertext-max")
	claim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: enqueued.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox",
			LeaseId:     "lease-max-1",
		},
	})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if _, err := ExecuteSignalOutboxRelease(context.Background(), sdk.TypedStepRequest[*contracts.OutboxReleaseConfig, *contracts.OutboxReleaseInput]{
		Config: &contracts.OutboxReleaseConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxReleaseInput{
			EnvelopeRef:   claim.Output.GetEnvelopeRef(),
			LeaseRef:      claim.Output.GetLeaseRef(),
			ReleasedByRef: "worker://signal/outbox",
			LastErrorRef:  "error://temporary/1",
			MaxAttempts:   1,
		},
	}); err == nil {
		t.Fatal("release at max attempts succeeded")
	}
	if _, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: enqueued.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox/retry",
			LeaseId:     "lease-max-2",
		},
	}); err == nil {
		t.Fatal("new claim after max-attempt release denial succeeded")
	}
	acked, err := ExecuteSignalOutboxAck(context.Background(), sdk.TypedStepRequest[*contracts.OutboxAckConfig, *contracts.OutboxAckInput]{
		Config: &contracts.OutboxAckConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxAckInput{
			EnvelopeRef: claim.Output.GetEnvelopeRef(),
			LeaseRef:    claim.Output.GetLeaseRef(),
			AckedByRef:  "worker://signal/outbox",
		},
	})
	if err != nil {
		t.Fatalf("ack after max-attempt release denial: %v", err)
	}
	if acked.Output.GetStatus() != "acked" {
		t.Fatalf("ack status = %q", acked.Output.GetStatus())
	}
}

func TestEnvelopeStoreDeadLettersOutboxAndReleaseOptIn(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	store, err := newEnvelopeStoreModule("envelopes", &contracts.EnvelopeStoreConfig{StoreRef: "envelopes", Backend: "memory"})
	if err != nil {
		t.Fatalf("newEnvelopeStoreModule: %v", err)
	}
	if err := store.Init(); err != nil {
		t.Fatalf("store init: %v", err)
	}
	enqueued := enqueueEnvelopeForLifecycleTest(t, "envelopes", "dead-letter-explicit", "dead-letter-ciphertext")
	claim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: enqueued.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox",
			LeaseId:     "dead-letter-lease",
		},
	})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if _, err := ExecuteSignalOutboxDeadLetter(context.Background(), sdk.TypedStepRequest[*contracts.OutboxDeadLetterConfig, *contracts.OutboxDeadLetterInput]{
		Config: &contracts.OutboxDeadLetterConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxDeadLetterInput{
			EnvelopeRef:       claim.Output.GetEnvelopeRef(),
			LeaseRef:          "lease://wrong",
			DeadLetteredByRef: "worker://signal/outbox",
			ReasonRef:         "reason://invalid-route",
		},
	}); err == nil {
		t.Fatal("dead-letter with mismatched lease succeeded")
	}
	dead, err := ExecuteSignalOutboxDeadLetter(context.Background(), sdk.TypedStepRequest[*contracts.OutboxDeadLetterConfig, *contracts.OutboxDeadLetterInput]{
		Config: &contracts.OutboxDeadLetterConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxDeadLetterInput{
			EnvelopeRef:       claim.Output.GetEnvelopeRef(),
			LeaseRef:          claim.Output.GetLeaseRef(),
			DeadLetteredByRef: "worker://signal/outbox",
			ReasonRef:         "reason://invalid-route",
			RequestedAtUnix:   600,
		},
	})
	if err != nil {
		t.Fatalf("dead-letter: %v", err)
	}
	if dead.Output.GetStatus() != "dead_lettered" || dead.Output.GetMetadata().GetDeadLetteredAtUnix() != 600 {
		t.Fatalf("dead-letter output = %+v", dead.Output)
	}
	status, err := ExecuteSignalEnvelopeStatus(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopeStatusConfig, *contracts.EnvelopeStatusInput]{
		Config: &contracts.EnvelopeStatusConfig{StoreRef: "envelopes"},
		Input:  &contracts.EnvelopeStatusInput{EnvelopeRef: dead.Output.GetEnvelopeRef()},
	})
	if err != nil {
		t.Fatalf("status dead-letter: %v", err)
	}
	item := status.Output.GetItems()[0]
	if item.GetReasonRef() != "reason://invalid-route" || item.GetReasonRedacted() || item.GetReasonRefSha256() != "" {
		t.Fatalf("safe reason metadata = %+v", item)
	}
	for name, fn := range map[string]func() error{
		"claim": func() error {
			_, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
				Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
				Input: &contracts.OutboxClaimInput{
					EnvelopeRef: dead.Output.GetEnvelopeRef(),
					ClaimantRef: "worker://signal/outbox/retry",
					LeaseId:     "dead-letter-claim",
				},
			})
			return err
		},
		"ack": func() error {
			_, err := ExecuteSignalOutboxAck(context.Background(), sdk.TypedStepRequest[*contracts.OutboxAckConfig, *contracts.OutboxAckInput]{
				Config: &contracts.OutboxAckConfig{StoreRef: "envelopes"},
				Input: &contracts.OutboxAckInput{
					EnvelopeRef: dead.Output.GetEnvelopeRef(),
					LeaseRef:    claim.Output.GetLeaseRef(),
					AckedByRef:  "worker://signal/outbox",
				},
			})
			return err
		},
		"release": func() error {
			_, err := ExecuteSignalOutboxRelease(context.Background(), sdk.TypedStepRequest[*contracts.OutboxReleaseConfig, *contracts.OutboxReleaseInput]{
				Config: &contracts.OutboxReleaseConfig{StoreRef: "envelopes"},
				Input: &contracts.OutboxReleaseInput{
					EnvelopeRef:   dead.Output.GetEnvelopeRef(),
					LeaseRef:      claim.Output.GetLeaseRef(),
					ReleasedByRef: "worker://signal/outbox",
				},
			})
			return err
		},
		"handoff": func() error {
			_, err := ExecuteSignalOutboxHandoff(context.Background(), sdk.TypedStepRequest[*contracts.OutboxHandoffConfig, *contracts.OutboxHandoffInput]{
				Config: &contracts.OutboxHandoffConfig{StoreRef: "envelopes"},
				Input: &contracts.OutboxHandoffInput{
					EnvelopeRef:  dead.Output.GetEnvelopeRef(),
					ClaimantRef:  "worker://signal/outbox/handoff",
					TransportRef: "transport://signal/local",
					SubjectRef:   "subject://recipient",
				},
			})
			return err
		},
	} {
		t.Run("dead-letter rejects "+name, func(t *testing.T) {
			if err := fn(); err == nil {
				t.Fatalf("%s after dead-letter succeeded", name)
			}
		})
	}

	maxDefault := enqueueEnvelopeForLifecycleTest(t, "envelopes", "dead-letter-default-max", "dead-letter-default")
	maxDefaultClaim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: maxDefault.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox",
			LeaseId:     "dead-letter-default-max",
		},
	})
	if err != nil {
		t.Fatalf("claim default max fixture: %v", err)
	}
	if _, err := ExecuteSignalOutboxRelease(context.Background(), sdk.TypedStepRequest[*contracts.OutboxReleaseConfig, *contracts.OutboxReleaseInput]{
		Config: &contracts.OutboxReleaseConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxReleaseInput{
			EnvelopeRef:   maxDefaultClaim.Output.GetEnvelopeRef(),
			LeaseRef:      maxDefaultClaim.Output.GetLeaseRef(),
			ReleasedByRef: "worker://signal/outbox",
			MaxAttempts:   1,
		},
	}); err == nil {
		t.Fatal("default max-attempt release succeeded")
	}
	defaultStatus, err := ExecuteSignalEnvelopeStatus(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopeStatusConfig, *contracts.EnvelopeStatusInput]{
		Config: &contracts.EnvelopeStatusConfig{StoreRef: "envelopes"},
		Input:  &contracts.EnvelopeStatusInput{EnvelopeRef: maxDefaultClaim.Output.GetEnvelopeRef()},
	})
	if err != nil {
		t.Fatalf("status default max: %v", err)
	}
	if got := defaultStatus.Output.GetItems()[0].GetStatus(); got != "claimed" {
		t.Fatalf("default max status = %q, want claimed", got)
	}

	maxOptIn := enqueueEnvelopeForLifecycleTest(t, "envelopes", "dead-letter-opt-in-max", "dead-letter-opt-in")
	maxOptInClaim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: maxOptIn.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox",
			LeaseId:     "dead-letter-opt-in-max",
		},
	})
	if err != nil {
		t.Fatalf("claim opt-in max fixture: %v", err)
	}
	optIn, err := ExecuteSignalOutboxRelease(context.Background(), sdk.TypedStepRequest[*contracts.OutboxReleaseConfig, *contracts.OutboxReleaseInput]{
		Config: &contracts.OutboxReleaseConfig{StoreRef: "envelopes", DeadLetterOnMaxAttempts: true},
		Input: &contracts.OutboxReleaseInput{
			EnvelopeRef:     maxOptInClaim.Output.GetEnvelopeRef(),
			LeaseRef:        maxOptInClaim.Output.GetLeaseRef(),
			ReleasedByRef:   "worker://signal/outbox",
			LastErrorRef:    "raw failure body",
			MaxAttempts:     1,
			RequestedAtUnix: 700,
		},
	})
	if err != nil {
		t.Fatalf("opt-in max release: %v", err)
	}
	if optIn.Output.GetStatus() != "dead_lettered" || optIn.Output.GetMetadata().GetDeadLetteredAtUnix() != 700 {
		t.Fatalf("opt-in output = %+v", optIn.Output)
	}
	optInStatus, err := ExecuteSignalEnvelopeStatus(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopeStatusConfig, *contracts.EnvelopeStatusInput]{
		Config: &contracts.EnvelopeStatusConfig{StoreRef: "envelopes"},
		Input:  &contracts.EnvelopeStatusInput{EnvelopeRef: optIn.Output.GetEnvelopeRef()},
	})
	if err != nil {
		t.Fatalf("status opt-in max: %v", err)
	}
	optInItem := optInStatus.Output.GetItems()[0]
	if !optInItem.GetLastErrorRedacted() || optInItem.GetLastErrorRefSha256() != sha256Hex("raw failure body") {
		t.Fatalf("opt-in error metadata = %+v", optInItem)
	}
}

func TestEnvelopeStoreRequeuesDeadLetteredOutbox(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	store, err := newEnvelopeStoreModule("envelopes", &contracts.EnvelopeStoreConfig{StoreRef: "envelopes", Backend: "memory"})
	if err != nil {
		t.Fatalf("newEnvelopeStoreModule: %v", err)
	}
	if err := store.Init(); err != nil {
		t.Fatalf("store init: %v", err)
	}
	dead, originalLease := deadLetterEnvelopeForRecoveryTest(t, "envelopes", "requeue-1", "requeue-ciphertext")
	if _, err := ExecuteSignalOutboxRequeue(context.Background(), sdk.TypedStepRequest[*contracts.OutboxRequeueConfig, *contracts.OutboxRequeueInput]{
		Config: &contracts.OutboxRequeueConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxRequeueInput{
			EnvelopeRef:     dead.Output.GetEnvelopeRef(),
			RequeuedByRef:   "not-a-shaped-ref",
			ReasonRef:       "reason://operator/retry",
			RequestedAtUnix: 800,
		},
	}); err == nil {
		t.Fatal("requeue with unshaped operator ref succeeded")
	}
	requeued, err := ExecuteSignalOutboxRequeue(context.Background(), sdk.TypedStepRequest[*contracts.OutboxRequeueConfig, *contracts.OutboxRequeueInput]{
		Config: &contracts.OutboxRequeueConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxRequeueInput{
			EnvelopeRef:     dead.Output.GetEnvelopeRef(),
			RequeuedByRef:   " operator://signal/retry ",
			ReasonRef:       " reason://operator/retry ",
			RequestedAtUnix: 800,
			ClearLastError:  true,
		},
	})
	if err != nil {
		t.Fatalf("requeue: %v", err)
	}
	if requeued.Output.GetStatus() != "queued" {
		t.Fatalf("requeue output = %+v", requeued.Output)
	}
	metadata := requeued.Output.GetMetadata()
	if metadata.GetLeaseRef() != "" || metadata.GetDeadLetteredAtUnix() != 0 || metadata.GetDeadLetteredByRef() != "" {
		t.Fatalf("requeue did not clear terminal lease metadata: %+v", metadata)
	}
	if metadata.GetAttemptCount() != 1 || metadata.GetRequeueCount() != 1 || metadata.GetLastRequeuedAtUnix() != 800 {
		t.Fatalf("requeue lineage = %+v", metadata)
	}
	if metadata.GetLastRequeuedByRef() != "operator://signal/retry" || metadata.GetLastRequeueReasonRef() != "reason://operator/retry" {
		t.Fatalf("requeue refs = %+v", metadata)
	}
	if metadata.GetReasonRef() != "" || metadata.GetReasonRefSha256() != "" || metadata.GetReasonRedacted() {
		t.Fatalf("requeue leaked stale dead-letter reason = %+v", metadata)
	}
	if metadata.GetLastErrorRef() != "" {
		t.Fatalf("requeue clear_last_error left last_error_ref = %+v", metadata)
	}
	if _, err := ExecuteSignalOutboxAck(context.Background(), sdk.TypedStepRequest[*contracts.OutboxAckConfig, *contracts.OutboxAckInput]{
		Config: &contracts.OutboxAckConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxAckInput{
			EnvelopeRef: dead.Output.GetEnvelopeRef(),
			LeaseRef:    originalLease,
			AckedByRef:  "worker://signal/outbox",
		},
	}); err == nil {
		t.Fatal("ack with pre-requeue lease succeeded")
	}
	claim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: dead.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox/retry",
			LeaseId:     "requeue-claim",
		},
	})
	if err != nil {
		t.Fatalf("claim after requeue: %v", err)
	}
	if !bytes.Equal(claim.Output.GetEnvelope().GetCiphertext(), []byte("requeue-ciphertext")) {
		t.Fatalf("requeued ciphertext changed: %+v", claim.Output.GetEnvelope())
	}
	if claim.Output.GetMetadata().GetRequeueCount() != 1 || claim.Output.GetMetadata().GetAttemptCount() != 1 {
		t.Fatalf("claim after requeue metadata = %+v", claim.Output.GetMetadata())
	}
	if claim.Output.GetMetadata().GetReasonRef() != "" {
		t.Fatalf("claim after requeue kept stale reason = %+v", claim.Output.GetMetadata())
	}
	acked, err := ExecuteSignalOutboxAck(context.Background(), sdk.TypedStepRequest[*contracts.OutboxAckConfig, *contracts.OutboxAckInput]{
		Config: &contracts.OutboxAckConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxAckInput{
			EnvelopeRef: claim.Output.GetEnvelopeRef(),
			LeaseRef:    claim.Output.GetLeaseRef(),
			AckedByRef:  "worker://signal/outbox",
		},
	})
	if err != nil {
		t.Fatalf("ack after requeue: %v", err)
	}
	if acked.Output.GetStatus() != "acked" {
		t.Fatalf("acked after requeue = %+v", acked.Output)
	}
	if _, err := ExecuteSignalOutboxRequeue(context.Background(), sdk.TypedStepRequest[*contracts.OutboxRequeueConfig, *contracts.OutboxRequeueInput]{
		Config: &contracts.OutboxRequeueConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxRequeueInput{
			EnvelopeRef:     acked.Output.GetEnvelopeRef(),
			RequeuedByRef:   "operator://signal/retry",
			ReasonRef:       "reason://operator/retry",
			RequestedAtUnix: 801,
		},
	}); err == nil {
		t.Fatal("requeue of acked envelope succeeded")
	}
}

func TestEnvelopeStorePurgesTerminalRecordsWithPreview(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	storagePath := filepath.Join(t.TempDir(), "envelopes.db")
	cfg := &contracts.EnvelopeStoreConfig{
		StoreRef:           "sqlite-envelopes",
		Backend:            "sqlite",
		StoragePath:        storagePath,
		AllowSqliteBackend: true,
		RetentionLimit:     16,
	}
	first, err := newEnvelopeStoreModule("sqlite-envelopes", cfg)
	if err != nil {
		t.Fatalf("new first store: %v", err)
	}
	if err := first.Init(); err != nil {
		t.Fatalf("first init: %v", err)
	}
	active := enqueueEnvelopeForLifecycleTest(t, "sqlite-envelopes", "purge-active", "purge-active-ciphertext")
	dead, _ := deadLetterEnvelopeForRecoveryTest(t, "sqlite-envelopes", "purge-dead", "purge-dead-ciphertext")
	ackedFixture := enqueueEnvelopeForLifecycleTest(t, "sqlite-envelopes", "purge-acked", "purge-acked-ciphertext")
	ackedClaim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "sqlite-envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: ackedFixture.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox",
			LeaseId:     "purge-acked",
		},
	})
	if err != nil {
		t.Fatalf("claim acked fixture: %v", err)
	}
	acked, err := ExecuteSignalOutboxAck(context.Background(), sdk.TypedStepRequest[*contracts.OutboxAckConfig, *contracts.OutboxAckInput]{
		Config: &contracts.OutboxAckConfig{StoreRef: "sqlite-envelopes"},
		Input: &contracts.OutboxAckInput{
			EnvelopeRef: ackedClaim.Output.GetEnvelopeRef(),
			LeaseRef:    ackedClaim.Output.GetLeaseRef(),
			AckedByRef:  "worker://signal/outbox",
		},
	})
	if err != nil {
		t.Fatalf("ack fixture: %v", err)
	}
	received, err := ExecuteSignalInboxReceive(context.Background(), sdk.TypedStepRequest[*contracts.InboxReceiveConfig, *contracts.InboxReceiveInput]{
		Config: &contracts.InboxReceiveConfig{StoreRef: "sqlite-envelopes"},
		Input: &contracts.InboxReceiveInput{
			EnvelopeRef:    "inbox://purge/received",
			Envelope:       ackedClaim.Output.GetEnvelope(),
			RecipientRef:   "principal://recipient",
			IdempotencyKey: "purge-inbox",
		},
	})
	if err != nil {
		t.Fatalf("receive fixture: %v", err)
	}

	preview, err := ExecuteSignalEnvelopePurge(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopePurgeConfig, *contracts.EnvelopePurgeInput]{
		Config: &contracts.EnvelopePurgeConfig{StoreRef: "sqlite-envelopes"},
		Input: &contracts.EnvelopePurgeInput{
			Status:    "dead_lettered",
			Queue:     "outbox",
			Limit:     10,
			ReasonRef: "reason://retention/preview",
		},
	})
	if err != nil {
		t.Fatalf("purge preview: %v", err)
	}
	if preview.Output.GetPurgedCount() != 0 || preview.Output.GetMatchedCount() != 1 || !preview.Output.GetPreview() {
		t.Fatalf("preview output = %+v", preview.Output)
	}
	assertStatusContainsEnvelope(t, "sqlite-envelopes", dead.Output.GetEnvelopeRef())

	limitedPreview, err := ExecuteSignalEnvelopePurge(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopePurgeConfig, *contracts.EnvelopePurgeInput]{
		Config: &contracts.EnvelopePurgeConfig{StoreRef: "sqlite-envelopes"},
		Input: &contracts.EnvelopePurgeInput{
			Limit:     1,
			ReasonRef: "reason://retention/limited-preview",
		},
	})
	if err != nil {
		t.Fatalf("limited purge preview: %v", err)
	}
	if limitedPreview.Output.GetMatchedCount() != 3 || len(limitedPreview.Output.GetItems()) != 1 || limitedPreview.Output.GetPurgedCount() != 0 {
		t.Fatalf("limited preview output = %+v", limitedPreview.Output)
	}

	if _, err := ExecuteSignalEnvelopePurge(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopePurgeConfig, *contracts.EnvelopePurgeInput]{
		Config: &contracts.EnvelopePurgeConfig{StoreRef: "sqlite-envelopes"},
		Input: &contracts.EnvelopePurgeInput{
			Queue:        "outbox",
			Status:       "queued",
			ExecutePurge: true,
			PurgedByRef:  "operator://signal/retention",
			ReasonRef:    "reason://retention/delete",
		},
	}); err == nil {
		t.Fatal("destructive purge of active queued records succeeded")
	}
	if _, err := ExecuteSignalEnvelopePurge(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopePurgeConfig, *contracts.EnvelopePurgeInput]{
		Config: &contracts.EnvelopePurgeConfig{StoreRef: "sqlite-envelopes"},
		Input: &contracts.EnvelopePurgeInput{
			Queue:        "outbox",
			Status:       "dead_lettered",
			ExecutePurge: true,
			PurgedByRef:  "operator-without-scheme",
			ReasonRef:    "reason://retention/delete",
		},
	}); err == nil {
		t.Fatal("destructive purge with unshaped operator ref succeeded")
	}
	purged, err := ExecuteSignalEnvelopePurge(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopePurgeConfig, *contracts.EnvelopePurgeInput]{
		Config: &contracts.EnvelopePurgeConfig{StoreRef: "sqlite-envelopes"},
		Input: &contracts.EnvelopePurgeInput{
			ExecutePurge:    true,
			PurgedByRef:     "operator://signal/retention",
			ReasonRef:       "reason://retention/delete",
			RequestedAtUnix: 900,
			Limit:           10,
		},
	})
	if err != nil {
		t.Fatalf("destructive purge: %v", err)
	}
	if purged.Output.GetMatchedCount() != 3 || purged.Output.GetPurgedCount() != 3 || purged.Output.GetPreview() {
		t.Fatalf("purged output = %+v", purged.Output)
	}
	raw, err := json.Marshal(purged.Output)
	if err != nil {
		t.Fatalf("marshal purge output: %v", err)
	}
	for _, disallowed := range []string{
		"purge-dead-ciphertext",
		"purge-acked-ciphertext",
		"custody://",
		"authz://",
		"lease://",
	} {
		if strings.Contains(string(raw), disallowed) {
			t.Fatalf("purge output exposed %q: %s", disallowed, raw)
		}
	}
	assertStatusContainsEnvelope(t, "sqlite-envelopes", active.Output.GetEnvelopeRef())
	assertStatusOmitsEnvelope(t, "sqlite-envelopes", dead.Output.GetEnvelopeRef())
	assertStatusOmitsEnvelope(t, "sqlite-envelopes", acked.Output.GetEnvelopeRef())
	assertStatusOmitsEnvelope(t, "sqlite-envelopes", received.Output.GetEnvelopeRef())

	resetServiceTestState()
	second, err := newEnvelopeStoreModule("sqlite-envelopes", cfg)
	if err != nil {
		t.Fatalf("new second store: %v", err)
	}
	if err := second.Init(); err != nil {
		t.Fatalf("second init: %v", err)
	}
	assertStatusContainsEnvelope(t, "sqlite-envelopes", active.Output.GetEnvelopeRef())
	assertStatusOmitsEnvelope(t, "sqlite-envelopes", dead.Output.GetEnvelopeRef())
	assertStatusOmitsEnvelope(t, "sqlite-envelopes", acked.Output.GetEnvelopeRef())
	assertStatusOmitsEnvelope(t, "sqlite-envelopes", received.Output.GetEnvelopeRef())
}

func TestEnvelopeStoreObjectBackendPersistsRequeueAndPurge(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	storagePath := filepath.Join(t.TempDir(), "objects")
	cfg := &contracts.EnvelopeStoreConfig{
		StoreRef:                "object-recovery",
		Backend:                 "object_store",
		StoragePath:             storagePath,
		AllowObjectStoreBackend: true,
		RetentionLimit:          16,
	}
	first, err := newEnvelopeStoreModule("object-recovery", cfg)
	if err != nil {
		t.Fatalf("new first store: %v", err)
	}
	if err := first.Init(); err != nil {
		t.Fatalf("first init: %v", err)
	}
	active := enqueueEnvelopeForLifecycleTest(t, "object-recovery", "object-recovery-active", "object-recovery-active-ciphertext")
	recovered, _ := deadLetterEnvelopeForRecoveryTest(t, "object-recovery", "object-recovery-requeue", "object-recovery-requeue-ciphertext")
	dead, _ := deadLetterEnvelopeForRecoveryTest(t, "object-recovery", "object-recovery-purge", "object-recovery-purge-ciphertext")
	requeued, err := ExecuteSignalOutboxRequeue(context.Background(), sdk.TypedStepRequest[*contracts.OutboxRequeueConfig, *contracts.OutboxRequeueInput]{
		Config: &contracts.OutboxRequeueConfig{StoreRef: "object-recovery"},
		Input: &contracts.OutboxRequeueInput{
			EnvelopeRef:     recovered.Output.GetEnvelopeRef(),
			RequeuedByRef:   "operator://signal/retry",
			ReasonRef:       "reason://retention/retry",
			RequestedAtUnix: 910,
		},
	})
	if err != nil {
		t.Fatalf("object requeue: %v", err)
	}
	if requeued.Output.GetMetadata().GetRequeueCount() != 1 {
		t.Fatalf("object requeue metadata = %+v", requeued.Output.GetMetadata())
	}
	assertObjectEnvelopeStoreDoesNotContain(t, storagePath, "private workflow message")

	resetServiceTestState()
	second, err := newEnvelopeStoreModule("object-recovery", cfg)
	if err != nil {
		t.Fatalf("new second store: %v", err)
	}
	if err := second.Init(); err != nil {
		t.Fatalf("second init: %v", err)
	}
	status, err := ExecuteSignalEnvelopeStatus(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopeStatusConfig, *contracts.EnvelopeStatusInput]{
		Config: &contracts.EnvelopeStatusConfig{StoreRef: "object-recovery"},
		Input:  &contracts.EnvelopeStatusInput{EnvelopeRef: recovered.Output.GetEnvelopeRef()},
	})
	if err != nil {
		t.Fatalf("status requeued after object reload: %v", err)
	}
	if status.Output.GetCount() != 1 || status.Output.GetItems()[0].GetStatus() != "queued" || status.Output.GetItems()[0].GetRequeueCount() != 1 {
		t.Fatalf("object requeued status after reload = %+v", status.Output)
	}
	purged, err := ExecuteSignalEnvelopePurge(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopePurgeConfig, *contracts.EnvelopePurgeInput]{
		Config: &contracts.EnvelopePurgeConfig{StoreRef: "object-recovery"},
		Input: &contracts.EnvelopePurgeInput{
			Queue:        "outbox",
			Status:       "dead_lettered",
			ExecutePurge: true,
			PurgedByRef:  "operator://signal/retention",
			ReasonRef:    "reason://retention/object",
		},
	})
	if err != nil {
		t.Fatalf("object purge: %v", err)
	}
	if purged.Output.GetPurgedCount() != 1 || purged.Output.GetItems()[0].GetEnvelopeRef() != dead.Output.GetEnvelopeRef() {
		t.Fatalf("object purge output = %+v", purged.Output)
	}

	resetServiceTestState()
	third, err := newEnvelopeStoreModule("object-recovery", cfg)
	if err != nil {
		t.Fatalf("new third store: %v", err)
	}
	if err := third.Init(); err != nil {
		t.Fatalf("third init: %v", err)
	}
	assertStatusContainsEnvelope(t, "object-recovery", active.Output.GetEnvelopeRef())
	assertStatusContainsEnvelope(t, "object-recovery", recovered.Output.GetEnvelopeRef())
	assertStatusOmitsEnvelope(t, "object-recovery", dead.Output.GetEnvelopeRef())
}

func TestEnvelopeStoreFileBackendReloadsQueuedEnvelope(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	storagePath := filepath.Join(t.TempDir(), "envelopes.json")
	cfg := &contracts.EnvelopeStoreConfig{
		StoreRef:               "file-envelopes",
		Backend:                "local_file",
		StoragePath:            storagePath,
		AllowLocalFileEnvelope: true,
		RetentionLimit:         8,
	}
	first, err := newEnvelopeStoreModule("file-envelopes", cfg)
	if err != nil {
		t.Fatalf("new first store: %v", err)
	}
	if err := first.Init(); err != nil {
		t.Fatalf("first init: %v", err)
	}
	enqueued, err := ExecuteSignalOutboxEnqueue(context.Background(), sdk.TypedStepRequest[*contracts.OutboxEnqueueConfig, *contracts.OutboxEnqueueInput]{
		Config: &contracts.OutboxEnqueueConfig{StoreRef: "file-envelopes"},
		Input: &contracts.OutboxEnqueueInput{
			Envelope: &contracts.SignalEnvelope{
				SenderId:          "alice@example.test",
				SenderDeviceId:    1,
				RecipientId:       "bob@example.test",
				RecipientDeviceId: 1,
				MessageType:       "signal",
				Ciphertext:        []byte("persisted-ciphertext"),
			},
			SenderRef:      "principal://alice",
			RecipientRef:   "principal://bob",
			CustodyRef:     "custody://alice/device-1",
			AuthzRef:       "authz://send/1",
			IdempotencyKey: "persist-1",
		},
	})
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	resetServiceTestState()
	second, err := newEnvelopeStoreModule("file-envelopes", cfg)
	if err != nil {
		t.Fatalf("new second store: %v", err)
	}
	if err := second.Init(); err != nil {
		t.Fatalf("second init: %v", err)
	}
	claimed, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "file-envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: enqueued.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox",
			LeaseId:     "lease-1",
		},
	})
	if err != nil {
		t.Fatalf("claim after reload: %v", err)
	}
	if !bytes.Equal(claimed.Output.GetEnvelope().GetCiphertext(), []byte("persisted-ciphertext")) {
		t.Fatalf("claimed envelope after reload = %+v", claimed.Output.GetEnvelope())
	}
}

func TestEnvelopeStoreSQLiteBackendRejectsUnsafeConfig(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	cases := map[string]*contracts.EnvelopeStoreConfig{
		"requires opt-in": {
			StoreRef:    "sqlite-envelopes",
			Backend:     "sqlite",
			StoragePath: filepath.Join(t.TempDir(), "envelopes.db"),
		},
		"requires storage path": {
			StoreRef:           "sqlite-envelopes",
			Backend:            "sqlite",
			AllowSqliteBackend: true,
		},
		"rejects production policy": {
			StoreRef:           "sqlite-envelopes",
			Backend:            "sqlite",
			StoragePath:        filepath.Join(t.TempDir(), "envelopes.db"),
			AllowSqliteBackend: true,
			PolicyMode:         "production",
		},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := newEnvelopeStoreModule("sqlite-envelopes", cfg); err == nil {
				t.Fatal("newEnvelopeStoreModule succeeded")
			}
		})
	}
}

func TestEnvelopeStoreObjectBackendRejectsUnsafeConfig(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	cases := map[string]struct {
		cfg     *contracts.EnvelopeStoreConfig
		wantErr string
	}{
		"requires opt-in": {
			cfg: &contracts.EnvelopeStoreConfig{
				StoreRef:    "object-envelopes",
				Backend:     "object_store",
				StoragePath: filepath.Join(t.TempDir(), "objects"),
			},
			wantErr: "allow_object_store_backend",
		},
		"requires storage path": {
			cfg: &contracts.EnvelopeStoreConfig{
				StoreRef:                "object-envelopes",
				Backend:                 "object_store",
				AllowObjectStoreBackend: true,
			},
			wantErr: "storage_path",
		},
		"rejects production policy": {
			cfg: &contracts.EnvelopeStoreConfig{
				StoreRef:                "object-envelopes",
				Backend:                 "object_store",
				StoragePath:             filepath.Join(t.TempDir(), "objects"),
				AllowObjectStoreBackend: true,
				PolicyMode:              "production",
			},
			wantErr: "production policy",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := newEnvelopeStoreModule("object-envelopes", tc.cfg)
			if err == nil {
				t.Fatal("newEnvelopeStoreModule succeeded")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestEnvelopeStoreObjectBackendPersistsLifecycleState(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	storagePath := filepath.Join(t.TempDir(), "objects")
	cfg := &contracts.EnvelopeStoreConfig{
		StoreRef:                "object-envelopes",
		Backend:                 "object_store",
		StoragePath:             storagePath,
		AllowObjectStoreBackend: true,
		RetentionLimit:          8,
	}
	first, err := newEnvelopeStoreModule("object-envelopes", cfg)
	if err != nil {
		t.Fatalf("new first store: %v", err)
	}
	if err := first.Init(); err != nil {
		t.Fatalf("first init: %v", err)
	}
	queued := enqueueEnvelopeForLifecycleTest(t, "object-envelopes", "object-queued", "object-queued-ciphertext")
	releasedEnvelope := enqueueEnvelopeForLifecycleTest(t, "object-envelopes", "object-released", "object-released-ciphertext")
	claimed, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "object-envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: releasedEnvelope.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox",
			LeaseId:     "object-lease-release",
		},
	})
	if err != nil {
		t.Fatalf("claim release fixture: %v", err)
	}
	released, err := ExecuteSignalOutboxRelease(context.Background(), sdk.TypedStepRequest[*contracts.OutboxReleaseConfig, *contracts.OutboxReleaseInput]{
		Config: &contracts.OutboxReleaseConfig{StoreRef: "object-envelopes"},
		Input: &contracts.OutboxReleaseInput{
			EnvelopeRef:   claimed.Output.GetEnvelopeRef(),
			LeaseRef:      claimed.Output.GetLeaseRef(),
			ReleasedByRef: "worker://signal/outbox",
			LastErrorRef:  "error://object/temporary",
		},
	})
	if err != nil {
		t.Fatalf("release fixture: %v", err)
	}
	ackedEnvelope := enqueueEnvelopeForLifecycleTest(t, "object-envelopes", "object-acked", "object-acked-ciphertext")
	ackedClaim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "object-envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: ackedEnvelope.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox",
			LeaseId:     "object-lease-ack",
		},
	})
	if err != nil {
		t.Fatalf("claim ack fixture: %v", err)
	}
	acked, err := ExecuteSignalOutboxAck(context.Background(), sdk.TypedStepRequest[*contracts.OutboxAckConfig, *contracts.OutboxAckInput]{
		Config: &contracts.OutboxAckConfig{StoreRef: "object-envelopes"},
		Input: &contracts.OutboxAckInput{
			EnvelopeRef: ackedClaim.Output.GetEnvelopeRef(),
			LeaseRef:    ackedClaim.Output.GetLeaseRef(),
			AckedByRef:  "worker://signal/outbox",
		},
	})
	if err != nil {
		t.Fatalf("ack fixture: %v", err)
	}
	assertObjectEnvelopeStoreDoesNotContain(t, storagePath, "private workflow message")

	resetServiceTestState()
	second, err := newEnvelopeStoreModule("object-envelopes", cfg)
	if err != nil {
		t.Fatalf("new second store: %v", err)
	}
	if err := second.Init(); err != nil {
		t.Fatalf("second init: %v", err)
	}
	queuedClaim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "object-envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: queued.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox/restart",
			LeaseId:     "object-lease-queued-restart",
		},
	})
	if err != nil {
		t.Fatalf("claim queued after restart: %v", err)
	}
	if !bytes.Equal(queuedClaim.Output.GetEnvelope().GetCiphertext(), []byte("object-queued-ciphertext")) {
		t.Fatalf("queued ciphertext after restart = %+v", queuedClaim.Output.GetEnvelope())
	}
	releasedClaim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "object-envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: released.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox/released-restart",
			LeaseId:     "object-lease-released-restart",
		},
	})
	if err != nil {
		t.Fatalf("claim released after restart: %v", err)
	}
	if releasedClaim.Output.GetMetadata().GetAttemptCount() != 1 || releasedClaim.Output.GetMetadata().GetLastErrorRef() != "error://object/temporary" {
		t.Fatalf("released metadata after restart = %+v", releasedClaim.Output.GetMetadata())
	}
	if _, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "object-envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: acked.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox/acked-restart",
			LeaseId:     "object-lease-acked-restart",
		},
	}); err == nil {
		t.Fatal("claim acked envelope after restart succeeded")
	}
}

func TestEnvelopeStoreObjectBackendRejectsTamperAndWrongObjectKey(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	storagePath := filepath.Join(t.TempDir(), "objects")
	cfg := &contracts.EnvelopeStoreConfig{
		StoreRef:                "object-envelopes",
		Backend:                 "object_store",
		StoragePath:             storagePath,
		AllowObjectStoreBackend: true,
	}
	first, err := newEnvelopeStoreModule("object-envelopes", cfg)
	if err != nil {
		t.Fatalf("new first store: %v", err)
	}
	if err := first.Init(); err != nil {
		t.Fatalf("first init: %v", err)
	}
	enqueueEnvelopeForLifecycleTest(t, "object-envelopes", "object-tamper", "object-tamper-ciphertext")
	snapshotPath := singleObjectEnvelopeSnapshotPath(t, storagePath)
	original, err := os.ReadFile(snapshotPath)
	if err != nil {
		t.Fatalf("read object snapshot: %v", err)
	}
	tampered := bytes.Replace(original, []byte(`"checksum": "sha256:`), []byte(`"checksum": "sha256:tampered`), 1)
	if bytes.Equal(tampered, original) {
		t.Fatalf("snapshot did not contain checksum marker: %s", original)
	}
	if err := os.WriteFile(snapshotPath, tampered, 0o600); err != nil {
		t.Fatalf("write tampered snapshot: %v", err)
	}
	resetServiceTestState()
	tamperedModule, err := newEnvelopeStoreModule("object-envelopes", cfg)
	if err != nil {
		t.Fatalf("new tampered store: %v", err)
	}
	if err := tamperedModule.Init(); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("tampered init error = %v, want checksum", err)
	}

	if err := os.WriteFile(snapshotPath, original, 0o600); err != nil {
		t.Fatalf("restore snapshot: %v", err)
	}
	wrongPath := filepath.Join(storagePath, "envelopes", "wrong-key", "snapshot.json")
	if err := os.MkdirAll(filepath.Dir(wrongPath), 0o700); err != nil {
		t.Fatalf("create wrong object dir: %v", err)
	}
	if err := os.WriteFile(wrongPath, original, 0o600); err != nil {
		t.Fatalf("write wrong object: %v", err)
	}
	resetServiceTestState()
	wrongKeyModule, err := newEnvelopeStoreModule("object-envelopes", cfg)
	if err != nil {
		t.Fatalf("new wrong-key store: %v", err)
	}
	if err := wrongKeyModule.Init(); err == nil || !strings.Contains(err.Error(), "object key") {
		t.Fatalf("wrong-key init error = %v, want object key", err)
	}
}

func TestEnvelopeStoreHTTPBackendRejectsUnsafeConfig(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	cases := map[string]struct {
		cfg     *contracts.EnvelopeStoreConfig
		wantErr string
	}{
		"requires endpoint": {
			cfg: &contracts.EnvelopeStoreConfig{
				StoreRef: "http-envelopes",
				Backend:  "http",
			},
			wantErr: "endpoint_url",
		},
		"rejects userinfo": {
			cfg: &contracts.EnvelopeStoreConfig{
				StoreRef:    "http-envelopes",
				Backend:     "http",
				EndpointUrl: "https://user:pass@example.test",
			},
			wantErr: "userinfo",
		},
		"rejects plain http without opt-in": {
			cfg: &contracts.EnvelopeStoreConfig{
				StoreRef:    "http-envelopes",
				Backend:     "http",
				EndpointUrl: "http://localhost:18080",
			},
			wantErr: "allow_insecure_http",
		},
		"rejects non-local insecure http": {
			cfg: &contracts.EnvelopeStoreConfig{
				StoreRef:          "http-envelopes",
				Backend:           "http",
				EndpointUrl:       "http://example.test",
				AllowInsecureHttp: true,
			},
			wantErr: "non-local",
		},
		"requires auth pair": {
			cfg: &contracts.EnvelopeStoreConfig{
				StoreRef:       "http-envelopes",
				Backend:        "http",
				EndpointUrl:    "https://store.example.test",
				AuthHeaderName: "X-Signal-Envelope-Store",
			},
			wantErr: "auth_header_name and auth_header_env",
		},
		"caps timeout": {
			cfg: &contracts.EnvelopeStoreConfig{
				StoreRef:         "http-envelopes",
				Backend:          "http",
				EndpointUrl:      "https://store.example.test",
				RequestTimeoutMs: 61000,
			},
			wantErr: "request_timeout_ms",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := newEnvelopeStoreModule("http-envelopes", tc.cfg)
			if err == nil {
				t.Fatal("newEnvelopeStoreModule succeeded")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestEnvelopeStoreHTTPBackendPersistsWithAuthAndCAS(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	fake := newEnvelopeHTTPStoreFake(t, "secret-token")
	t.Setenv("SIGNAL_ENVELOPE_STORE_TOKEN", "secret-token")
	cfg := &contracts.EnvelopeStoreConfig{
		StoreRef:          "http-envelopes",
		Backend:           "http",
		EndpointUrl:       fake.server.URL,
		AllowInsecureHttp: true,
		AuthHeaderName:    "X-Signal-Envelope-Store",
		AuthHeaderEnv:     "SIGNAL_ENVELOPE_STORE_TOKEN",
		RetentionLimit:    8,
	}
	first, err := newEnvelopeStoreModule("http-envelopes", cfg)
	if err != nil {
		t.Fatalf("new first store: %v", err)
	}
	if err := first.Init(); err != nil {
		t.Fatalf("first init: %v", err)
	}
	queued := enqueueEnvelopeForLifecycleTest(t, "http-envelopes", "http-queued", "http-queued-ciphertext")
	assertHTTPEnvelopeSnapshotDoesNotContain(t, fake, "private workflow message")
	if fake.authSeen == 0 {
		t.Fatal("fake HTTP store did not observe auth header")
	}

	resetServiceTestState()
	second, err := newEnvelopeStoreModule("http-envelopes", cfg)
	if err != nil {
		t.Fatalf("new second store: %v", err)
	}
	if err := second.Init(); err != nil {
		t.Fatalf("second init: %v", err)
	}
	claimed, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "http-envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: queued.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox/restart",
			LeaseId:     "http-lease-restart",
		},
	})
	if err != nil {
		t.Fatalf("claim after HTTP reload: %v", err)
	}
	if !bytes.Equal(claimed.Output.GetEnvelope().GetCiphertext(), []byte("http-queued-ciphertext")) {
		t.Fatalf("claimed ciphertext after HTTP reload = %+v", claimed.Output.GetEnvelope())
	}

	fake.forceConflict = true
	_, err = ExecuteSignalOutboxRelease(context.Background(), sdk.TypedStepRequest[*contracts.OutboxReleaseConfig, *contracts.OutboxReleaseInput]{
		Config: &contracts.OutboxReleaseConfig{StoreRef: "http-envelopes"},
		Input: &contracts.OutboxReleaseInput{
			EnvelopeRef:   claimed.Output.GetEnvelopeRef(),
			LeaseRef:      claimed.Output.GetLeaseRef(),
			ReleasedByRef: "worker://signal/outbox",
			LastErrorRef:  "error://http/conflict",
		},
	})
	if err == nil || !strings.Contains(err.Error(), "generation conflict") {
		t.Fatalf("release conflict error = %v, want generation conflict", err)
	}
	if !fake.previousGenerationMatched {
		t.Fatal("fake HTTP store did not observe previous_generation_ref CAS")
	}
}

func TestEnvelopeStoreHTTPBackendRequeueAndPurgeConflictsFailClosed(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	fake := newEnvelopeHTTPStoreFake(t, "secret-token")
	t.Setenv("SIGNAL_ENVELOPE_STORE_TOKEN", "secret-token")
	cfg := &contracts.EnvelopeStoreConfig{
		StoreRef:          "http-envelopes",
		Backend:           "http",
		EndpointUrl:       fake.server.URL,
		AllowInsecureHttp: true,
		AuthHeaderName:    "X-Signal-Envelope-Store",
		AuthHeaderEnv:     "SIGNAL_ENVELOPE_STORE_TOKEN",
		RetentionLimit:    8,
	}
	store, err := newEnvelopeStoreModule("http-envelopes", cfg)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	if err := store.Init(); err != nil {
		t.Fatalf("store init: %v", err)
	}
	dead, _ := deadLetterEnvelopeForRecoveryTest(t, "http-envelopes", "http-recovery-requeue", "http-recovery-requeue-ciphertext")
	purgeCandidate, _ := deadLetterEnvelopeForRecoveryTest(t, "http-envelopes", "http-recovery-purge", "http-recovery-purge-ciphertext")

	fake.previousGenerationMatched = false
	fake.forceConflict = true
	_, err = ExecuteSignalOutboxRequeue(context.Background(), sdk.TypedStepRequest[*contracts.OutboxRequeueConfig, *contracts.OutboxRequeueInput]{
		Config: &contracts.OutboxRequeueConfig{StoreRef: "http-envelopes"},
		Input: &contracts.OutboxRequeueInput{
			EnvelopeRef:     dead.Output.GetEnvelopeRef(),
			RequeuedByRef:   "operator://signal/retry",
			ReasonRef:       "reason://retention/retry",
			RequestedAtUnix: 920,
		},
	})
	if err == nil || !strings.Contains(err.Error(), "generation conflict") {
		t.Fatalf("requeue conflict error = %v, want generation conflict", err)
	}
	if !fake.previousGenerationMatched {
		t.Fatal("fake HTTP store did not observe requeue previous_generation_ref CAS")
	}
	statusAfterRequeueConflict, err := ExecuteSignalEnvelopeStatus(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopeStatusConfig, *contracts.EnvelopeStatusInput]{
		Config: &contracts.EnvelopeStatusConfig{StoreRef: "http-envelopes"},
		Input:  &contracts.EnvelopeStatusInput{EnvelopeRef: dead.Output.GetEnvelopeRef()},
	})
	if err != nil {
		t.Fatalf("status after requeue conflict: %v", err)
	}
	if statusAfterRequeueConflict.Output.GetItems()[0].GetStatus() != "dead_lettered" || statusAfterRequeueConflict.Output.GetItems()[0].GetRequeueCount() != 0 {
		t.Fatalf("requeue conflict mutated local state = %+v", statusAfterRequeueConflict.Output)
	}

	fake.previousGenerationMatched = false
	_, err = ExecuteSignalEnvelopePurge(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopePurgeConfig, *contracts.EnvelopePurgeInput]{
		Config: &contracts.EnvelopePurgeConfig{StoreRef: "http-envelopes"},
		Input: &contracts.EnvelopePurgeInput{
			Queue:        "outbox",
			Status:       "dead_lettered",
			ExecutePurge: true,
			PurgedByRef:  "operator://signal/retention",
			ReasonRef:    "reason://retention/http-conflict",
		},
	})
	if err == nil || !strings.Contains(err.Error(), "generation conflict") {
		t.Fatalf("purge conflict error = %v, want generation conflict", err)
	}
	if !fake.previousGenerationMatched {
		t.Fatal("fake HTTP store did not observe purge previous_generation_ref CAS")
	}
	assertStatusContainsEnvelope(t, "http-envelopes", dead.Output.GetEnvelopeRef())
	assertStatusContainsEnvelope(t, "http-envelopes", purgeCandidate.Output.GetEnvelopeRef())
}

func TestEnvelopeStoreHTTPBackendRejectsAuthAndMalformedSnapshots(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	fake := newEnvelopeHTTPStoreFake(t, "secret-token")
	cfg := &contracts.EnvelopeStoreConfig{
		StoreRef:          "http-envelopes",
		Backend:           "http",
		EndpointUrl:       fake.server.URL,
		AllowInsecureHttp: true,
		AuthHeaderName:    "X-Signal-Envelope-Store",
		AuthHeaderEnv:     "SIGNAL_ENVELOPE_STORE_TOKEN",
	}
	authModule, err := newEnvelopeStoreModule("http-envelopes", cfg)
	if err != nil {
		t.Fatalf("new auth store: %v", err)
	}
	if err := authModule.Init(); err == nil || !strings.Contains(err.Error(), "auth_header_env") {
		t.Fatalf("missing auth init error = %v, want auth_header_env", err)
	}

	t.Setenv("SIGNAL_ENVELOPE_STORE_TOKEN", "secret-token")
	fake.malformedSnapshot = true
	malformedModule, err := newEnvelopeStoreModule("http-envelopes", cfg)
	if err != nil {
		t.Fatalf("new malformed store: %v", err)
	}
	if err := malformedModule.Init(); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("malformed init error = %v, want checksum", err)
	}
}

func TestEnvelopeStoreSQLiteBackendPersistsLifecycleState(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	storagePath := filepath.Join(t.TempDir(), "envelopes.db")
	cfg := &contracts.EnvelopeStoreConfig{
		StoreRef:           "sqlite-envelopes",
		Backend:            "sqlite",
		StoragePath:        storagePath,
		AllowSqliteBackend: true,
		RetentionLimit:     8,
	}
	first, err := newEnvelopeStoreModule("sqlite-envelopes", cfg)
	if err != nil {
		t.Fatalf("new first store: %v", err)
	}
	if err := first.Init(); err != nil {
		t.Fatalf("first init: %v", err)
	}
	queued := enqueueEnvelopeForLifecycleTest(t, "sqlite-envelopes", "sqlite-queued", "sqlite-queued-ciphertext")
	releasedEnvelope := enqueueEnvelopeForLifecycleTest(t, "sqlite-envelopes", "sqlite-released", "sqlite-released-ciphertext")
	claimed, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "sqlite-envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: releasedEnvelope.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox",
			LeaseId:     "sqlite-lease-release",
		},
	})
	if err != nil {
		t.Fatalf("claim release fixture: %v", err)
	}
	released, err := ExecuteSignalOutboxRelease(context.Background(), sdk.TypedStepRequest[*contracts.OutboxReleaseConfig, *contracts.OutboxReleaseInput]{
		Config: &contracts.OutboxReleaseConfig{StoreRef: "sqlite-envelopes"},
		Input: &contracts.OutboxReleaseInput{
			EnvelopeRef:   claimed.Output.GetEnvelopeRef(),
			LeaseRef:      claimed.Output.GetLeaseRef(),
			ReleasedByRef: "worker://signal/outbox",
			LastErrorRef:  "error://sqlite/temporary",
		},
	})
	if err != nil {
		t.Fatalf("release fixture: %v", err)
	}
	ackedEnvelope := enqueueEnvelopeForLifecycleTest(t, "sqlite-envelopes", "sqlite-acked", "sqlite-acked-ciphertext")
	ackedClaim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "sqlite-envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: ackedEnvelope.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox",
			LeaseId:     "sqlite-lease-ack",
		},
	})
	if err != nil {
		t.Fatalf("claim ack fixture: %v", err)
	}
	acked, err := ExecuteSignalOutboxAck(context.Background(), sdk.TypedStepRequest[*contracts.OutboxAckConfig, *contracts.OutboxAckInput]{
		Config: &contracts.OutboxAckConfig{StoreRef: "sqlite-envelopes"},
		Input: &contracts.OutboxAckInput{
			EnvelopeRef: ackedClaim.Output.GetEnvelopeRef(),
			LeaseRef:    ackedClaim.Output.GetLeaseRef(),
			AckedByRef:  "worker://signal/outbox",
		},
	})
	if err != nil {
		t.Fatalf("ack fixture: %v", err)
	}
	assertSQLiteSnapshotDoesNotContain(t, storagePath, "private workflow message")

	resetServiceTestState()
	second, err := newEnvelopeStoreModule("sqlite-envelopes", cfg)
	if err != nil {
		t.Fatalf("new second store: %v", err)
	}
	if err := second.Init(); err != nil {
		t.Fatalf("second init: %v", err)
	}
	queuedClaim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "sqlite-envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: queued.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox/restart",
			LeaseId:     "sqlite-lease-queued-restart",
		},
	})
	if err != nil {
		t.Fatalf("claim queued after restart: %v", err)
	}
	if !bytes.Equal(queuedClaim.Output.GetEnvelope().GetCiphertext(), []byte("sqlite-queued-ciphertext")) {
		t.Fatalf("queued ciphertext after restart = %+v", queuedClaim.Output.GetEnvelope())
	}
	releasedClaim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "sqlite-envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: released.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox/released-restart",
			LeaseId:     "sqlite-lease-released-restart",
		},
	})
	if err != nil {
		t.Fatalf("claim released after restart: %v", err)
	}
	if releasedClaim.Output.GetMetadata().GetAttemptCount() != 1 || releasedClaim.Output.GetMetadata().GetLastErrorRef() != "error://sqlite/temporary" {
		t.Fatalf("released metadata after restart = %+v", releasedClaim.Output.GetMetadata())
	}
	if _, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "sqlite-envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: acked.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox/acked-restart",
			LeaseId:     "sqlite-lease-acked-restart",
		},
	}); err == nil {
		t.Fatal("claim acked envelope after restart succeeded")
	}
}

func TestEnvelopeStoreSQLiteBackendRejectsCorruptSnapshot(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	storagePath := filepath.Join(t.TempDir(), "envelopes.db")
	cfg := &contracts.EnvelopeStoreConfig{
		StoreRef:           "sqlite-envelopes",
		Backend:            "sqlite",
		StoragePath:        storagePath,
		AllowSqliteBackend: true,
	}
	first, err := newEnvelopeStoreModule("sqlite-envelopes", cfg)
	if err != nil {
		t.Fatalf("new first store: %v", err)
	}
	if err := first.Init(); err != nil {
		t.Fatalf("first init: %v", err)
	}
	enqueueEnvelopeForLifecycleTest(t, "sqlite-envelopes", "sqlite-corrupt", "sqlite-corrupt-ciphertext")
	db, err := sql.Open("sqlite", storagePath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`UPDATE signal_envelope_store_snapshots SET state_json = ? WHERE store_ref = ?`, `{"version":`, "sqlite-envelopes"); err != nil {
		t.Fatalf("corrupt snapshot: %v", err)
	}
	resetServiceTestState()
	second, err := newEnvelopeStoreModule("sqlite-envelopes", cfg)
	if err != nil {
		t.Fatalf("new second store: %v", err)
	}
	if err := second.Init(); err == nil {
		t.Fatal("second init with corrupt sqlite snapshot succeeded")
	}
}

func TestEnvelopeStoreInboxClaimLifecycleRequiresLeaseAndSupportsRecovery(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	store, err := newEnvelopeStoreModule("envelopes", &contracts.EnvelopeStoreConfig{StoreRef: "envelopes", Backend: "memory"})
	if err != nil {
		t.Fatalf("newEnvelopeStoreModule: %v", err)
	}
	if err := store.Init(); err != nil {
		t.Fatalf("store init: %v", err)
	}

	received := receiveEnvelopeForInboxLifecycleTest(t, "envelopes", "inbox-claim-1", "ciphertext-inbox-claim")
	claimed, err := ExecuteSignalInboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.InboxClaimConfig, *contracts.InboxClaimInput]{
		Config: &contracts.InboxClaimConfig{StoreRef: "envelopes", LeaseTtlSeconds: 30},
		Input: &contracts.InboxClaimInput{
			EnvelopeRef:     received.Output.GetEnvelopeRef(),
			ClaimantRef:     "worker://signal/inbox/claim",
			LeaseId:         "inbox-lease-1",
			RequestedAtUnix: 100,
		},
	})
	if err != nil {
		t.Fatalf("inbox claim: %v", err)
	}
	if claimed.Output.GetStatus() != "claimed" || claimed.Output.GetLeaseRef() == "" {
		t.Fatalf("claim output = %+v", claimed.Output)
	}
	if claimed.Output.GetMetadata().GetLeaseExpiresAtUnix() != 130 {
		t.Fatalf("lease expiry = %d, want 130", claimed.Output.GetMetadata().GetLeaseExpiresAtUnix())
	}
	if _, err := ExecuteSignalInboxDecrypt(context.Background(), sdk.TypedStepRequest[*contracts.InboxDecryptConfig, *contracts.InboxDecryptInput]{
		Config: &contracts.InboxDecryptConfig{StoreRef: "envelopes", IdentityRef: "recipient"},
		Input: &contracts.InboxDecryptInput{
			EnvelopeRef: claimed.Output.GetEnvelopeRef(),
			Principal:   "principal://recipient",
			CustodyRef:  "custody://recipient/device-1",
			AuthzRef:    "authz://receive/1",
		},
	}); err == nil {
		t.Fatal("claimed inbox decrypt without lease succeeded")
	}
	if _, err := ExecuteSignalInboxRelease(context.Background(), sdk.TypedStepRequest[*contracts.InboxReleaseConfig, *contracts.InboxReleaseInput]{
		Config: &contracts.InboxReleaseConfig{StoreRef: "envelopes"},
		Input: &contracts.InboxReleaseInput{
			EnvelopeRef:     claimed.Output.GetEnvelopeRef(),
			LeaseRef:        "lease://wrong",
			ReleasedByRef:   "worker://signal/inbox",
			LastErrorRef:    "error://temporary/inbox",
			RequestedAtUnix: 101,
		},
	}); err == nil {
		t.Fatal("inbox release with wrong lease succeeded")
	}
	released, err := ExecuteSignalInboxRelease(context.Background(), sdk.TypedStepRequest[*contracts.InboxReleaseConfig, *contracts.InboxReleaseInput]{
		Config: &contracts.InboxReleaseConfig{StoreRef: "envelopes"},
		Input: &contracts.InboxReleaseInput{
			EnvelopeRef:     claimed.Output.GetEnvelopeRef(),
			LeaseRef:        claimed.Output.GetLeaseRef(),
			ReleasedByRef:   "worker://signal/inbox",
			LastErrorRef:    "error://temporary/inbox",
			RequestedAtUnix: 101,
		},
	})
	if err != nil {
		t.Fatalf("inbox release: %v", err)
	}
	if released.Output.GetStatus() != "received" || released.Output.GetMetadata().GetAttemptCount() != 1 {
		t.Fatalf("release output = %+v", released.Output)
	}

	staleClaim, err := ExecuteSignalInboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.InboxClaimConfig, *contracts.InboxClaimInput]{
		Config: &contracts.InboxClaimConfig{StoreRef: "envelopes", LeaseTtlSeconds: 5},
		Input: &contracts.InboxClaimInput{
			EnvelopeRef:     released.Output.GetEnvelopeRef(),
			ClaimantRef:     "worker://signal/inbox/stale",
			LeaseId:         "inbox-stale-lease",
			RequestedAtUnix: 200,
		},
	})
	if err != nil {
		t.Fatalf("stale fixture claim: %v", err)
	}
	if _, err := ExecuteSignalInboxReclaimStale(context.Background(), sdk.TypedStepRequest[*contracts.InboxReclaimStaleConfig, *contracts.InboxReclaimStaleInput]{
		Config: &contracts.InboxReclaimStaleConfig{StoreRef: "envelopes"},
		Input: &contracts.InboxReclaimStaleInput{
			EnvelopeRef:     staleClaim.Output.GetEnvelopeRef(),
			ReclaimedByRef:  "operator://signal/inbox",
			ReasonRef:       "reason://worker-crash",
			RequestedAtUnix: 204,
		},
	}); err == nil {
		t.Fatal("stale reclaim before lease expiry succeeded")
	}
	reclaimed, err := ExecuteSignalInboxReclaimStale(context.Background(), sdk.TypedStepRequest[*contracts.InboxReclaimStaleConfig, *contracts.InboxReclaimStaleInput]{
		Config: &contracts.InboxReclaimStaleConfig{StoreRef: "envelopes"},
		Input: &contracts.InboxReclaimStaleInput{
			EnvelopeRef:     staleClaim.Output.GetEnvelopeRef(),
			ReclaimedByRef:  "operator://signal/inbox",
			ReasonRef:       "reason://worker-crash",
			RequestedAtUnix: 206,
		},
	})
	if err != nil {
		t.Fatalf("stale reclaim: %v", err)
	}
	if reclaimed.Output.GetStatus() != "received" || reclaimed.Output.GetMetadata().GetLeaseRef() != "" {
		t.Fatalf("stale reclaim output = %+v", reclaimed.Output)
	}

	deadClaim, err := ExecuteSignalInboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.InboxClaimConfig, *contracts.InboxClaimInput]{
		Config: &contracts.InboxClaimConfig{StoreRef: "envelopes"},
		Input: &contracts.InboxClaimInput{
			EnvelopeRef:     reclaimed.Output.GetEnvelopeRef(),
			ClaimantRef:     "worker://signal/inbox/dead",
			LeaseId:         "inbox-dead-lease",
			RequestedAtUnix: 300,
		},
	})
	if err != nil {
		t.Fatalf("dead claim: %v", err)
	}
	dead, err := ExecuteSignalInboxDeadLetter(context.Background(), sdk.TypedStepRequest[*contracts.InboxDeadLetterConfig, *contracts.InboxDeadLetterInput]{
		Config: &contracts.InboxDeadLetterConfig{StoreRef: "envelopes"},
		Input: &contracts.InboxDeadLetterInput{
			EnvelopeRef:       deadClaim.Output.GetEnvelopeRef(),
			LeaseRef:          deadClaim.Output.GetLeaseRef(),
			DeadLetteredByRef: "worker://signal/inbox/dead",
			ReasonRef:         "reason://cannot-decrypt",
			RequestedAtUnix:   301,
		},
	})
	if err != nil {
		t.Fatalf("inbox dead letter: %v", err)
	}
	if dead.Output.GetStatus() != "dead_lettered" {
		t.Fatalf("dead output = %+v", dead.Output)
	}
	requeued, err := ExecuteSignalInboxRequeue(context.Background(), sdk.TypedStepRequest[*contracts.InboxRequeueConfig, *contracts.InboxRequeueInput]{
		Config: &contracts.InboxRequeueConfig{StoreRef: "envelopes"},
		Input: &contracts.InboxRequeueInput{
			EnvelopeRef:     dead.Output.GetEnvelopeRef(),
			RequeuedByRef:   "operator://signal/inbox",
			ReasonRef:       "reason://retry-after-key-restore",
			RequestedAtUnix: 302,
		},
	})
	if err != nil {
		t.Fatalf("inbox requeue: %v", err)
	}
	if requeued.Output.GetStatus() != "received" || requeued.Output.GetMetadata().GetRequeueCount() != 1 {
		t.Fatalf("requeue output = %+v", requeued.Output)
	}
}

func TestEnvelopeStoreOutboxEnqueueBatchIsAtomicAndIdempotent(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	store, err := newEnvelopeStoreModule("envelopes", &contracts.EnvelopeStoreConfig{StoreRef: "envelopes", Backend: "memory"})
	if err != nil {
		t.Fatalf("newEnvelopeStoreModule: %v", err)
	}
	if err := store.Init(); err != nil {
		t.Fatalf("store init: %v", err)
	}

	batch := &contracts.OutboxEnqueueBatchInput{
		Items: []*contracts.OutboxEnqueueBatchItem{
			batchEnvelopeItemForTest("batch-a", "principal://alice", "principal://bob", "message://batch/a"),
			batchEnvelopeItemForTest("batch-b", "principal://alice", "principal://carol", "message://batch/b"),
		},
		BatchRef:        "batch://fanout/1",
		RequestedAtUnix: 500,
	}
	enqueued, err := ExecuteSignalOutboxEnqueueBatch(context.Background(), sdk.TypedStepRequest[*contracts.OutboxEnqueueBatchConfig, *contracts.OutboxEnqueueBatchInput]{
		Config: &contracts.OutboxEnqueueBatchConfig{StoreRef: "envelopes", MaxItems: 10},
		Input:  batch,
	})
	if err != nil {
		t.Fatalf("batch enqueue: %v", err)
	}
	if enqueued.Output.GetEnqueuedCount() != 2 || len(enqueued.Output.GetItems()) != 2 {
		t.Fatalf("batch output = %+v", enqueued.Output)
	}
	retry, err := ExecuteSignalOutboxEnqueueBatch(context.Background(), sdk.TypedStepRequest[*contracts.OutboxEnqueueBatchConfig, *contracts.OutboxEnqueueBatchInput]{
		Config: &contracts.OutboxEnqueueBatchConfig{StoreRef: "envelopes", MaxItems: 10},
		Input:  batch,
	})
	if err != nil {
		t.Fatalf("idempotent retry: %v", err)
	}
	if retry.Output.GetEnqueuedCount() != 0 || retry.Output.GetExistingCount() != 2 {
		t.Fatalf("retry output = %+v", retry.Output)
	}
	sameRecipient := &contracts.OutboxEnqueueBatchInput{
		Items: []*contracts.OutboxEnqueueBatchItem{
			batchEnvelopeItemForTest("batch-same-recipient-a", "principal://alice", "principal://bob", "message://batch/same/a"),
			batchEnvelopeItemForTest("batch-same-recipient-b", "principal://alice", "principal://bob", "message://batch/same/b"),
		},
		BatchRef:        "batch://same-recipient/1",
		RequestedAtUnix: 500,
	}
	sameRecipientOut, err := ExecuteSignalOutboxEnqueueBatch(context.Background(), sdk.TypedStepRequest[*contracts.OutboxEnqueueBatchConfig, *contracts.OutboxEnqueueBatchInput]{
		Config: &contracts.OutboxEnqueueBatchConfig{StoreRef: "envelopes", MaxItems: 10},
		Input:  sameRecipient,
	})
	if err != nil {
		t.Fatalf("same-recipient batch enqueue: %v", err)
	}
	if sameRecipientOut.Output.GetEnqueuedCount() != 2 || len(sameRecipientOut.Output.GetItems()) != 2 {
		t.Fatalf("same-recipient batch output = %+v", sameRecipientOut.Output)
	}
	bad := &contracts.OutboxEnqueueBatchInput{
		Items: []*contracts.OutboxEnqueueBatchItem{
			batchEnvelopeItemForTest("batch-good", "principal://alice", "principal://dave", "message://batch/good"),
			{IdempotencyKey: "batch-bad", RecipientRef: "principal://erin"},
		},
		BatchRef:        "batch://fanout/bad",
		RequestedAtUnix: 501,
	}
	if _, err := ExecuteSignalOutboxEnqueueBatch(context.Background(), sdk.TypedStepRequest[*contracts.OutboxEnqueueBatchConfig, *contracts.OutboxEnqueueBatchInput]{
		Config: &contracts.OutboxEnqueueBatchConfig{StoreRef: "envelopes", MaxItems: 10},
		Input:  bad,
	}); err == nil {
		t.Fatal("batch enqueue accepted invalid item")
	}
	status, err := ExecuteSignalEnvelopeStatus(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopeStatusConfig, *contracts.EnvelopeStatusInput]{
		Config: &contracts.EnvelopeStatusConfig{StoreRef: "envelopes"},
		Input:  &contracts.EnvelopeStatusInput{Queue: "outbox", Limit: 20},
	})
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if status.Output.GetCount() != 4 {
		t.Fatalf("invalid batch mutated queue, status = %+v", status.Output)
	}
	mismatch := &contracts.OutboxEnqueueBatchInput{
		Items: []*contracts.OutboxEnqueueBatchItem{
			batchEnvelopeItemForTest("batch-a", "principal://alice", "principal://mallory", "message://batch/a"),
		},
		BatchRef:        "batch://fanout/mismatch",
		RequestedAtUnix: 502,
	}
	if _, err := ExecuteSignalOutboxEnqueueBatch(context.Background(), sdk.TypedStepRequest[*contracts.OutboxEnqueueBatchConfig, *contracts.OutboxEnqueueBatchInput]{
		Config: &contracts.OutboxEnqueueBatchConfig{StoreRef: "envelopes", MaxItems: 10},
		Input:  mismatch,
	}); err == nil {
		t.Fatal("batch enqueue accepted mismatched idempotent retry")
	}
}

func TestEnvelopeStoreOutboxClaimNextAndBatchSelectOldestEligible(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	store, err := newEnvelopeStoreModule("envelopes", &contracts.EnvelopeStoreConfig{StoreRef: "envelopes", Backend: "memory"})
	if err != nil {
		t.Fatalf("newEnvelopeStoreModule: %v", err)
	}
	if err := store.Init(); err != nil {
		t.Fatalf("store init: %v", err)
	}
	newer := enqueueEnvelopeForLifecycleTestAt(t, "envelopes", "claim-newer", "ciphertext-newer", 300)
	oldest := enqueueEnvelopeForLifecycleTestAt(t, "envelopes", "claim-oldest", "ciphertext-oldest", 100)
	middle := enqueueEnvelopeForLifecycleTestAt(t, "envelopes", "claim-middle", "ciphertext-middle", 200)

	next, err := ExecuteSignalOutboxClaimNext(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimNextConfig, *contracts.OutboxClaimNextInput]{
		Config: &contracts.OutboxClaimNextConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxClaimNextInput{
			ClaimantRef:     "worker://claim-next",
			LeaseId:         "claim-next-1",
			Status:          "queued",
			RequestedAtUnix: 400,
		},
	})
	if err != nil {
		t.Fatalf("claim next: %v", err)
	}
	if next.Output.GetEnvelopeRef() != oldest.Output.GetEnvelopeRef() {
		t.Fatalf("claim next envelope_ref = %q, want oldest %q", next.Output.GetEnvelopeRef(), oldest.Output.GetEnvelopeRef())
	}
	if next.Output.GetStatus() != "claimed" || next.Output.GetLeaseRef() == "" {
		t.Fatalf("claim next output = %+v", next.Output)
	}
	if string(next.Output.GetEnvelope().GetCiphertext()) != "ciphertext-oldest" {
		t.Fatalf("claim next ciphertext = %q", next.Output.GetEnvelope().GetCiphertext())
	}

	batch, err := ExecuteSignalOutboxClaimBatch(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimBatchConfig, *contracts.OutboxClaimBatchInput]{
		Config: &contracts.OutboxClaimBatchConfig{StoreRef: "envelopes", MaxItems: 2},
		Input: &contracts.OutboxClaimBatchInput{
			ClaimantRef:     "worker://claim-batch",
			LeaseId:         "claim-batch-1",
			Status:          "queued",
			Limit:           2,
			RequestedAtUnix: 401,
		},
	})
	if err != nil {
		t.Fatalf("claim batch: %v", err)
	}
	if batch.Output.GetClaimedCount() != 2 || len(batch.Output.GetItems()) != 2 {
		t.Fatalf("claim batch output = %+v", batch.Output)
	}
	if got, want := batch.Output.GetItems()[0].GetEnvelopeRef(), middle.Output.GetEnvelopeRef(); got != want {
		t.Fatalf("claim batch[0] = %q, want middle %q", got, want)
	}
	if got, want := batch.Output.GetItems()[1].GetEnvelopeRef(), newer.Output.GetEnvelopeRef(); got != want {
		t.Fatalf("claim batch[1] = %q, want newer %q", got, want)
	}
	for _, item := range batch.Output.GetItems() {
		if item.GetEnvelope() == nil || item.GetLeaseRef() == "" || item.GetStatus() != "claimed" {
			t.Fatalf("batch item missing claimed envelope/lease: %+v", item)
		}
	}
}

func TestEnvelopeStoreClaimNextRejectsTerminalAndClaimedStatusFilters(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	store, err := newEnvelopeStoreModule("envelopes", &contracts.EnvelopeStoreConfig{StoreRef: "envelopes", Backend: "memory"})
	if err != nil {
		t.Fatalf("newEnvelopeStoreModule: %v", err)
	}
	if err := store.Init(); err != nil {
		t.Fatalf("store init: %v", err)
	}
	outbox := enqueueEnvelopeForLifecycleTest(t, "envelopes", "claim-status", "ciphertext-status")
	claimed, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input:  &contracts.OutboxClaimInput{EnvelopeRef: outbox.Output.GetEnvelopeRef(), ClaimantRef: "worker://existing", LeaseId: "existing"},
	})
	if err != nil {
		t.Fatalf("claim fixture: %v", err)
	}
	if _, err := ExecuteSignalOutboxAck(context.Background(), sdk.TypedStepRequest[*contracts.OutboxAckConfig, *contracts.OutboxAckInput]{
		Config: &contracts.OutboxAckConfig{StoreRef: "envelopes"},
		Input:  &contracts.OutboxAckInput{EnvelopeRef: claimed.Output.GetEnvelopeRef(), LeaseRef: claimed.Output.GetLeaseRef(), AckedByRef: "worker://existing"},
	}); err != nil {
		t.Fatalf("ack fixture: %v", err)
	}
	for _, status := range []string{"claimed", "acked", "dead_lettered", "received"} {
		if _, err := ExecuteSignalOutboxClaimNext(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimNextConfig, *contracts.OutboxClaimNextInput]{
			Config: &contracts.OutboxClaimNextConfig{StoreRef: "envelopes"},
			Input:  &contracts.OutboxClaimNextInput{ClaimantRef: "worker://bad", LeaseId: "bad-" + status, Status: status},
		}); err == nil {
			t.Fatalf("outbox claim-next accepted unsupported status %q", status)
		}
	}

	inbox := receiveEnvelopeForInboxLifecycleTest(t, "envelopes", "claim-inbox-status", "ciphertext-inbox")
	claimedInbox, err := ExecuteSignalInboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.InboxClaimConfig, *contracts.InboxClaimInput]{
		Config: &contracts.InboxClaimConfig{StoreRef: "envelopes"},
		Input:  &contracts.InboxClaimInput{EnvelopeRef: inbox.Output.GetEnvelopeRef(), ClaimantRef: "worker://inbox", LeaseId: "inbox-existing"},
	})
	if err != nil {
		t.Fatalf("claim inbox fixture: %v", err)
	}
	if _, err := ExecuteSignalInboxAck(context.Background(), sdk.TypedStepRequest[*contracts.InboxAckConfig, *contracts.InboxAckInput]{
		Config: &contracts.InboxAckConfig{StoreRef: "envelopes"},
		Input:  &contracts.InboxAckInput{EnvelopeRef: claimedInbox.Output.GetEnvelopeRef(), LeaseRef: claimedInbox.Output.GetLeaseRef(), AckedByRef: "worker://inbox"},
	}); err != nil {
		t.Fatalf("ack inbox fixture: %v", err)
	}
	for _, status := range []string{"queued", "claimed", "acked", "dead_lettered"} {
		if _, err := ExecuteSignalInboxClaimNext(context.Background(), sdk.TypedStepRequest[*contracts.InboxClaimNextConfig, *contracts.InboxClaimNextInput]{
			Config: &contracts.InboxClaimNextConfig{StoreRef: "envelopes"},
			Input:  &contracts.InboxClaimNextInput{ClaimantRef: "worker://bad-inbox", LeaseId: "bad-inbox-" + status, Status: status},
		}); err == nil {
			t.Fatalf("inbox claim-next accepted unsupported status %q", status)
		}
	}
}

func TestEnvelopeStoreClaimBatchIsAllOrNothingAndFiltersMaxAttempts(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	store, err := newEnvelopeStoreModule("envelopes", &contracts.EnvelopeStoreConfig{StoreRef: "envelopes", Backend: "memory"})
	if err != nil {
		t.Fatalf("newEnvelopeStoreModule: %v", err)
	}
	if err := store.Init(); err != nil {
		t.Fatalf("store init: %v", err)
	}
	first := enqueueEnvelopeForLifecycleTestAt(t, "envelopes", "claim-attempt-1", "ciphertext-1", 100)
	second := enqueueEnvelopeForLifecycleTestAt(t, "envelopes", "claim-attempt-2", "ciphertext-2", 200)
	claimed, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input:  &contracts.OutboxClaimInput{EnvelopeRef: first.Output.GetEnvelopeRef(), ClaimantRef: "worker://attempt", LeaseId: "attempt-lease"},
	})
	if err != nil {
		t.Fatalf("claim fixture: %v", err)
	}
	if _, err := ExecuteSignalOutboxRelease(context.Background(), sdk.TypedStepRequest[*contracts.OutboxReleaseConfig, *contracts.OutboxReleaseInput]{
		Config: &contracts.OutboxReleaseConfig{StoreRef: "envelopes"},
		Input:  &contracts.OutboxReleaseInput{EnvelopeRef: claimed.Output.GetEnvelopeRef(), LeaseRef: claimed.Output.GetLeaseRef(), ReleasedByRef: "worker://attempt", LastErrorRef: "error://temporary"},
	}); err != nil {
		t.Fatalf("release fixture: %v", err)
	}

	batch, err := ExecuteSignalOutboxClaimBatch(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimBatchConfig, *contracts.OutboxClaimBatchInput]{
		Config: &contracts.OutboxClaimBatchConfig{StoreRef: "envelopes", MaxItems: 10},
		Input:  &contracts.OutboxClaimBatchInput{ClaimantRef: "worker://batch", LeaseId: "batch-attempt", Status: "queued", Limit: 2, MaxAttempts: 1},
	})
	if err != nil {
		t.Fatalf("claim batch with max attempts: %v", err)
	}
	if batch.Output.GetClaimedCount() != 1 || len(batch.Output.GetItems()) != 1 || batch.Output.GetItems()[0].GetEnvelopeRef() != second.Output.GetEnvelopeRef() {
		t.Fatalf("max-attempt batch = %+v, want only second queued record", batch.Output)
	}

	if _, err := ExecuteSignalOutboxClaimBatch(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimBatchConfig, *contracts.OutboxClaimBatchInput]{
		Config: &contracts.OutboxClaimBatchConfig{StoreRef: "envelopes", MaxItems: 10},
		Input:  &contracts.OutboxClaimBatchInput{ClaimantRef: "worker://bad", LeaseId: "bad", Status: "queued", Limit: 2, EnvelopeRefs: []string{first.Output.GetEnvelopeRef(), "missing://envelope"}},
	}); err == nil {
		t.Fatal("claim batch accepted a missing explicit envelope ref")
	}
	status, err := ExecuteSignalEnvelopeStatus(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopeStatusConfig, *contracts.EnvelopeStatusInput]{
		Config: &contracts.EnvelopeStatusConfig{StoreRef: "envelopes"},
		Input:  &contracts.EnvelopeStatusInput{Queue: "outbox", Status: "queued", Limit: 10},
	})
	if err != nil {
		t.Fatalf("status after failed batch: %v", err)
	}
	if status.Output.GetCount() != 1 || status.Output.GetItems()[0].GetEnvelopeRef() != first.Output.GetEnvelopeRef() {
		t.Fatalf("failed explicit batch mutated queue unexpectedly: %+v", status.Output)
	}
}

func enqueueEnvelopeForLifecycleTest(t *testing.T, storeRef, idempotencyKey, ciphertext string) *sdk.TypedStepResult[*contracts.OutboxEnqueueOutput] {
	t.Helper()
	return enqueueEnvelopeForLifecycleTestAt(t, storeRef, idempotencyKey, ciphertext, 0)
}

func enqueueEnvelopeForLifecycleTestAt(t *testing.T, storeRef, idempotencyKey, ciphertext string, requestedAtUnix int64) *sdk.TypedStepResult[*contracts.OutboxEnqueueOutput] {
	t.Helper()
	enqueued, err := ExecuteSignalOutboxEnqueue(context.Background(), sdk.TypedStepRequest[*contracts.OutboxEnqueueConfig, *contracts.OutboxEnqueueInput]{
		Config: &contracts.OutboxEnqueueConfig{StoreRef: storeRef},
		Input: &contracts.OutboxEnqueueInput{
			Envelope: &contracts.SignalEnvelope{
				SenderId:          "sender@example.test",
				SenderDeviceId:    1,
				RecipientId:       "recipient@example.test",
				RecipientDeviceId: 1,
				MessageType:       "signal",
				Ciphertext:        []byte(ciphertext),
			},
			SenderRef:       "principal://sender",
			RecipientRef:    "principal://recipient",
			CustodyRef:      "custody://sender/device-1",
			AuthzRef:        "authz://send/1",
			MessageRef:      "message://" + idempotencyKey,
			IdempotencyKey:  idempotencyKey,
			RequestedAtUnix: requestedAtUnix,
		},
	})
	if err != nil {
		t.Fatalf("enqueue lifecycle fixture: %v", err)
	}
	return enqueued
}

func receiveEnvelopeForInboxLifecycleTest(t *testing.T, storeRef, idempotencyKey, ciphertext string) *sdk.TypedStepResult[*contracts.InboxReceiveOutput] {
	t.Helper()
	received, err := ExecuteSignalInboxReceive(context.Background(), sdk.TypedStepRequest[*contracts.InboxReceiveConfig, *contracts.InboxReceiveInput]{
		Config: &contracts.InboxReceiveConfig{StoreRef: storeRef},
		Input: &contracts.InboxReceiveInput{
			Envelope: &contracts.SignalEnvelope{
				SenderId:          "sender@example.test",
				SenderDeviceId:    1,
				RecipientId:       "recipient@example.test",
				RecipientDeviceId: 1,
				MessageType:       "signal",
				Ciphertext:        []byte(ciphertext),
			},
			RecipientRef:    "principal://recipient",
			IdempotencyKey:  idempotencyKey,
			RequestedAtUnix: 99,
		},
	})
	if err != nil {
		t.Fatalf("receive inbox fixture: %v", err)
	}
	return received
}

func batchEnvelopeItemForTest(idempotencyKey, senderRef, recipientRef, messageRef string) *contracts.OutboxEnqueueBatchItem {
	return &contracts.OutboxEnqueueBatchItem{
		Envelope: &contracts.SignalEnvelope{
			SenderId:          "sender@example.test",
			SenderDeviceId:    1,
			RecipientId:       strings.TrimPrefix(recipientRef, "principal://") + "@example.test",
			RecipientDeviceId: 1,
			MessageType:       "signal",
			Ciphertext:        []byte("ciphertext-" + idempotencyKey),
		},
		MessageRef:     messageRef,
		SenderRef:      senderRef,
		RecipientRef:   recipientRef,
		CustodyRef:     "custody://sender/device-1",
		AuthzRef:       "authz://send/" + idempotencyKey,
		IdempotencyKey: idempotencyKey,
	}
}

func deadLetterEnvelopeForRecoveryTest(t *testing.T, storeRef, idempotencyKey, ciphertext string) (*sdk.TypedStepResult[*contracts.OutboxDeadLetterOutput], string) {
	t.Helper()
	enqueued := enqueueEnvelopeForLifecycleTest(t, storeRef, idempotencyKey, ciphertext)
	claim, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: storeRef},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: enqueued.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox",
			LeaseId:     idempotencyKey + "-lease",
		},
	})
	if err != nil {
		t.Fatalf("claim dead-letter fixture: %v", err)
	}
	released, err := ExecuteSignalOutboxRelease(context.Background(), sdk.TypedStepRequest[*contracts.OutboxReleaseConfig, *contracts.OutboxReleaseInput]{
		Config: &contracts.OutboxReleaseConfig{StoreRef: storeRef},
		Input: &contracts.OutboxReleaseInput{
			EnvelopeRef:   claim.Output.GetEnvelopeRef(),
			LeaseRef:      claim.Output.GetLeaseRef(),
			ReleasedByRef: "worker://signal/outbox",
			LastErrorRef:  "error://temporary/" + idempotencyKey,
		},
	})
	if err != nil {
		t.Fatalf("release dead-letter fixture: %v", err)
	}
	claimAgain, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: storeRef},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: released.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://signal/outbox",
			LeaseId:     idempotencyKey + "-dead-letter",
		},
	})
	if err != nil {
		t.Fatalf("claim dead-letter retry fixture: %v", err)
	}
	dead, err := ExecuteSignalOutboxDeadLetter(context.Background(), sdk.TypedStepRequest[*contracts.OutboxDeadLetterConfig, *contracts.OutboxDeadLetterInput]{
		Config: &contracts.OutboxDeadLetterConfig{StoreRef: storeRef},
		Input: &contracts.OutboxDeadLetterInput{
			EnvelopeRef:       claimAgain.Output.GetEnvelopeRef(),
			LeaseRef:          claimAgain.Output.GetLeaseRef(),
			DeadLetteredByRef: "worker://signal/outbox",
			ReasonRef:         "reason://dead-letter/" + idempotencyKey,
			RequestedAtUnix:   700,
		},
	})
	if err != nil {
		t.Fatalf("dead-letter fixture: %v", err)
	}
	return dead, claimAgain.Output.GetLeaseRef()
}

func assertStatusContainsEnvelope(t *testing.T, storeRef, envelopeRef string) {
	t.Helper()
	status, err := ExecuteSignalEnvelopeStatus(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopeStatusConfig, *contracts.EnvelopeStatusInput]{
		Config: &contracts.EnvelopeStatusConfig{StoreRef: storeRef},
		Input:  &contracts.EnvelopeStatusInput{EnvelopeRef: envelopeRef},
	})
	if err != nil {
		t.Fatalf("status contains %q: %v", envelopeRef, err)
	}
	if status.Output.GetCount() == 0 {
		t.Fatalf("status omitted %q", envelopeRef)
	}
}

func assertStatusOmitsEnvelope(t *testing.T, storeRef, envelopeRef string) {
	t.Helper()
	status, err := ExecuteSignalEnvelopeStatus(context.Background(), sdk.TypedStepRequest[*contracts.EnvelopeStatusConfig, *contracts.EnvelopeStatusInput]{
		Config: &contracts.EnvelopeStatusConfig{StoreRef: storeRef},
		Input:  &contracts.EnvelopeStatusInput{EnvelopeRef: envelopeRef},
	})
	if err != nil {
		t.Fatalf("status omits %q: %v", envelopeRef, err)
	}
	if status.Output.GetCount() != 0 {
		t.Fatalf("status still includes %q: %+v", envelopeRef, status.Output)
	}
}

func assertSQLiteSnapshotDoesNotContain(t *testing.T, storagePath string, disallowed ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", storagePath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()
	var stateJSON string
	if err := db.QueryRow(`SELECT state_json FROM signal_envelope_store_snapshots WHERE store_ref = ?`, "sqlite-envelopes").Scan(&stateJSON); err != nil {
		t.Fatalf("read sqlite snapshot: %v", err)
	}
	for _, value := range disallowed {
		if strings.Contains(stateJSON, value) {
			t.Fatalf("sqlite snapshot exposed %q: %s", value, stateJSON)
		}
	}
}

func singleObjectEnvelopeSnapshotPath(t *testing.T, storagePath string) string {
	t.Helper()
	var paths []string
	root := filepath.Join(storagePath, "envelopes")
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && entry.Name() == "snapshot.json" {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk object envelope snapshots: %v", err)
	}
	if len(paths) != 1 {
		t.Fatalf("snapshot paths = %v, want exactly one", paths)
	}
	return paths[0]
}

func assertObjectEnvelopeStoreDoesNotContain(t *testing.T, storagePath string, disallowed ...string) {
	t.Helper()
	path := singleObjectEnvelopeSnapshotPath(t, storagePath)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read object envelope snapshot: %v", err)
	}
	for _, value := range disallowed {
		if strings.Contains(string(raw), value) {
			t.Fatalf("object envelope snapshot exposed %q: %s", value, raw)
		}
	}
	if !strings.Contains(string(raw), `"backend": "object_store"`) || !strings.Contains(string(raw), `"checksum": "sha256:`) {
		t.Fatalf("object envelope snapshot missing backend/checksum metadata: %s", raw)
	}
}

func assertStatusOutputDoesNotContain(t *testing.T, output *contracts.EnvelopeStatusOutput, disallowed ...string) {
	t.Helper()
	raw, err := json.Marshal(output)
	if err != nil {
		t.Fatalf("marshal status output: %v", err)
	}
	for _, value := range disallowed {
		if strings.Contains(string(raw), value) {
			t.Fatalf("status output exposed %q: %s", value, raw)
		}
	}
}

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

type envelopeHTTPStoreFake struct {
	server                    *httptest.Server
	token                     string
	snapshot                  json.RawMessage
	generationRef             string
	forceConflict             bool
	malformedSnapshot         bool
	authSeen                  int
	previousGenerationMatched bool
}

func newEnvelopeHTTPStoreFake(t *testing.T, token string) *envelopeHTTPStoreFake {
	t.Helper()
	f := &envelopeHTTPStoreFake{token: token}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.server.Close)
	return f
}

func (f *envelopeHTTPStoreFake) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Signal-Envelope-Store") != f.token {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	f.authSeen++
	if r.URL.Path != "/snapshot" || r.URL.Query().Get("store_ref") != "http-envelopes" {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		if f.malformedSnapshot {
			_, _ = w.Write([]byte(`{"status":"ok","generation_ref":"bad","snapshot":{"schema_version":1,"store_ref":"http-envelopes","checksum":"sha256:bad","state":{"version":1,"outbox":{},"inbox":{}}}}`))
			return
		}
		if len(f.snapshot) == 0 {
			_, _ = w.Write([]byte(`{"status":"not_found","generation_ref":""}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok","generation_ref":` + quoteJSON(f.generationRef) + `,"snapshot":` + string(f.snapshot) + `}`))
	case http.MethodPut:
		var req struct {
			StoreRef              string          `json:"store_ref"`
			PreviousGenerationRef string          `json:"previous_generation_ref"`
			Snapshot              json.RawMessage `json:"snapshot"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if req.StoreRef != "http-envelopes" {
			http.Error(w, "wrong store", http.StatusBadRequest)
			return
		}
		if req.PreviousGenerationRef == f.generationRef {
			f.previousGenerationMatched = true
		}
		if f.forceConflict || req.PreviousGenerationRef != f.generationRef {
			http.Error(w, "generation conflict", http.StatusConflict)
			return
		}
		f.snapshot = append(f.snapshot[:0], req.Snapshot...)
		f.generationRef = "generation-1"
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","generation_ref":"generation-1"}`))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func assertHTTPEnvelopeSnapshotDoesNotContain(t *testing.T, fake *envelopeHTTPStoreFake, disallowed ...string) {
	t.Helper()
	if len(fake.snapshot) == 0 {
		t.Fatal("fake HTTP store has no snapshot")
	}
	for _, value := range disallowed {
		if strings.Contains(string(fake.snapshot), value) {
			t.Fatalf("HTTP envelope snapshot exposed %q: %s", value, fake.snapshot)
		}
	}
	if !strings.Contains(string(fake.snapshot), `"checksum":"sha256:`) {
		t.Fatalf("HTTP envelope snapshot missing checksum: %s", fake.snapshot)
	}
}
