package internal

import (
	"bytes"
	"context"
	"database/sql"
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

func enqueueEnvelopeForLifecycleTest(t *testing.T, storeRef, idempotencyKey, ciphertext string) *sdk.TypedStepResult[*contracts.OutboxEnqueueOutput] {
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
			SenderRef:      "principal://sender",
			RecipientRef:   "principal://recipient",
			CustodyRef:     "custody://sender/device-1",
			AuthzRef:       "authz://send/1",
			IdempotencyKey: idempotencyKey,
		},
	})
	if err != nil {
		t.Fatalf("enqueue lifecycle fixture: %v", err)
	}
	return enqueued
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
