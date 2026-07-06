package internal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

func TestSignalOutboxHandoffClaimsAndPacksTransportPayload(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	t.Setenv("SIGNAL_TRANSPORT_TEST_HMAC", "test-hmac-secret")
	registerEnvelopeStoreForTransportTest(t)
	enqueued := enqueueEnvelopeForLifecycleTest(t, "envelopes", "handoff-1", "ciphertext-only")

	result, err := ExecuteSignalOutboxHandoff(context.Background(), sdk.TypedStepRequest[*contracts.OutboxHandoffConfig, *contracts.OutboxHandoffInput]{
		Config: &contracts.OutboxHandoffConfig{
			StoreRef:           "envelopes",
			TransportRef:       "transport://scenario/http",
			SubjectRef:         "subject://space/general",
			IntegritySecretEnv: "SIGNAL_TRANSPORT_TEST_HMAC",
			ProductionPolicy:   true,
		},
		Input: &contracts.OutboxHandoffInput{
			EnvelopeRef:     enqueued.Output.GetEnvelopeRef(),
			ClaimantRef:     "worker://signal/transport",
			LeaseId:         "handoff-lease-1",
			DeliveryId:      "delivery-1",
			RequestedAtUnix: 1000,
			ExpiresAtUnix:   2000,
		},
	})
	if err != nil {
		t.Fatalf("handoff: %v", err)
	}
	out := result.Output
	if out.GetStatus() != "claimed" || out.GetLeaseRef() == "" {
		t.Fatalf("handoff lifecycle output = %+v", out)
	}
	if out.GetDeliveryRef() != "delivery-1" {
		t.Fatalf("delivery ref = %q", out.GetDeliveryRef())
	}
	if out.GetTransportRef() != "transport://scenario/http" || out.GetSubjectRef() != "subject://space/general" {
		t.Fatalf("route refs = %q %q", out.GetTransportRef(), out.GetSubjectRef())
	}
	payloadJSON := out.GetTransportPayloadJson()
	if payloadJSON == "" {
		t.Fatal("transport payload json is empty")
	}
	payloadHash := sha256.Sum256([]byte(payloadJSON))
	if got := out.GetPayloadSha256(); got != hex.EncodeToString(payloadHash[:]) {
		t.Fatalf("payload sha256 = %q, want hash of payload json", got)
	}
	for _, disallowed := range []string{"private workflow message", "test-hmac-secret", "custody://sender/device-1"} {
		if strings.Contains(payloadJSON, disallowed) {
			t.Fatalf("transport payload exposed %q: %s", disallowed, payloadJSON)
		}
	}

	var payload map[string]any
	if err := json.Unmarshal([]byte(payloadJSON), &payload); err != nil {
		t.Fatalf("decode payload json: %v", err)
	}
	if payload["schema_version"] != "signal.transport_envelope.v1" {
		t.Fatalf("schema_version = %v", payload["schema_version"])
	}
	if payload["payload_mac"] == "" || payload["envelope_sha256"] == "" {
		t.Fatalf("payload lacks integrity fields: %s", payloadJSON)
	}
	if payload["envelope_ref"] != enqueued.Output.GetEnvelopeRef() || payload["lease_ref"] != out.GetLeaseRef() {
		t.Fatalf("payload refs do not match output: %s", payloadJSON)
	}

	if _, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input: &contracts.OutboxClaimInput{
			EnvelopeRef: enqueued.Output.GetEnvelopeRef(),
			ClaimantRef: "worker://second",
			LeaseId:     "second-lease",
		},
	}); err == nil {
		t.Fatal("handoff did not claim the outbox record")
	}
}

func TestSignalOutboxHandoffRequiresProductionIntegrity(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	registerEnvelopeStoreForTransportTest(t)
	enqueued := enqueueEnvelopeForLifecycleTest(t, "envelopes", "handoff-prod", "ciphertext-only")

	_, err := ExecuteSignalOutboxHandoff(context.Background(), sdk.TypedStepRequest[*contracts.OutboxHandoffConfig, *contracts.OutboxHandoffInput]{
		Config: &contracts.OutboxHandoffConfig{
			StoreRef:         "envelopes",
			TransportRef:     "transport://scenario/http",
			SubjectRef:       "subject://space/general",
			ProductionPolicy: true,
		},
		Input: &contracts.OutboxHandoffInput{
			EnvelopeRef:     enqueued.Output.GetEnvelopeRef(),
			ClaimantRef:     "worker://signal/transport",
			LeaseId:         "handoff-prod",
			RequestedAtUnix: 1000,
			ExpiresAtUnix:   2000,
		},
	})
	if err == nil || !strings.Contains(err.Error(), "integrity_secret_env") {
		t.Fatalf("handoff error = %v, want integrity_secret_env requirement", err)
	}
}

func TestSignalOutboxHandoffRejectsMissingRefs(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	registerEnvelopeStoreForTransportTest(t)

	_, err := ExecuteSignalOutboxHandoff(context.Background(), sdk.TypedStepRequest[*contracts.OutboxHandoffConfig, *contracts.OutboxHandoffInput]{
		Config: &contracts.OutboxHandoffConfig{StoreRef: "envelopes"},
		Input:  &contracts.OutboxHandoffInput{},
	})
	if err == nil || !strings.Contains(err.Error(), "envelope_ref") {
		t.Fatalf("handoff error = %v, want missing envelope_ref", err)
	}
}

func registerEnvelopeStoreForTransportTest(t *testing.T) {
	t.Helper()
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
}
