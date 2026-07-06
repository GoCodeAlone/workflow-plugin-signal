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

func TestSignalTransportAdmitAcceptsValidPayloadIntoInbox(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	t.Setenv("SIGNAL_TRANSPORT_TEST_HMAC", "test-hmac-secret")
	registerEnvelopeStoreForTransportTest(t)
	handoff := handoffEnvelopeForTransportTest(t, "admit-valid", 1000, 2000, "SIGNAL_TRANSPORT_TEST_HMAC", true)

	result, err := ExecuteSignalTransportAdmit(context.Background(), sdk.TypedStepRequest[*contracts.TransportAdmitConfig, *contracts.TransportAdmitInput]{
		Config: &contracts.TransportAdmitConfig{
			StoreRef:             "envelopes",
			ExpectedTransportRef: "transport://scenario/http",
			ExpectedSubjectRef:   "subject://space/general",
			ExpectedRecipientRef: "principal://recipient",
			IntegritySecretEnv:   "SIGNAL_TRANSPORT_TEST_HMAC",
			ProductionPolicy:     true,
		},
		Input: &contracts.TransportAdmitInput{
			TransportPayloadJson: handoff.Output.GetTransportPayloadJson(),
			RequestedAtUnix:      1001,
			IdempotencyKey:       "receive-admit-valid",
		},
	})
	if err != nil {
		t.Fatalf("admit: %v", err)
	}
	if result.Output.GetStatus() != "received" {
		t.Fatalf("admit output = %+v", result.Output)
	}
	if result.Output.GetEnvelopeRef() != handoff.Output.GetEnvelopeRef() {
		t.Fatalf("admit envelope_ref = %q, want %q", result.Output.GetEnvelopeRef(), handoff.Output.GetEnvelopeRef())
	}
	store, err := lookupSignalEnvelopeStore("envelopes")
	if err != nil {
		t.Fatalf("lookup store: %v", err)
	}
	record, err := store.inbox(result.Output.GetEnvelopeRef(), "")
	if err != nil {
		t.Fatalf("admitted inbox record missing: %v", err)
	}
	if string(record.Envelope.GetCiphertext()) != "ciphertext-only" {
		t.Fatalf("admitted ciphertext = %q", record.Envelope.GetCiphertext())
	}
}

func TestSignalTransportAdmitRejectsInvalidPayloadsWithoutInboxMutation(t *testing.T) {
	tests := []struct {
		name          string
		prepare       func(t *testing.T) *sdk.TypedStepResult[*contracts.OutboxHandoffOutput]
		mutatePayload func(t *testing.T, payload string) string
		config        *contracts.TransportAdmitConfig
		input         *contracts.TransportAdmitInput
	}{
		{
			name:    "route mismatch",
			prepare: validHandoffForAdmitNegative,
			config: &contracts.TransportAdmitConfig{
				StoreRef:             "envelopes",
				ExpectedTransportRef: "transport://other",
				ExpectedSubjectRef:   "subject://space/general",
				ExpectedRecipientRef: "principal://recipient",
				IntegritySecretEnv:   "SIGNAL_TRANSPORT_TEST_HMAC",
				ProductionPolicy:     true,
			},
		},
		{
			name:    "wrong recipient",
			prepare: validHandoffForAdmitNegative,
			config: &contracts.TransportAdmitConfig{
				StoreRef:             "envelopes",
				ExpectedTransportRef: "transport://scenario/http",
				ExpectedSubjectRef:   "subject://space/general",
				ExpectedRecipientRef: "principal://other",
				IntegritySecretEnv:   "SIGNAL_TRANSPORT_TEST_HMAC",
				ProductionPolicy:     true,
			},
		},
		{
			name:    "wrong secret",
			prepare: validHandoffForAdmitNegative,
			config: &contracts.TransportAdmitConfig{
				StoreRef:             "envelopes",
				ExpectedTransportRef: "transport://scenario/http",
				ExpectedSubjectRef:   "subject://space/general",
				ExpectedRecipientRef: "principal://recipient",
				IntegritySecretEnv:   "SIGNAL_TRANSPORT_BAD_HMAC",
				ProductionPolicy:     true,
			},
		},
		{
			name: "expired payload",
			prepare: func(t *testing.T) *sdk.TypedStepResult[*contracts.OutboxHandoffOutput] {
				return handoffEnvelopeForTransportTest(t, "admit-expired", 1000, 1001, "SIGNAL_TRANSPORT_TEST_HMAC", true)
			},
			config: validAdmitConfig(),
			input:  &contracts.TransportAdmitInput{RequestedAtUnix: 1002},
		},
		{
			name:    "bad checksum",
			prepare: validHandoffForAdmitNegative,
			mutatePayload: func(t *testing.T, payload string) string {
				t.Helper()
				return mutateTransportPayloadForTest(t, payload, func(fields map[string]any) {
					fields["envelope_sha256"] = "bad"
				})
			},
			config: validAdmitConfig(),
		},
		{
			name: "missing production hmac",
			prepare: func(t *testing.T) *sdk.TypedStepResult[*contracts.OutboxHandoffOutput] {
				return handoffEnvelopeForTransportTest(t, "admit-missing-hmac", 1000, 2000, "", false)
			},
			config: validAdmitConfig(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Cleanup(resetServiceTestState)
			t.Setenv("SIGNAL_TRANSPORT_TEST_HMAC", "test-hmac-secret")
			t.Setenv("SIGNAL_TRANSPORT_BAD_HMAC", "different-secret")
			registerEnvelopeStoreForTransportTest(t)
			handoff := tt.prepare(t)
			payload := handoff.Output.GetTransportPayloadJson()
			if tt.mutatePayload != nil {
				payload = tt.mutatePayload(t, payload)
			}
			in := tt.input
			if in == nil {
				in = &contracts.TransportAdmitInput{RequestedAtUnix: 1001}
			} else {
				in = protoCloneTransportAdmitInput(in)
			}
			in.TransportPayloadJson = payload
			_, err := ExecuteSignalTransportAdmit(context.Background(), sdk.TypedStepRequest[*contracts.TransportAdmitConfig, *contracts.TransportAdmitInput]{
				Config: tt.config,
				Input:  in,
			})
			if err == nil {
				t.Fatal("admit accepted invalid payload")
			}
			assertNoInboxRecordForTransportTest(t, handoff.Output.GetEnvelopeRef())
		})
	}
}

func TestSignalTransportReceiptIssueAndVerifyGatesAck(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	t.Setenv("SIGNAL_TRANSPORT_TEST_HMAC", "test-hmac-secret")
	registerEnvelopeStoreForTransportTest(t)
	handoff := handoffEnvelopeForTransportTest(t, "receipt-valid", 1000, 2000, "SIGNAL_TRANSPORT_TEST_HMAC", true)
	admit, err := ExecuteSignalTransportAdmit(context.Background(), sdk.TypedStepRequest[*contracts.TransportAdmitConfig, *contracts.TransportAdmitInput]{
		Config: validAdmitConfig(),
		Input: &contracts.TransportAdmitInput{
			TransportPayloadJson: handoff.Output.GetTransportPayloadJson(),
			RequestedAtUnix:      1001,
		},
	})
	if err != nil {
		t.Fatalf("admit: %v", err)
	}
	issued, err := ExecuteSignalTransportReceiptIssue(context.Background(), sdk.TypedStepRequest[*contracts.TransportReceiptIssueConfig, *contracts.TransportReceiptIssueInput]{
		Config: &contracts.TransportReceiptIssueConfig{
			IntegritySecretEnv: "SIGNAL_TRANSPORT_TEST_HMAC",
			ProductionPolicy:   true,
			KeyIdRef:           "receipt-key://v1",
		},
		Input: &contracts.TransportReceiptIssueInput{
			TransportPayloadJson: handoff.Output.GetTransportPayloadJson(),
			ReceivedEnvelopeRef:  admit.Output.GetEnvelopeRef(),
			Status:               "received",
			IssuedByRef:          "worker://signal/transport/recipient",
			Nonce:                "receipt-nonce-1",
			RequestedAtUnix:      1002,
		},
	})
	if err != nil {
		t.Fatalf("issue receipt: %v", err)
	}
	if issued.Output.GetReceiptRef() == "" || issued.Output.GetReceiptJson() == "" || issued.Output.GetReceipt().GetPayloadMac() == "" {
		t.Fatalf("receipt issue output = %+v", issued.Output)
	}
	verified, err := ExecuteSignalTransportReceiptVerify(context.Background(), sdk.TypedStepRequest[*contracts.TransportReceiptVerifyConfig, *contracts.TransportReceiptVerifyInput]{
		Config: &contracts.TransportReceiptVerifyConfig{
			IntegritySecretEnv: "SIGNAL_TRANSPORT_TEST_HMAC",
			ProductionPolicy:   true,
			MaxAgeSeconds:      60,
		},
		Input: &contracts.TransportReceiptVerifyInput{
			ReceiptJson:          issued.Output.GetReceiptJson(),
			TransportPayloadJson: handoff.Output.GetTransportPayloadJson(),
			ExpectedTransportRef: "transport://scenario/http",
			ExpectedSubjectRef:   "subject://space/general",
			ExpectedRecipientRef: "principal://recipient",
			ExpectedEnvelopeRef:  handoff.Output.GetEnvelopeRef(),
			ExpectedStatus:       "received",
			ExpectedKeyIdRef:     "receipt-key://v1",
			ReplayCacheRef:       "replay-cache://scenario/receipts",
			RequestedAtUnix:      1003,
		},
	})
	if err != nil {
		t.Fatalf("verify receipt: %v", err)
	}
	if !verified.Output.GetVerified() || verified.Output.GetReceiptRef() != issued.Output.GetReceiptRef() {
		t.Fatalf("verify output = %+v", verified.Output)
	}
}

func TestSignalTransportReceiptVerifyRejectsTamperStaleWrongSecretAndReplay(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(t *testing.T, fixture *transportReceiptFixture) *contracts.TransportReceiptVerifyInput
	}{
		{
			name: "tampered receipt status",
			mutate: func(t *testing.T, fixture *transportReceiptFixture) *contracts.TransportReceiptVerifyInput {
				t.Helper()
				in := fixture.verifyInput()
				in.ReceiptJson = mutateTransportPayloadForTest(t, in.GetReceiptJson(), func(fields map[string]any) {
					fields["status"] = "tampered"
				})
				return in
			},
		},
		{
			name: "wrong route",
			mutate: func(t *testing.T, fixture *transportReceiptFixture) *contracts.TransportReceiptVerifyInput {
				t.Helper()
				in := fixture.verifyInput()
				in.ExpectedTransportRef = "transport://wrong"
				return in
			},
		},
		{
			name: "stale receipt",
			mutate: func(t *testing.T, fixture *transportReceiptFixture) *contracts.TransportReceiptVerifyInput {
				t.Helper()
				in := fixture.verifyInput()
				in.RequestedAtUnix = 2000
				return in
			},
		},
		{
			name: "wrong secret",
			mutate: func(t *testing.T, fixture *transportReceiptFixture) *contracts.TransportReceiptVerifyInput {
				t.Helper()
				in := fixture.verifyInput()
				in.IntegritySecretEnv = "SIGNAL_TRANSPORT_BAD_HMAC"
				return in
			},
		},
		{
			name: "replay",
			mutate: func(t *testing.T, fixture *transportReceiptFixture) *contracts.TransportReceiptVerifyInput {
				t.Helper()
				in := fixture.verifyInput()
				if _, err := ExecuteSignalTransportReceiptVerify(context.Background(), sdk.TypedStepRequest[*contracts.TransportReceiptVerifyConfig, *contracts.TransportReceiptVerifyInput]{
					Config: validReceiptVerifyConfig(),
					Input:  in,
				}); err != nil {
					t.Fatalf("first verify: %v", err)
				}
				return fixture.verifyInput()
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Cleanup(resetServiceTestState)
			t.Setenv("SIGNAL_TRANSPORT_TEST_HMAC", "test-hmac-secret")
			t.Setenv("SIGNAL_TRANSPORT_BAD_HMAC", "different-secret")
			fixture := newTransportReceiptFixture(t)
			_, err := ExecuteSignalTransportReceiptVerify(context.Background(), sdk.TypedStepRequest[*contracts.TransportReceiptVerifyConfig, *contracts.TransportReceiptVerifyInput]{
				Config: validReceiptVerifyConfig(),
				Input:  tt.mutate(t, fixture),
			})
			if err == nil {
				t.Fatal("receipt verify accepted invalid receipt")
			}
		})
	}
}

func TestSignalTransportBatchLifecycleIsAllOrNothingAndCompletesBothQueues(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	t.Setenv("SIGNAL_TRANSPORT_TEST_HMAC", "test-hmac-secret")
	registerEnvelopeStoreForTransportTest(t)
	first := enqueueEnvelopeForLifecycleTest(t, "envelopes", "batch-transport-a", "ciphertext-a")
	second := enqueueEnvelopeForLifecycleTest(t, "envelopes", "batch-transport-b", "ciphertext-b")

	handoff, err := ExecuteSignalOutboxHandoffBatch(context.Background(), sdk.TypedStepRequest[*contracts.OutboxHandoffBatchConfig, *contracts.OutboxHandoffBatchInput]{
		Config: &contracts.OutboxHandoffBatchConfig{
			StoreRef:           "envelopes",
			TransportRef:       "transport://scenario/http",
			SubjectRef:         "subject://space/general",
			IntegritySecretEnv: "SIGNAL_TRANSPORT_TEST_HMAC",
			ProductionPolicy:   true,
			MaxItems:           2,
		},
		Input: &contracts.OutboxHandoffBatchInput{
			Items: []*contracts.OutboxHandoffBatchItem{
				{EnvelopeRef: first.Output.GetEnvelopeRef(), ClaimantRef: "worker://batch", LeaseId: "batch-a", DeliveryId: "delivery://batch/a"},
				{EnvelopeRef: second.Output.GetEnvelopeRef(), ClaimantRef: "worker://batch", LeaseId: "batch-b", DeliveryId: "delivery://batch/b"},
			},
			RequestedAtUnix: 1000,
			ExpiresAtUnix:   2000,
		},
	})
	if err != nil {
		t.Fatalf("handoff batch: %v", err)
	}
	if handoff.Output.GetHandoffCount() != 2 || len(handoff.Output.GetItems()) != 2 {
		t.Fatalf("handoff batch output = %+v", handoff.Output)
	}

	admit, err := ExecuteSignalTransportAdmitBatch(context.Background(), sdk.TypedStepRequest[*contracts.TransportAdmitBatchConfig, *contracts.TransportAdmitBatchInput]{
		Config: &contracts.TransportAdmitBatchConfig{
			StoreRef:             "envelopes",
			ExpectedTransportRef: "transport://scenario/http",
			ExpectedSubjectRef:   "subject://space/general",
			ExpectedRecipientRef: "principal://recipient",
			IntegritySecretEnv:   "SIGNAL_TRANSPORT_TEST_HMAC",
			ProductionPolicy:     true,
			MaxItems:             2,
		},
		Input: &contracts.TransportAdmitBatchInput{
			Items: []*contracts.TransportAdmitBatchItem{
				{TransportPayloadJson: handoff.Output.GetItems()[0].GetTransportPayloadJson(), IdempotencyKey: "admit-batch-a"},
				{TransportPayloadJson: handoff.Output.GetItems()[1].GetTransportPayloadJson(), IdempotencyKey: "admit-batch-b"},
			},
			RequestedAtUnix: 1001,
		},
	})
	if err != nil {
		t.Fatalf("admit batch: %v", err)
	}
	if admit.Output.GetAdmittedCount() != 2 || len(admit.Output.GetItems()) != 2 {
		t.Fatalf("admit batch output = %+v", admit.Output)
	}

	receipts := make([]*contracts.TransportReceiptVerifyBatchItem, 0, 2)
	for i, item := range handoff.Output.GetItems() {
		issued, err := ExecuteSignalTransportReceiptIssue(context.Background(), sdk.TypedStepRequest[*contracts.TransportReceiptIssueConfig, *contracts.TransportReceiptIssueInput]{
			Config: &contracts.TransportReceiptIssueConfig{
				IntegritySecretEnv: "SIGNAL_TRANSPORT_TEST_HMAC",
				ProductionPolicy:   true,
				KeyIdRef:           "receipt-key://v1",
			},
			Input: &contracts.TransportReceiptIssueInput{
				TransportPayloadJson: item.GetTransportPayloadJson(),
				ReceivedEnvelopeRef:  admit.Output.GetItems()[i].GetEnvelopeRef(),
				Status:               "received",
				IssuedByRef:          "worker://signal/transport/recipient",
				Nonce:                "receipt-batch-" + item.GetDeliveryRef(),
				RequestedAtUnix:      1002,
			},
		})
		if err != nil {
			t.Fatalf("issue receipt %d: %v", i, err)
		}
		receipts = append(receipts, &contracts.TransportReceiptVerifyBatchItem{
			ReceiptJson:          issued.Output.GetReceiptJson(),
			TransportPayloadJson: item.GetTransportPayloadJson(),
			ExpectedEnvelopeRef:  item.GetEnvelopeRef(),
			ExpectedStatus:       "received",
		})
	}
	verified, err := ExecuteSignalTransportReceiptVerifyBatch(context.Background(), sdk.TypedStepRequest[*contracts.TransportReceiptVerifyBatchConfig, *contracts.TransportReceiptVerifyBatchInput]{
		Config: &contracts.TransportReceiptVerifyBatchConfig{
			IntegritySecretEnv:   "SIGNAL_TRANSPORT_TEST_HMAC",
			ProductionPolicy:     true,
			MaxAgeSeconds:        60,
			ExpectedTransportRef: "transport://scenario/http",
			ExpectedSubjectRef:   "subject://space/general",
			ExpectedRecipientRef: "principal://recipient",
			ExpectedKeyIdRef:     "receipt-key://v1",
			ReplayCacheRef:       "replay-cache://scenario/batch-receipts",
			MaxItems:             2,
		},
		Input: &contracts.TransportReceiptVerifyBatchInput{
			Items:           receipts,
			RequestedAtUnix: 1003,
		},
	})
	if err != nil {
		t.Fatalf("verify receipt batch: %v", err)
	}
	if verified.Output.GetVerifiedCount() != 2 {
		t.Fatalf("verify batch output = %+v", verified.Output)
	}

	acked, err := ExecuteSignalOutboxAckBatch(context.Background(), sdk.TypedStepRequest[*contracts.OutboxAckBatchConfig, *contracts.OutboxAckBatchInput]{
		Config: &contracts.OutboxAckBatchConfig{StoreRef: "envelopes", MaxItems: 2},
		Input: &contracts.OutboxAckBatchInput{
			Items: []*contracts.OutboxAckBatchItem{
				{EnvelopeRef: handoff.Output.GetItems()[0].GetEnvelopeRef(), LeaseRef: handoff.Output.GetItems()[0].GetLeaseRef(), AckedByRef: "worker://batch"},
				{EnvelopeRef: handoff.Output.GetItems()[1].GetEnvelopeRef(), LeaseRef: handoff.Output.GetItems()[1].GetLeaseRef(), AckedByRef: "worker://batch"},
			},
			RequestedAtUnix: 1004,
		},
	})
	if err != nil {
		t.Fatalf("outbox ack batch: %v", err)
	}
	if acked.Output.GetAckedCount() != 2 {
		t.Fatalf("ack batch output = %+v", acked.Output)
	}

	inboxClaim, err := ExecuteSignalInboxClaimBatch(context.Background(), sdk.TypedStepRequest[*contracts.InboxClaimBatchConfig, *contracts.InboxClaimBatchInput]{
		Config: &contracts.InboxClaimBatchConfig{StoreRef: "envelopes", MaxItems: 2},
		Input:  &contracts.InboxClaimBatchInput{ClaimantRef: "worker://recipient", LeaseId: "recipient-batch", Status: "received", Limit: 2, RequestedAtUnix: 1005},
	})
	if err != nil {
		t.Fatalf("inbox claim batch: %v", err)
	}
	inboxAck, err := ExecuteSignalInboxAckBatch(context.Background(), sdk.TypedStepRequest[*contracts.InboxAckBatchConfig, *contracts.InboxAckBatchInput]{
		Config: &contracts.InboxAckBatchConfig{StoreRef: "envelopes", MaxItems: 2},
		Input: &contracts.InboxAckBatchInput{
			Items: []*contracts.InboxAckBatchItem{
				{EnvelopeRef: inboxClaim.Output.GetItems()[0].GetEnvelopeRef(), LeaseRef: inboxClaim.Output.GetItems()[0].GetLeaseRef(), AckedByRef: "worker://recipient"},
				{EnvelopeRef: inboxClaim.Output.GetItems()[1].GetEnvelopeRef(), LeaseRef: inboxClaim.Output.GetItems()[1].GetLeaseRef(), AckedByRef: "worker://recipient"},
			},
			RequestedAtUnix: 1006,
		},
	})
	if err != nil {
		t.Fatalf("inbox ack batch: %v", err)
	}
	if inboxAck.Output.GetAckedCount() != 2 {
		t.Fatalf("inbox ack batch output = %+v", inboxAck.Output)
	}
}

func TestSignalTransportBatchRejectsDuplicatesTamperAndRollsBack(t *testing.T) {
	t.Cleanup(resetServiceTestState)
	t.Setenv("SIGNAL_TRANSPORT_TEST_HMAC", "test-hmac-secret")
	registerEnvelopeStoreForTransportTest(t)
	first := enqueueEnvelopeForLifecycleTest(t, "envelopes", "batch-rollback-a", "ciphertext-a")
	second := enqueueEnvelopeForLifecycleTest(t, "envelopes", "batch-rollback-b", "ciphertext-b")
	if _, err := ExecuteSignalOutboxHandoffBatch(context.Background(), sdk.TypedStepRequest[*contracts.OutboxHandoffBatchConfig, *contracts.OutboxHandoffBatchInput]{
		Config: &contracts.OutboxHandoffBatchConfig{StoreRef: "envelopes", TransportRef: "transport://scenario/http", SubjectRef: "subject://space/general", IntegritySecretEnv: "SIGNAL_TRANSPORT_TEST_HMAC", ProductionPolicy: true, MaxItems: 2},
		Input: &contracts.OutboxHandoffBatchInput{
			Items: []*contracts.OutboxHandoffBatchItem{
				{EnvelopeRef: first.Output.GetEnvelopeRef(), ClaimantRef: "worker://batch", LeaseId: "dup-a", DeliveryId: "delivery://dup"},
				{EnvelopeRef: second.Output.GetEnvelopeRef(), ClaimantRef: "worker://batch", LeaseId: "dup-b", DeliveryId: "delivery://dup"},
			},
			RequestedAtUnix: 1000,
			ExpiresAtUnix:   2000,
		},
	}); err == nil {
		t.Fatal("handoff batch accepted duplicate delivery refs")
	}
	if _, err := ExecuteSignalOutboxClaim(context.Background(), sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput]{
		Config: &contracts.OutboxClaimConfig{StoreRef: "envelopes"},
		Input:  &contracts.OutboxClaimInput{EnvelopeRef: first.Output.GetEnvelopeRef(), ClaimantRef: "worker://after-failed-batch", LeaseId: "after-failed"},
	}); err != nil {
		t.Fatalf("failed duplicate handoff mutated first record: %v", err)
	}

	valid := handoffEnvelopeForTransportTest(t, "batch-admit-valid", 1000, 2000, "SIGNAL_TRANSPORT_TEST_HMAC", true)
	tampered := mutateTransportPayloadForTest(t, valid.Output.GetTransportPayloadJson(), func(fields map[string]any) {
		fields["subject_ref"] = "subject://tampered"
	})
	if _, err := ExecuteSignalTransportAdmitBatch(context.Background(), sdk.TypedStepRequest[*contracts.TransportAdmitBatchConfig, *contracts.TransportAdmitBatchInput]{
		Config: &contracts.TransportAdmitBatchConfig{StoreRef: "envelopes", ExpectedTransportRef: "transport://scenario/http", ExpectedSubjectRef: "subject://space/general", ExpectedRecipientRef: "principal://recipient", IntegritySecretEnv: "SIGNAL_TRANSPORT_TEST_HMAC", ProductionPolicy: true, MaxItems: 2},
		Input: &contracts.TransportAdmitBatchInput{
			Items: []*contracts.TransportAdmitBatchItem{
				{TransportPayloadJson: valid.Output.GetTransportPayloadJson(), IdempotencyKey: "admit-rollback-valid"},
				{TransportPayloadJson: tampered, IdempotencyKey: "admit-rollback-bad"},
			},
			RequestedAtUnix: 1001,
		},
	}); err == nil {
		t.Fatal("admit batch accepted tampered payload")
	}
	assertNoInboxRecordForTransportTest(t, valid.Output.GetEnvelopeRef())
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

type transportReceiptFixture struct {
	handoff *sdk.TypedStepResult[*contracts.OutboxHandoffOutput]
	admit   *sdk.TypedStepResult[*contracts.TransportAdmitOutput]
	receipt *sdk.TypedStepResult[*contracts.TransportReceiptIssueOutput]
}

func newTransportReceiptFixture(t *testing.T) *transportReceiptFixture {
	t.Helper()
	registerEnvelopeStoreForTransportTest(t)
	handoff := handoffEnvelopeForTransportTest(t, strings.ReplaceAll(t.Name(), "/", "-"), 1000, 2000, "SIGNAL_TRANSPORT_TEST_HMAC", true)
	admit, err := ExecuteSignalTransportAdmit(context.Background(), sdk.TypedStepRequest[*contracts.TransportAdmitConfig, *contracts.TransportAdmitInput]{
		Config: validAdmitConfig(),
		Input: &contracts.TransportAdmitInput{
			TransportPayloadJson: handoff.Output.GetTransportPayloadJson(),
			RequestedAtUnix:      1001,
		},
	})
	if err != nil {
		t.Fatalf("admit fixture: %v", err)
	}
	receipt, err := ExecuteSignalTransportReceiptIssue(context.Background(), sdk.TypedStepRequest[*contracts.TransportReceiptIssueConfig, *contracts.TransportReceiptIssueInput]{
		Config: &contracts.TransportReceiptIssueConfig{
			IntegritySecretEnv: "SIGNAL_TRANSPORT_TEST_HMAC",
			ProductionPolicy:   true,
			KeyIdRef:           "receipt-key://v1",
		},
		Input: &contracts.TransportReceiptIssueInput{
			TransportPayloadJson: handoff.Output.GetTransportPayloadJson(),
			ReceivedEnvelopeRef:  admit.Output.GetEnvelopeRef(),
			Status:               "received",
			IssuedByRef:          "worker://signal/transport/recipient",
			Nonce:                "receipt-nonce-" + strings.ReplaceAll(t.Name(), "/", "-"),
			RequestedAtUnix:      1002,
		},
	})
	if err != nil {
		t.Fatalf("receipt fixture: %v", err)
	}
	return &transportReceiptFixture{handoff: handoff, admit: admit, receipt: receipt}
}

func (f *transportReceiptFixture) verifyInput() *contracts.TransportReceiptVerifyInput {
	return &contracts.TransportReceiptVerifyInput{
		ReceiptJson:          f.receipt.Output.GetReceiptJson(),
		TransportPayloadJson: f.handoff.Output.GetTransportPayloadJson(),
		ExpectedTransportRef: "transport://scenario/http",
		ExpectedSubjectRef:   "subject://space/general",
		ExpectedRecipientRef: "principal://recipient",
		ExpectedEnvelopeRef:  f.handoff.Output.GetEnvelopeRef(),
		ExpectedStatus:       "received",
		ExpectedKeyIdRef:     "receipt-key://v1",
		ReplayCacheRef:       "replay-cache://scenario/receipts",
		RequestedAtUnix:      1003,
	}
}

func validReceiptVerifyConfig() *contracts.TransportReceiptVerifyConfig {
	return &contracts.TransportReceiptVerifyConfig{
		IntegritySecretEnv: "SIGNAL_TRANSPORT_TEST_HMAC",
		ProductionPolicy:   true,
		MaxAgeSeconds:      60,
	}
}

func handoffEnvelopeForTransportTest(
	t *testing.T,
	idempotencyKey string,
	requestedAtUnix int64,
	expiresAtUnix int64,
	integritySecretEnv string,
	production bool,
) *sdk.TypedStepResult[*contracts.OutboxHandoffOutput] {
	t.Helper()
	enqueued := enqueueEnvelopeForLifecycleTest(t, "envelopes", idempotencyKey, "ciphertext-only")
	result, err := ExecuteSignalOutboxHandoff(context.Background(), sdk.TypedStepRequest[*contracts.OutboxHandoffConfig, *contracts.OutboxHandoffInput]{
		Config: &contracts.OutboxHandoffConfig{
			StoreRef:           "envelopes",
			TransportRef:       "transport://scenario/http",
			SubjectRef:         "subject://space/general",
			IntegritySecretEnv: integritySecretEnv,
			ProductionPolicy:   production,
		},
		Input: &contracts.OutboxHandoffInput{
			EnvelopeRef:     enqueued.Output.GetEnvelopeRef(),
			ClaimantRef:     "worker://signal/transport",
			LeaseId:         idempotencyKey,
			DeliveryId:      "delivery://" + idempotencyKey,
			RequestedAtUnix: requestedAtUnix,
			ExpiresAtUnix:   expiresAtUnix,
		},
	})
	if err != nil {
		t.Fatalf("handoff fixture: %v", err)
	}
	return result
}

func validHandoffForAdmitNegative(t *testing.T) *sdk.TypedStepResult[*contracts.OutboxHandoffOutput] {
	t.Helper()
	return handoffEnvelopeForTransportTest(t, strings.ReplaceAll(t.Name(), "/", "-"), 1000, 2000, "SIGNAL_TRANSPORT_TEST_HMAC", true)
}

func validAdmitConfig() *contracts.TransportAdmitConfig {
	return &contracts.TransportAdmitConfig{
		StoreRef:             "envelopes",
		ExpectedTransportRef: "transport://scenario/http",
		ExpectedSubjectRef:   "subject://space/general",
		ExpectedRecipientRef: "principal://recipient",
		IntegritySecretEnv:   "SIGNAL_TRANSPORT_TEST_HMAC",
		ProductionPolicy:     true,
	}
}

func mutateTransportPayloadForTest(t *testing.T, payload string, mutate func(map[string]any)) string {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal([]byte(payload), &fields); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	mutate(fields)
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("encode payload: %v", err)
	}
	return string(raw)
}

func assertNoInboxRecordForTransportTest(t *testing.T, envelopeRef string) {
	t.Helper()
	store, err := lookupSignalEnvelopeStore("envelopes")
	if err != nil {
		t.Fatalf("lookup store: %v", err)
	}
	if _, err := store.inbox(envelopeRef, ""); err == nil {
		t.Fatalf("invalid transport payload created inbox record %q", envelopeRef)
	}
}

func protoCloneTransportAdmitInput(in *contracts.TransportAdmitInput) *contracts.TransportAdmitInput {
	return &contracts.TransportAdmitInput{
		StoreRef:             in.GetStoreRef(),
		TransportPayloadJson: in.GetTransportPayloadJson(),
		TransportEnvelope:    in.GetTransportEnvelope(),
		ExpectedTransportRef: in.GetExpectedTransportRef(),
		ExpectedSubjectRef:   in.GetExpectedSubjectRef(),
		ExpectedRecipientRef: in.GetExpectedRecipientRef(),
		IdempotencyKey:       in.GetIdempotencyKey(),
		RequestedAtUnix:      in.GetRequestedAtUnix(),
		IntegritySecretEnv:   in.GetIntegritySecretEnv(),
		ProductionPolicy:     in.GetProductionPolicy(),
	}
}
