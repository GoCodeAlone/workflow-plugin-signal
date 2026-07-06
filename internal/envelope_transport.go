package internal

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

const signalTransportEnvelopeSchemaVersion = "signal.transport_envelope.v1"

type transportSignalEnvelopeJSON struct {
	SenderID          string `json:"sender_id,omitempty"`
	SenderDeviceID    uint32 `json:"sender_device_id,omitempty"`
	RecipientID       string `json:"recipient_id,omitempty"`
	RecipientDeviceID uint32 `json:"recipient_device_id,omitempty"`
	MessageType       string `json:"message_type,omitempty"`
	Ciphertext        []byte `json:"ciphertext,omitempty"`
}

type transportEnvelopeJSON struct {
	SchemaVersion string                       `json:"schema_version"`
	DeliveryRef   string                       `json:"delivery_ref"`
	TransportRef  string                       `json:"transport_ref"`
	SubjectRef    string                       `json:"subject_ref"`
	EnvelopeRef   string                       `json:"envelope_ref"`
	LeaseRef      string                       `json:"lease_ref"`
	SenderRef     string                       `json:"sender_ref"`
	RecipientRef  string                       `json:"recipient_ref"`
	MessageRef    string                       `json:"message_ref,omitempty"`
	AttemptCount  uint32                       `json:"attempt_count,omitempty"`
	CreatedAtUnix int64                        `json:"created_at_unix,omitempty"`
	ExpiresAtUnix int64                        `json:"expires_at_unix,omitempty"`
	Envelope      *transportSignalEnvelopeJSON `json:"envelope"`
	EnvelopeSHA   string                       `json:"envelope_sha256"`
	PayloadMAC    string                       `json:"payload_mac,omitempty"`
}

func ExecuteSignalOutboxHandoff(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.OutboxHandoffConfig, *contracts.OutboxHandoffInput],
) (*sdk.TypedStepResult[*contracts.OutboxHandoffOutput], error) {
	cfg := req.Config
	if cfg == nil {
		cfg = &contracts.OutboxHandoffConfig{}
	}
	in := req.Input
	if in == nil {
		in = &contracts.OutboxHandoffInput{}
	}
	store, err := lookupSignalEnvelopeStore(firstNonEmpty(in.GetStoreRef(), cfg.GetStoreRef()))
	if err != nil {
		return nil, err
	}
	if in.GetEnvelopeRef() == "" {
		return nil, fmt.Errorf("signal outbox handoff: envelope_ref is required")
	}
	if in.GetClaimantRef() == "" {
		return nil, fmt.Errorf("signal outbox handoff: claimant_ref is required")
	}
	transportRef := firstNonEmpty(in.GetTransportRef(), cfg.GetTransportRef())
	if transportRef == "" {
		return nil, fmt.Errorf("signal outbox handoff: transport_ref is required")
	}
	subjectRef := firstNonEmpty(in.GetSubjectRef(), cfg.GetSubjectRef())
	if subjectRef == "" {
		return nil, fmt.Errorf("signal outbox handoff: subject_ref is required")
	}
	requestedAt := envelopeUnixTime(in.GetRequestedAtUnix())
	if expiresAt := in.GetExpiresAtUnix(); expiresAt > 0 && expiresAt <= requestedAt {
		return nil, fmt.Errorf("signal outbox handoff: request is expired")
	}
	integritySecret, err := resolveTransportIntegritySecret(
		firstNonEmpty(in.GetIntegritySecretEnv(), cfg.GetIntegritySecretEnv()),
		in.GetProductionPolicy() || cfg.GetProductionPolicy(),
	)
	if err != nil {
		return nil, err
	}

	record, err := store.claimOutbox(&contracts.OutboxClaimInput{
		EnvelopeRef:     in.GetEnvelopeRef(),
		ClaimantRef:     in.GetClaimantRef(),
		LeaseId:         in.GetLeaseId(),
		RequestedAtUnix: requestedAt,
	})
	if err != nil {
		return nil, err
	}
	deliveryRef := firstNonEmpty(in.GetDeliveryId(), "delivery://signal/transport/"+sanitizeEnvelopeRefPart(record.EnvelopeRef))
	payload, protoEnvelope, err := buildSignalTransportEnvelope(record, transportRef, subjectRef, deliveryRef, in.GetExpiresAtUnix(), integritySecret)
	if err != nil {
		return nil, err
	}
	payloadHash := sha256.Sum256(payload)
	return &sdk.TypedStepResult[*contracts.OutboxHandoffOutput]{
		Output: &contracts.OutboxHandoffOutput{
			DeliveryRef:          deliveryRef,
			EnvelopeRef:          record.EnvelopeRef,
			Status:               record.Status,
			LeaseRef:             record.LeaseRef,
			TransportRef:         transportRef,
			SubjectRef:           subjectRef,
			PayloadSha256:        hex.EncodeToString(payloadHash[:]),
			TransportPayloadJson: string(payload),
			TransportEnvelope:    protoEnvelope,
			Metadata:             envelopeMetadata(record),
		},
	}, nil
}

func ExecuteSignalTransportAdmit(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.TransportAdmitConfig, *contracts.TransportAdmitInput],
) (*sdk.TypedStepResult[*contracts.TransportAdmitOutput], error) {
	cfg := req.Config
	if cfg == nil {
		cfg = &contracts.TransportAdmitConfig{}
	}
	in := req.Input
	if in == nil {
		in = &contracts.TransportAdmitInput{}
	}
	store, err := lookupSignalEnvelopeStore(firstNonEmpty(in.GetStoreRef(), cfg.GetStoreRef()))
	if err != nil {
		return nil, err
	}
	payload, err := decodeSignalTransportEnvelope(in)
	if err != nil {
		return nil, err
	}
	if err := validateSignalTransportEnvelope(payload, cfg, in); err != nil {
		return nil, err
	}
	integritySecret, err := resolveTransportIntegritySecret(
		firstNonEmpty(in.GetIntegritySecretEnv(), cfg.GetIntegritySecretEnv()),
		in.GetProductionPolicy() || cfg.GetProductionPolicy(),
	)
	if err != nil {
		return nil, err
	}
	if err := verifySignalTransportEnvelopeIntegrity(payload, integritySecret); err != nil {
		return nil, err
	}
	canonicalPayload, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("signal transport admit: encode transport envelope: %w", err)
	}
	payloadHash := sha256.Sum256(canonicalPayload)
	requestedAt := envelopeUnixTime(in.GetRequestedAtUnix())
	record, err := store.receiveInbox(&contracts.InboxReceiveInput{
		EnvelopeRef:     payload.EnvelopeRef,
		Envelope:        signalEnvelopeFromTransportJSON(payload.Envelope),
		RecipientRef:    payload.RecipientRef,
		IdempotencyKey:  firstNonEmpty(in.GetIdempotencyKey(), payload.DeliveryRef),
		RequestedAtUnix: requestedAt,
	})
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.TransportAdmitOutput]{
		Output: &contracts.TransportAdmitOutput{
			DeliveryRef:   payload.DeliveryRef,
			EnvelopeRef:   record.EnvelopeRef,
			Status:        record.Status,
			TransportRef:  payload.TransportRef,
			SubjectRef:    payload.SubjectRef,
			RecipientRef:  payload.RecipientRef,
			PayloadSha256: hex.EncodeToString(payloadHash[:]),
			Metadata:      envelopeMetadata(record),
		},
	}, nil
}

func resolveTransportIntegritySecret(envName string, production bool) ([]byte, error) {
	if envName == "" {
		if production {
			return nil, fmt.Errorf("signal transport integrity: integrity_secret_env is required under production_policy")
		}
		return nil, nil
	}
	secret, ok := os.LookupEnv(envName)
	if !ok || secret == "" {
		return nil, fmt.Errorf("signal transport integrity: integrity_secret_env is not available")
	}
	return []byte(secret), nil
}

func buildSignalTransportEnvelope(
	record *envelopeRecord,
	transportRef string,
	subjectRef string,
	deliveryRef string,
	expiresAtUnix int64,
	integritySecret []byte,
) ([]byte, *contracts.SignalTransportEnvelope, error) {
	envelopeJSON := transportEnvelopeForJSON(record.Envelope)
	envelopeBytes, err := json.Marshal(envelopeJSON)
	if err != nil {
		return nil, nil, fmt.Errorf("signal outbox handoff: encode envelope hash: %w", err)
	}
	envelopeHash := sha256.Sum256(envelopeBytes)
	payload := transportEnvelopeJSON{
		SchemaVersion: signalTransportEnvelopeSchemaVersion,
		DeliveryRef:   deliveryRef,
		TransportRef:  transportRef,
		SubjectRef:    subjectRef,
		EnvelopeRef:   record.EnvelopeRef,
		LeaseRef:      record.LeaseRef,
		SenderRef:     record.SenderRef,
		RecipientRef:  record.RecipientRef,
		MessageRef:    record.MessageRef,
		AttemptCount:  record.AttemptCount,
		CreatedAtUnix: record.CreatedAtUnix,
		ExpiresAtUnix: expiresAtUnix,
		Envelope:      envelopeJSON,
		EnvelopeSHA:   hex.EncodeToString(envelopeHash[:]),
	}
	unsigned, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, fmt.Errorf("signal outbox handoff: encode transport envelope: %w", err)
	}
	if len(integritySecret) > 0 {
		mac := hmac.New(sha256.New, integritySecret)
		_, _ = mac.Write(unsigned)
		payload.PayloadMAC = hex.EncodeToString(mac.Sum(nil))
	}
	finalPayload, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, fmt.Errorf("signal outbox handoff: encode transport envelope: %w", err)
	}
	return finalPayload, &contracts.SignalTransportEnvelope{
		SchemaVersion:  signalTransportEnvelopeSchemaVersion,
		DeliveryRef:    deliveryRef,
		TransportRef:   transportRef,
		SubjectRef:     subjectRef,
		EnvelopeRef:    record.EnvelopeRef,
		LeaseRef:       record.LeaseRef,
		SenderRef:      record.SenderRef,
		RecipientRef:   record.RecipientRef,
		MessageRef:     record.MessageRef,
		AttemptCount:   record.AttemptCount,
		CreatedAtUnix:  record.CreatedAtUnix,
		ExpiresAtUnix:  expiresAtUnix,
		Envelope:       cloneSignalEnvelope(record.Envelope),
		EnvelopeSha256: payload.EnvelopeSHA,
		PayloadMac:     payload.PayloadMAC,
	}, nil
}

func transportEnvelopeForJSON(envelope *contracts.SignalEnvelope) *transportSignalEnvelopeJSON {
	if envelope == nil {
		return nil
	}
	return &transportSignalEnvelopeJSON{
		SenderID:          envelope.GetSenderId(),
		SenderDeviceID:    envelope.GetSenderDeviceId(),
		RecipientID:       envelope.GetRecipientId(),
		RecipientDeviceID: envelope.GetRecipientDeviceId(),
		MessageType:       envelope.GetMessageType(),
		Ciphertext:        envelope.GetCiphertext(),
	}
}

func decodeSignalTransportEnvelope(in *contracts.TransportAdmitInput) (*transportEnvelopeJSON, error) {
	if in.GetTransportPayloadJson() != "" {
		var payload transportEnvelopeJSON
		if err := json.Unmarshal([]byte(in.GetTransportPayloadJson()), &payload); err != nil {
			return nil, fmt.Errorf("signal transport admit: decode transport_payload_json: %w", err)
		}
		return &payload, nil
	}
	transportEnvelope := in.GetTransportEnvelope()
	if transportEnvelope == nil {
		return nil, fmt.Errorf("signal transport admit: transport payload is required")
	}
	return &transportEnvelopeJSON{
		SchemaVersion: transportEnvelope.GetSchemaVersion(),
		DeliveryRef:   transportEnvelope.GetDeliveryRef(),
		TransportRef:  transportEnvelope.GetTransportRef(),
		SubjectRef:    transportEnvelope.GetSubjectRef(),
		EnvelopeRef:   transportEnvelope.GetEnvelopeRef(),
		LeaseRef:      transportEnvelope.GetLeaseRef(),
		SenderRef:     transportEnvelope.GetSenderRef(),
		RecipientRef:  transportEnvelope.GetRecipientRef(),
		MessageRef:    transportEnvelope.GetMessageRef(),
		AttemptCount:  transportEnvelope.GetAttemptCount(),
		CreatedAtUnix: transportEnvelope.GetCreatedAtUnix(),
		ExpiresAtUnix: transportEnvelope.GetExpiresAtUnix(),
		Envelope:      transportEnvelopeForJSON(transportEnvelope.GetEnvelope()),
		EnvelopeSHA:   transportEnvelope.GetEnvelopeSha256(),
		PayloadMAC:    transportEnvelope.GetPayloadMac(),
	}, nil
}

func validateSignalTransportEnvelope(
	payload *transportEnvelopeJSON,
	cfg *contracts.TransportAdmitConfig,
	in *contracts.TransportAdmitInput,
) error {
	if payload.SchemaVersion != signalTransportEnvelopeSchemaVersion {
		return fmt.Errorf("signal transport admit: unsupported schema_version")
	}
	if payload.DeliveryRef == "" {
		return fmt.Errorf("signal transport admit: delivery_ref is required")
	}
	if payload.EnvelopeRef == "" {
		return fmt.Errorf("signal transport admit: envelope_ref is required")
	}
	if payload.LeaseRef == "" {
		return fmt.Errorf("signal transport admit: lease_ref is required")
	}
	if payload.TransportRef == "" {
		return fmt.Errorf("signal transport admit: transport_ref is required")
	}
	if payload.SubjectRef == "" {
		return fmt.Errorf("signal transport admit: subject_ref is required")
	}
	if payload.RecipientRef == "" {
		return fmt.Errorf("signal transport admit: recipient_ref is required")
	}
	if payload.Envelope == nil || len(payload.Envelope.Ciphertext) == 0 {
		return fmt.Errorf("signal transport admit: ciphertext is required")
	}
	if expected := firstNonEmpty(in.GetExpectedTransportRef(), cfg.GetExpectedTransportRef()); expected != "" && expected != payload.TransportRef {
		return fmt.Errorf("signal transport admit: transport_ref mismatch")
	}
	if expected := firstNonEmpty(in.GetExpectedSubjectRef(), cfg.GetExpectedSubjectRef()); expected != "" && expected != payload.SubjectRef {
		return fmt.Errorf("signal transport admit: subject_ref mismatch")
	}
	if expected := firstNonEmpty(in.GetExpectedRecipientRef(), cfg.GetExpectedRecipientRef()); expected != "" && expected != payload.RecipientRef {
		return fmt.Errorf("signal transport admit: recipient_ref mismatch")
	}
	requestedAt := envelopeUnixTime(in.GetRequestedAtUnix())
	if payload.ExpiresAtUnix > 0 && payload.ExpiresAtUnix <= requestedAt {
		return fmt.Errorf("signal transport admit: payload is expired")
	}
	envelopeBytes, err := json.Marshal(payload.Envelope)
	if err != nil {
		return fmt.Errorf("signal transport admit: encode envelope checksum: %w", err)
	}
	envelopeHash := sha256.Sum256(envelopeBytes)
	if payload.EnvelopeSHA != hex.EncodeToString(envelopeHash[:]) {
		return fmt.Errorf("signal transport admit: envelope checksum mismatch")
	}
	return nil
}

func verifySignalTransportEnvelopeIntegrity(payload *transportEnvelopeJSON, integritySecret []byte) error {
	if len(integritySecret) == 0 {
		return nil
	}
	if payload.PayloadMAC == "" {
		return fmt.Errorf("signal transport admit: payload_mac is required")
	}
	unsigned := *payload
	unsigned.PayloadMAC = ""
	unsignedJSON, err := json.Marshal(unsigned)
	if err != nil {
		return fmt.Errorf("signal transport admit: encode integrity payload: %w", err)
	}
	mac := hmac.New(sha256.New, integritySecret)
	_, _ = mac.Write(unsignedJSON)
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(payload.PayloadMAC), []byte(expected)) {
		return fmt.Errorf("signal transport admit: payload_mac mismatch")
	}
	return nil
}

func signalEnvelopeFromTransportJSON(envelope *transportSignalEnvelopeJSON) *contracts.SignalEnvelope {
	if envelope == nil {
		return nil
	}
	return &contracts.SignalEnvelope{
		SenderId:          envelope.SenderID,
		SenderDeviceId:    envelope.SenderDeviceID,
		RecipientId:       envelope.RecipientID,
		RecipientDeviceId: envelope.RecipientDeviceID,
		MessageType:       envelope.MessageType,
		Ciphertext:        envelope.Ciphertext,
	}
}
