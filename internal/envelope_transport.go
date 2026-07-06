package internal

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

const signalTransportEnvelopeSchemaVersion = "signal.transport_envelope.v1"
const signalTransportReceiptSchemaVersion = "signal.transport_receipt.v1"

var signalTransportReceiptReplay = struct {
	sync.Mutex
	seen map[string]map[string]struct{}
}{seen: map[string]map[string]struct{}{}}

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

type transportReceiptJSON struct {
	SchemaVersion       string `json:"schema_version"`
	ReceiptRef          string `json:"receipt_ref"`
	DeliveryRef         string `json:"delivery_ref"`
	TransportRef        string `json:"transport_ref"`
	SubjectRef          string `json:"subject_ref"`
	SenderRef           string `json:"sender_ref"`
	RecipientRef        string `json:"recipient_ref"`
	EnvelopeRef         string `json:"envelope_ref"`
	ReceivedEnvelopeRef string `json:"received_envelope_ref"`
	Status              string `json:"status"`
	IssuedAtUnix        int64  `json:"issued_at_unix"`
	IssuedByRef         string `json:"issued_by_ref"`
	KeyIDRef            string `json:"key_id_ref"`
	Nonce               string `json:"nonce"`
	PayloadSHA          string `json:"payload_sha256"`
	PayloadMAC          string `json:"payload_mac,omitempty"`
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

func ExecuteSignalTransportReceiptIssue(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.TransportReceiptIssueConfig, *contracts.TransportReceiptIssueInput],
) (*sdk.TypedStepResult[*contracts.TransportReceiptIssueOutput], error) {
	cfg := req.Config
	if cfg == nil {
		cfg = &contracts.TransportReceiptIssueConfig{}
	}
	in := req.Input
	if in == nil {
		in = &contracts.TransportReceiptIssueInput{}
	}
	payload, canonicalPayload, err := decodeReceiptTransportPayload(in.GetTransportPayloadJson(), in.GetTransportEnvelope())
	if err != nil {
		return nil, err
	}
	integritySecret, err := resolveTransportIntegritySecret(
		firstNonEmpty(in.GetIntegritySecretEnv(), cfg.GetIntegritySecretEnv()),
		in.GetProductionPolicy() || cfg.GetProductionPolicy(),
	)
	if err != nil {
		return nil, err
	}
	status := firstNonEmpty(in.GetStatus(), "received")
	if status == "" {
		return nil, fmt.Errorf("signal transport receipt issue: status is required")
	}
	if in.GetReceivedEnvelopeRef() == "" {
		return nil, fmt.Errorf("signal transport receipt issue: received_envelope_ref is required")
	}
	if err := requireShapedEnvelopeOperatorRef("signal transport receipt issue", "issued_by_ref", in.GetIssuedByRef()); err != nil {
		return nil, err
	}
	keyIDRef := firstNonEmpty(in.GetKeyIdRef(), cfg.GetKeyIdRef())
	if keyIDRef == "" {
		return nil, fmt.Errorf("signal transport receipt issue: key_id_ref is required")
	}
	if in.GetNonce() == "" {
		return nil, fmt.Errorf("signal transport receipt issue: nonce is required")
	}
	payloadHash := sha256.Sum256(canonicalPayload)
	issuedAt := envelopeUnixTime(in.GetRequestedAtUnix())
	receipt := transportReceiptJSON{
		SchemaVersion:       signalTransportReceiptSchemaVersion,
		ReceiptRef:          "signal-transport-receipt://" + sanitizeEnvelopeRefPart(payload.DeliveryRef) + "/" + sanitizeEnvelopeRefPart(in.GetNonce()),
		DeliveryRef:         payload.DeliveryRef,
		TransportRef:        payload.TransportRef,
		SubjectRef:          payload.SubjectRef,
		SenderRef:           payload.SenderRef,
		RecipientRef:        payload.RecipientRef,
		EnvelopeRef:         payload.EnvelopeRef,
		ReceivedEnvelopeRef: in.GetReceivedEnvelopeRef(),
		Status:              status,
		IssuedAtUnix:        issuedAt,
		IssuedByRef:         in.GetIssuedByRef(),
		KeyIDRef:            keyIDRef,
		Nonce:               in.GetNonce(),
		PayloadSHA:          hex.EncodeToString(payloadHash[:]),
	}
	unsigned, err := json.Marshal(receipt)
	if err != nil {
		return nil, fmt.Errorf("signal transport receipt issue: encode receipt: %w", err)
	}
	if len(integritySecret) > 0 {
		mac := hmac.New(sha256.New, integritySecret)
		_, _ = mac.Write(unsigned)
		receipt.PayloadMAC = hex.EncodeToString(mac.Sum(nil))
	}
	receiptJSON, err := json.Marshal(receipt)
	if err != nil {
		return nil, fmt.Errorf("signal transport receipt issue: encode receipt: %w", err)
	}
	return &sdk.TypedStepResult[*contracts.TransportReceiptIssueOutput]{
		Output: &contracts.TransportReceiptIssueOutput{
			ReceiptRef:    receipt.ReceiptRef,
			ReceiptJson:   string(receiptJSON),
			Receipt:       receiptProtoFromJSON(receipt),
			PayloadSha256: receipt.PayloadSHA,
		},
	}, nil
}

func ExecuteSignalTransportReceiptVerify(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.TransportReceiptVerifyConfig, *contracts.TransportReceiptVerifyInput],
) (*sdk.TypedStepResult[*contracts.TransportReceiptVerifyOutput], error) {
	cfg := req.Config
	if cfg == nil {
		cfg = &contracts.TransportReceiptVerifyConfig{}
	}
	in := req.Input
	if in == nil {
		in = &contracts.TransportReceiptVerifyInput{}
	}
	receipt, err := decodeTransportReceipt(in)
	if err != nil {
		return nil, err
	}
	payload, canonicalPayload, err := decodeReceiptTransportPayload(in.GetTransportPayloadJson(), in.GetTransportEnvelope())
	if err != nil {
		return nil, err
	}
	integritySecret, err := resolveTransportIntegritySecret(
		firstNonEmpty(in.GetIntegritySecretEnv(), cfg.GetIntegritySecretEnv()),
		in.GetProductionPolicy() || cfg.GetProductionPolicy(),
	)
	if err != nil {
		return nil, err
	}
	if err := validateTransportReceipt(receipt, payload, canonicalPayload, cfg, in, integritySecret); err != nil {
		return nil, err
	}
	if cacheRef := in.GetReplayCacheRef(); cacheRef != "" {
		if err := markTransportReceiptSeen(cacheRef, receipt.ReceiptRef); err != nil {
			return nil, err
		}
	}
	return &sdk.TypedStepResult[*contracts.TransportReceiptVerifyOutput]{
		Output: &contracts.TransportReceiptVerifyOutput{
			Verified:      true,
			ReceiptRef:    receipt.ReceiptRef,
			PayloadSha256: receipt.PayloadSHA,
			Status:        receipt.Status,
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

func decodeReceiptTransportPayload(raw string, protoEnvelope *contracts.SignalTransportEnvelope) (*transportEnvelopeJSON, []byte, error) {
	input := &contracts.TransportAdmitInput{TransportPayloadJson: raw, TransportEnvelope: protoEnvelope}
	payload, err := decodeSignalTransportEnvelope(input)
	if err != nil {
		return nil, nil, fmt.Errorf("signal transport receipt: %w", err)
	}
	canonical, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, fmt.Errorf("signal transport receipt: encode transport payload: %w", err)
	}
	return payload, canonical, nil
}

func decodeTransportReceipt(in *contracts.TransportReceiptVerifyInput) (*transportReceiptJSON, error) {
	if in.GetReceiptJson() != "" {
		var receipt transportReceiptJSON
		if err := json.Unmarshal([]byte(in.GetReceiptJson()), &receipt); err != nil {
			return nil, fmt.Errorf("signal transport receipt verify: decode receipt_json: %w", err)
		}
		return &receipt, nil
	}
	receipt := in.GetReceipt()
	if receipt == nil {
		return nil, fmt.Errorf("signal transport receipt verify: receipt is required")
	}
	return &transportReceiptJSON{
		SchemaVersion:       receipt.GetSchemaVersion(),
		ReceiptRef:          receipt.GetReceiptRef(),
		DeliveryRef:         receipt.GetDeliveryRef(),
		TransportRef:        receipt.GetTransportRef(),
		SubjectRef:          receipt.GetSubjectRef(),
		SenderRef:           receipt.GetSenderRef(),
		RecipientRef:        receipt.GetRecipientRef(),
		EnvelopeRef:         receipt.GetEnvelopeRef(),
		ReceivedEnvelopeRef: receipt.GetReceivedEnvelopeRef(),
		Status:              receipt.GetStatus(),
		IssuedAtUnix:        receipt.GetIssuedAtUnix(),
		IssuedByRef:         receipt.GetIssuedByRef(),
		KeyIDRef:            receipt.GetKeyIdRef(),
		Nonce:               receipt.GetNonce(),
		PayloadSHA:          receipt.GetPayloadSha256(),
		PayloadMAC:          receipt.GetPayloadMac(),
	}, nil
}

func validateTransportReceipt(
	receipt *transportReceiptJSON,
	payload *transportEnvelopeJSON,
	canonicalPayload []byte,
	cfg *contracts.TransportReceiptVerifyConfig,
	in *contracts.TransportReceiptVerifyInput,
	integritySecret []byte,
) error {
	if receipt.SchemaVersion != signalTransportReceiptSchemaVersion {
		return fmt.Errorf("signal transport receipt verify: unsupported schema_version")
	}
	if receipt.ReceiptRef == "" {
		return fmt.Errorf("signal transport receipt verify: receipt_ref is required")
	}
	if receipt.PayloadMAC == "" && len(integritySecret) > 0 {
		return fmt.Errorf("signal transport receipt verify: payload_mac is required")
	}
	unsigned := *receipt
	unsigned.PayloadMAC = ""
	unsignedJSON, err := json.Marshal(unsigned)
	if err != nil {
		return fmt.Errorf("signal transport receipt verify: encode receipt: %w", err)
	}
	if len(integritySecret) > 0 {
		mac := hmac.New(sha256.New, integritySecret)
		_, _ = mac.Write(unsignedJSON)
		expected := hex.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(receipt.PayloadMAC), []byte(expected)) {
			return fmt.Errorf("signal transport receipt verify: payload_mac mismatch")
		}
	}
	payloadHash := sha256.Sum256(canonicalPayload)
	if receipt.PayloadSHA != hex.EncodeToString(payloadHash[:]) {
		return fmt.Errorf("signal transport receipt verify: payload_sha256 mismatch")
	}
	if receipt.DeliveryRef != payload.DeliveryRef || receipt.EnvelopeRef != payload.EnvelopeRef {
		return fmt.Errorf("signal transport receipt verify: payload route mismatch")
	}
	if expected := in.GetExpectedTransportRef(); expected != "" && expected != receipt.TransportRef {
		return fmt.Errorf("signal transport receipt verify: transport_ref mismatch")
	}
	if expected := in.GetExpectedSubjectRef(); expected != "" && expected != receipt.SubjectRef {
		return fmt.Errorf("signal transport receipt verify: subject_ref mismatch")
	}
	if expected := in.GetExpectedRecipientRef(); expected != "" && expected != receipt.RecipientRef {
		return fmt.Errorf("signal transport receipt verify: recipient_ref mismatch")
	}
	if expected := in.GetExpectedEnvelopeRef(); expected != "" && expected != receipt.EnvelopeRef {
		return fmt.Errorf("signal transport receipt verify: envelope_ref mismatch")
	}
	if expected := in.GetExpectedStatus(); expected != "" && expected != receipt.Status {
		return fmt.Errorf("signal transport receipt verify: status mismatch")
	}
	if expected := in.GetExpectedKeyIdRef(); expected != "" && expected != receipt.KeyIDRef {
		return fmt.Errorf("signal transport receipt verify: key_id_ref mismatch")
	}
	maxAge := firstNonZero(in.GetMaxAgeSeconds(), cfg.GetMaxAgeSeconds())
	if maxAge > 0 {
		requestedAt := envelopeUnixTime(in.GetRequestedAtUnix())
		if receipt.IssuedAtUnix == 0 || requestedAt-receipt.IssuedAtUnix > int64(maxAge) {
			return fmt.Errorf("signal transport receipt verify: receipt is stale")
		}
	}
	return nil
}

func markTransportReceiptSeen(cacheRef, receiptRef string) error {
	signalTransportReceiptReplay.Lock()
	defer signalTransportReceiptReplay.Unlock()
	seen := signalTransportReceiptReplay.seen[cacheRef]
	if seen == nil {
		seen = map[string]struct{}{}
		signalTransportReceiptReplay.seen[cacheRef] = seen
	}
	if _, ok := seen[receiptRef]; ok {
		return fmt.Errorf("signal transport receipt verify: receipt replay detected")
	}
	seen[receiptRef] = struct{}{}
	return nil
}

func receiptProtoFromJSON(receipt transportReceiptJSON) *contracts.SignalTransportReceipt {
	return &contracts.SignalTransportReceipt{
		SchemaVersion:       receipt.SchemaVersion,
		ReceiptRef:          receipt.ReceiptRef,
		DeliveryRef:         receipt.DeliveryRef,
		TransportRef:        receipt.TransportRef,
		SubjectRef:          receipt.SubjectRef,
		SenderRef:           receipt.SenderRef,
		RecipientRef:        receipt.RecipientRef,
		EnvelopeRef:         receipt.EnvelopeRef,
		ReceivedEnvelopeRef: receipt.ReceivedEnvelopeRef,
		Status:              receipt.Status,
		IssuedAtUnix:        receipt.IssuedAtUnix,
		IssuedByRef:         receipt.IssuedByRef,
		KeyIdRef:            receipt.KeyIDRef,
		Nonce:               receipt.Nonce,
		PayloadSha256:       receipt.PayloadSHA,
		PayloadMac:          receipt.PayloadMAC,
	}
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
