package internal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

type deviceDirectoryModule struct {
	lifecycleModule
}

func newDeviceDirectoryModule(string, *contracts.DeviceDirectoryConfig) (*deviceDirectoryModule, error) {
	return &deviceDirectoryModule{}, nil
}

func ExecuteSignalOutboxHandoffBatch(_ context.Context, req sdk.TypedStepRequest[*contracts.OutboxHandoffBatchConfig, *contracts.OutboxHandoffBatchInput]) (*sdk.TypedStepResult[*contracts.OutboxHandoffBatchOutput], error) {
	cfg := req.Config
	if cfg == nil {
		cfg = &contracts.OutboxHandoffBatchConfig{}
	}
	in := req.Input
	if in == nil {
		in = &contracts.OutboxHandoffBatchInput{}
	}
	items := in.GetItems()
	if len(items) == 0 {
		return nil, fmt.Errorf("signal outbox handoff batch: items are required")
	}
	if max := cfg.GetMaxItems(); max > 0 && len(items) > int(max) {
		return nil, fmt.Errorf("signal outbox handoff batch: item count exceeds max_items")
	}
	transportRef := firstNonEmpty(in.GetTransportRef(), cfg.GetTransportRef())
	if transportRef == "" {
		return nil, fmt.Errorf("signal outbox handoff batch: transport_ref is required")
	}
	subjectRef := firstNonEmpty(in.GetSubjectRef(), cfg.GetSubjectRef())
	if subjectRef == "" {
		return nil, fmt.Errorf("signal outbox handoff batch: subject_ref is required")
	}
	requestedAt := envelopeUnixTime(in.GetRequestedAtUnix())
	if expiresAt := in.GetExpiresAtUnix(); expiresAt > 0 && expiresAt <= requestedAt {
		return nil, fmt.Errorf("signal outbox handoff batch: request is expired")
	}
	integritySecret, err := resolveTransportIntegritySecret(firstNonEmpty(in.GetIntegritySecretEnv(), cfg.GetIntegritySecretEnv()), in.GetProductionPolicy() || cfg.GetProductionPolicy())
	if err != nil {
		return nil, err
	}
	store, err := lookupSignalEnvelopeStore(firstNonEmpty(in.GetStoreRef(), cfg.GetStoreRef()))
	if err != nil {
		return nil, err
	}
	seenEnvelopeRefs := map[string]struct{}{}
	seenDeliveryRefs := map[string]struct{}{}
	for i, item := range items {
		if item.GetEnvelopeRef() == "" {
			return nil, fmt.Errorf("signal outbox handoff batch: item %d envelope_ref is required", i)
		}
		if item.GetClaimantRef() == "" {
			return nil, fmt.Errorf("signal outbox handoff batch: item %d claimant_ref is required", i)
		}
		if _, ok := seenEnvelopeRefs[item.GetEnvelopeRef()]; ok {
			return nil, fmt.Errorf("signal outbox handoff batch: duplicate envelope_ref")
		}
		seenEnvelopeRefs[item.GetEnvelopeRef()] = struct{}{}
		deliveryRef := firstNonEmpty(item.GetDeliveryId(), "delivery://signal/transport/"+sanitizeEnvelopeRefPart(item.GetEnvelopeRef()))
		if _, ok := seenDeliveryRefs[deliveryRef]; ok {
			return nil, fmt.Errorf("signal outbox handoff batch: duplicate delivery_ref")
		}
		seenDeliveryRefs[deliveryRef] = struct{}{}
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	before := cloneEnvelopeStoreState(store.state)
	results := make([]*contracts.OutboxHandoffOutput, 0, len(items))
	for _, item := range items {
		record := store.state.Outbox[item.GetEnvelopeRef()]
		if record == nil || record.Status != "queued" {
			store.state = before
			return nil, fmt.Errorf("signal outbox handoff batch: %q is not queued", item.GetEnvelopeRef())
		}
		record.Status = "claimed"
		record.ClaimedAtUnix = requestedAt
		record.LeaseRef = "lease://signal/outbox/" + sanitizeEnvelopeRefPart(firstNonEmpty(item.GetLeaseId(), item.GetClaimantRef())) + "/" + sanitizeEnvelopeRefPart(record.EnvelopeRef)
		record.ReleasedAtUnix = 0
		deliveryRef := firstNonEmpty(item.GetDeliveryId(), "delivery://signal/transport/"+sanitizeEnvelopeRefPart(record.EnvelopeRef))
		payload, protoEnvelope, err := buildSignalTransportEnvelope(record, transportRef, subjectRef, deliveryRef, in.GetExpiresAtUnix(), integritySecret)
		if err != nil {
			store.state = before
			return nil, err
		}
		payloadHash := sha256.Sum256(payload)
		results = append(results, &contracts.OutboxHandoffOutput{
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
		})
	}
	if err := store.persistLocked(); err != nil {
		store.state = before
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.OutboxHandoffBatchOutput]{
		Output: &contracts.OutboxHandoffBatchOutput{Items: results, HandoffCount: uint32(len(results))},
	}, nil
}

func ExecuteSignalTransportAdmitBatch(ctx context.Context, req sdk.TypedStepRequest[*contracts.TransportAdmitBatchConfig, *contracts.TransportAdmitBatchInput]) (*sdk.TypedStepResult[*contracts.TransportAdmitBatchOutput], error) {
	cfg := req.Config
	if cfg == nil {
		cfg = &contracts.TransportAdmitBatchConfig{}
	}
	in := req.Input
	if in == nil {
		in = &contracts.TransportAdmitBatchInput{}
	}
	items := in.GetItems()
	if len(items) == 0 {
		return nil, fmt.Errorf("signal transport admit batch: items are required")
	}
	if max := cfg.GetMaxItems(); max > 0 && len(items) > int(max) {
		return nil, fmt.Errorf("signal transport admit batch: item count exceeds max_items")
	}
	seenDeliveryRefs := map[string]struct{}{}
	seenEnvelopeRefs := map[string]struct{}{}
	seenIdempotency := map[string]struct{}{}
	for i, item := range items {
		singleIn := &contracts.TransportAdmitInput{
			StoreRef:             firstNonEmpty(in.GetStoreRef(), cfg.GetStoreRef()),
			TransportPayloadJson: item.GetTransportPayloadJson(),
			TransportEnvelope:    item.GetTransportEnvelope(),
			ExpectedTransportRef: firstNonEmpty(in.GetExpectedTransportRef(), cfg.GetExpectedTransportRef()),
			ExpectedSubjectRef:   firstNonEmpty(in.GetExpectedSubjectRef(), cfg.GetExpectedSubjectRef()),
			ExpectedRecipientRef: firstNonEmpty(in.GetExpectedRecipientRef(), cfg.GetExpectedRecipientRef()),
			IdempotencyKey:       item.GetIdempotencyKey(),
			RequestedAtUnix:      in.GetRequestedAtUnix(),
			IntegritySecretEnv:   firstNonEmpty(in.GetIntegritySecretEnv(), cfg.GetIntegritySecretEnv()),
			ProductionPolicy:     in.GetProductionPolicy() || cfg.GetProductionPolicy(),
		}
		payload, err := decodeSignalTransportEnvelope(singleIn)
		if err != nil {
			return nil, fmt.Errorf("signal transport admit batch: item %d: %w", i, err)
		}
		if _, ok := seenDeliveryRefs[payload.DeliveryRef]; ok {
			return nil, fmt.Errorf("signal transport admit batch: duplicate delivery_ref")
		}
		seenDeliveryRefs[payload.DeliveryRef] = struct{}{}
		if _, ok := seenEnvelopeRefs[payload.EnvelopeRef]; ok {
			return nil, fmt.Errorf("signal transport admit batch: duplicate envelope_ref")
		}
		seenEnvelopeRefs[payload.EnvelopeRef] = struct{}{}
		if key := firstNonEmpty(item.GetIdempotencyKey(), payload.DeliveryRef); key != "" {
			if _, ok := seenIdempotency[key]; ok {
				return nil, fmt.Errorf("signal transport admit batch: duplicate idempotency_key")
			}
			seenIdempotency[key] = struct{}{}
		}
		integritySecret, err := resolveTransportIntegritySecret(singleIn.GetIntegritySecretEnv(), singleIn.GetProductionPolicy())
		if err != nil {
			return nil, err
		}
		if err := validateSignalTransportEnvelope(payload, &contracts.TransportAdmitConfig{
			ExpectedTransportRef: cfg.GetExpectedTransportRef(),
			ExpectedSubjectRef:   cfg.GetExpectedSubjectRef(),
			ExpectedRecipientRef: cfg.GetExpectedRecipientRef(),
		}, singleIn); err != nil {
			return nil, err
		}
		if err := verifySignalTransportEnvelopeIntegrity(payload, integritySecret); err != nil {
			return nil, err
		}
	}
	results := make([]*contracts.TransportAdmitOutput, 0, len(items))
	for _, item := range items {
		result, err := ExecuteSignalTransportAdmit(ctx, sdk.TypedStepRequest[*contracts.TransportAdmitConfig, *contracts.TransportAdmitInput]{
			Config: &contracts.TransportAdmitConfig{
				StoreRef:             cfg.GetStoreRef(),
				ExpectedTransportRef: cfg.GetExpectedTransportRef(),
				ExpectedSubjectRef:   cfg.GetExpectedSubjectRef(),
				ExpectedRecipientRef: cfg.GetExpectedRecipientRef(),
				IntegritySecretEnv:   cfg.GetIntegritySecretEnv(),
				ProductionPolicy:     cfg.GetProductionPolicy(),
			},
			Input: &contracts.TransportAdmitInput{
				StoreRef:             in.GetStoreRef(),
				TransportPayloadJson: item.GetTransportPayloadJson(),
				TransportEnvelope:    item.GetTransportEnvelope(),
				ExpectedTransportRef: in.GetExpectedTransportRef(),
				ExpectedSubjectRef:   in.GetExpectedSubjectRef(),
				ExpectedRecipientRef: in.GetExpectedRecipientRef(),
				IdempotencyKey:       item.GetIdempotencyKey(),
				RequestedAtUnix:      in.GetRequestedAtUnix(),
				IntegritySecretEnv:   in.GetIntegritySecretEnv(),
				ProductionPolicy:     in.GetProductionPolicy(),
			},
		})
		if err != nil {
			return nil, err
		}
		results = append(results, result.Output)
	}
	return &sdk.TypedStepResult[*contracts.TransportAdmitBatchOutput]{
		Output: &contracts.TransportAdmitBatchOutput{Items: results, AdmittedCount: uint32(len(results))},
	}, nil
}

func ExecuteSignalTransportReceiptVerifyBatch(ctx context.Context, req sdk.TypedStepRequest[*contracts.TransportReceiptVerifyBatchConfig, *contracts.TransportReceiptVerifyBatchInput]) (*sdk.TypedStepResult[*contracts.TransportReceiptVerifyBatchOutput], error) {
	cfg := req.Config
	if cfg == nil {
		cfg = &contracts.TransportReceiptVerifyBatchConfig{}
	}
	in := req.Input
	if in == nil {
		in = &contracts.TransportReceiptVerifyBatchInput{}
	}
	items := in.GetItems()
	if len(items) == 0 {
		return nil, fmt.Errorf("signal transport receipt verify batch: items are required")
	}
	if max := cfg.GetMaxItems(); max > 0 && len(items) > int(max) {
		return nil, fmt.Errorf("signal transport receipt verify batch: item count exceeds max_items")
	}
	seenReceiptRefs := map[string]struct{}{}
	results := make([]*contracts.TransportReceiptVerifyOutput, 0, len(items))
	for i, item := range items {
		singleIn := &contracts.TransportReceiptVerifyInput{
			ReceiptJson:          item.GetReceiptJson(),
			Receipt:              item.GetReceipt(),
			TransportPayloadJson: item.GetTransportPayloadJson(),
			TransportEnvelope:    item.GetTransportEnvelope(),
			ExpectedTransportRef: cfg.GetExpectedTransportRef(),
			ExpectedSubjectRef:   cfg.GetExpectedSubjectRef(),
			ExpectedRecipientRef: cfg.GetExpectedRecipientRef(),
			ExpectedEnvelopeRef:  item.GetExpectedEnvelopeRef(),
			ExpectedStatus:       item.GetExpectedStatus(),
			ExpectedKeyIdRef:     cfg.GetExpectedKeyIdRef(),
			ReplayCacheRef:       cfg.GetReplayCacheRef(),
			RequestedAtUnix:      in.GetRequestedAtUnix(),
			IntegritySecretEnv:   firstNonEmpty(in.GetIntegritySecretEnv(), cfg.GetIntegritySecretEnv()),
			ProductionPolicy:     in.GetProductionPolicy() || cfg.GetProductionPolicy(),
			MaxAgeSeconds:        cfg.GetMaxAgeSeconds(),
		}
		receipt, err := decodeTransportReceipt(singleIn)
		if err != nil {
			return nil, fmt.Errorf("signal transport receipt verify batch: item %d: %w", i, err)
		}
		if _, ok := seenReceiptRefs[receipt.ReceiptRef]; ok {
			return nil, fmt.Errorf("signal transport receipt verify batch: duplicate receipt_ref")
		}
		seenReceiptRefs[receipt.ReceiptRef] = struct{}{}
		result, err := ExecuteSignalTransportReceiptVerify(ctx, sdk.TypedStepRequest[*contracts.TransportReceiptVerifyConfig, *contracts.TransportReceiptVerifyInput]{
			Config: &contracts.TransportReceiptVerifyConfig{
				IntegritySecretEnv: cfg.GetIntegritySecretEnv(),
				ProductionPolicy:   cfg.GetProductionPolicy(),
				MaxAgeSeconds:      cfg.GetMaxAgeSeconds(),
			},
			Input: singleIn,
		})
		if err != nil {
			return nil, err
		}
		results = append(results, result.Output)
	}
	return &sdk.TypedStepResult[*contracts.TransportReceiptVerifyBatchOutput]{
		Output: &contracts.TransportReceiptVerifyBatchOutput{Items: results, VerifiedCount: uint32(len(results))},
	}, nil
}

func ExecuteSignalOutboxAckBatch(ctx context.Context, req sdk.TypedStepRequest[*contracts.OutboxAckBatchConfig, *contracts.OutboxAckBatchInput]) (*sdk.TypedStepResult[*contracts.OutboxAckBatchOutput], error) {
	items := req.Input.GetItems()
	if len(items) == 0 {
		return nil, fmt.Errorf("signal outbox ack batch: items are required")
	}
	if max := req.Config.GetMaxItems(); max > 0 && len(items) > int(max) {
		return nil, fmt.Errorf("signal outbox ack batch: item count exceeds max_items")
	}
	results := make([]*contracts.OutboxAckOutput, 0, len(items))
	for _, item := range items {
		result, err := ExecuteSignalOutboxAck(ctx, sdk.TypedStepRequest[*contracts.OutboxAckConfig, *contracts.OutboxAckInput]{
			Config: &contracts.OutboxAckConfig{StoreRef: req.Config.GetStoreRef()},
			Input:  &contracts.OutboxAckInput{StoreRef: req.Input.GetStoreRef(), EnvelopeRef: item.GetEnvelopeRef(), LeaseRef: item.GetLeaseRef(), AckedByRef: item.GetAckedByRef(), RequestedAtUnix: req.Input.GetRequestedAtUnix()},
		})
		if err != nil {
			return nil, err
		}
		results = append(results, result.Output)
	}
	return &sdk.TypedStepResult[*contracts.OutboxAckBatchOutput]{Output: &contracts.OutboxAckBatchOutput{Items: results, AckedCount: uint32(len(results))}}, nil
}

func ExecuteSignalOutboxReleaseBatch(ctx context.Context, req sdk.TypedStepRequest[*contracts.OutboxReleaseBatchConfig, *contracts.OutboxReleaseBatchInput]) (*sdk.TypedStepResult[*contracts.OutboxReleaseBatchOutput], error) {
	items := req.Input.GetItems()
	if len(items) == 0 {
		return nil, fmt.Errorf("signal outbox release batch: items are required")
	}
	if max := req.Config.GetMaxItems(); max > 0 && len(items) > int(max) {
		return nil, fmt.Errorf("signal outbox release batch: item count exceeds max_items")
	}
	results := make([]*contracts.OutboxReleaseOutput, 0, len(items))
	for _, item := range items {
		result, err := ExecuteSignalOutboxRelease(ctx, sdk.TypedStepRequest[*contracts.OutboxReleaseConfig, *contracts.OutboxReleaseInput]{
			Config: &contracts.OutboxReleaseConfig{StoreRef: req.Config.GetStoreRef(), DeadLetterOnMaxAttempts: req.Config.GetDeadLetterOnMaxAttempts()},
			Input:  &contracts.OutboxReleaseInput{StoreRef: req.Input.GetStoreRef(), EnvelopeRef: item.GetEnvelopeRef(), LeaseRef: item.GetLeaseRef(), ReleasedByRef: item.GetReleasedByRef(), LastErrorRef: item.GetLastErrorRef(), MaxAttempts: item.GetMaxAttempts(), RequestedAtUnix: req.Input.GetRequestedAtUnix(), DeadLetterOnMaxAttempts: req.Input.GetDeadLetterOnMaxAttempts()},
		})
		if err != nil {
			return nil, err
		}
		results = append(results, result.Output)
	}
	return &sdk.TypedStepResult[*contracts.OutboxReleaseBatchOutput]{Output: &contracts.OutboxReleaseBatchOutput{Items: results, ReleasedCount: uint32(len(results))}}, nil
}

func ExecuteSignalInboxAckBatch(ctx context.Context, req sdk.TypedStepRequest[*contracts.InboxAckBatchConfig, *contracts.InboxAckBatchInput]) (*sdk.TypedStepResult[*contracts.InboxAckBatchOutput], error) {
	items := req.Input.GetItems()
	if len(items) == 0 {
		return nil, fmt.Errorf("signal inbox ack batch: items are required")
	}
	if max := req.Config.GetMaxItems(); max > 0 && len(items) > int(max) {
		return nil, fmt.Errorf("signal inbox ack batch: item count exceeds max_items")
	}
	results := make([]*contracts.InboxAckOutput, 0, len(items))
	for _, item := range items {
		result, err := ExecuteSignalInboxAck(ctx, sdk.TypedStepRequest[*contracts.InboxAckConfig, *contracts.InboxAckInput]{
			Config: &contracts.InboxAckConfig{StoreRef: req.Config.GetStoreRef()},
			Input:  &contracts.InboxAckInput{StoreRef: req.Input.GetStoreRef(), EnvelopeRef: item.GetEnvelopeRef(), LeaseRef: item.GetLeaseRef(), AckedByRef: item.GetAckedByRef(), RequestedAtUnix: req.Input.GetRequestedAtUnix()},
		})
		if err != nil {
			return nil, err
		}
		results = append(results, result.Output)
	}
	return &sdk.TypedStepResult[*contracts.InboxAckBatchOutput]{Output: &contracts.InboxAckBatchOutput{Items: results, AckedCount: uint32(len(results))}}, nil
}

func ExecuteSignalInboxReleaseBatch(ctx context.Context, req sdk.TypedStepRequest[*contracts.InboxReleaseBatchConfig, *contracts.InboxReleaseBatchInput]) (*sdk.TypedStepResult[*contracts.InboxReleaseBatchOutput], error) {
	items := req.Input.GetItems()
	if len(items) == 0 {
		return nil, fmt.Errorf("signal inbox release batch: items are required")
	}
	if max := req.Config.GetMaxItems(); max > 0 && len(items) > int(max) {
		return nil, fmt.Errorf("signal inbox release batch: item count exceeds max_items")
	}
	results := make([]*contracts.InboxReleaseOutput, 0, len(items))
	for _, item := range items {
		result, err := ExecuteSignalInboxRelease(ctx, sdk.TypedStepRequest[*contracts.InboxReleaseConfig, *contracts.InboxReleaseInput]{
			Config: &contracts.InboxReleaseConfig{StoreRef: req.Config.GetStoreRef(), DeadLetterOnMaxAttempts: req.Config.GetDeadLetterOnMaxAttempts()},
			Input:  &contracts.InboxReleaseInput{StoreRef: req.Input.GetStoreRef(), EnvelopeRef: item.GetEnvelopeRef(), LeaseRef: item.GetLeaseRef(), ReleasedByRef: item.GetReleasedByRef(), LastErrorRef: item.GetLastErrorRef(), MaxAttempts: item.GetMaxAttempts(), RequestedAtUnix: req.Input.GetRequestedAtUnix(), DeadLetterOnMaxAttempts: req.Input.GetDeadLetterOnMaxAttempts()},
		})
		if err != nil {
			return nil, err
		}
		results = append(results, result.Output)
	}
	return &sdk.TypedStepResult[*contracts.InboxReleaseBatchOutput]{Output: &contracts.InboxReleaseBatchOutput{Items: results, ReleasedCount: uint32(len(results))}}, nil
}

func ExecuteSignalInboxDeadLetterBatch(ctx context.Context, req sdk.TypedStepRequest[*contracts.InboxDeadLetterBatchConfig, *contracts.InboxDeadLetterBatchInput]) (*sdk.TypedStepResult[*contracts.InboxDeadLetterBatchOutput], error) {
	items := req.Input.GetItems()
	if len(items) == 0 {
		return nil, fmt.Errorf("signal inbox dead-letter batch: items are required")
	}
	if max := req.Config.GetMaxItems(); max > 0 && len(items) > int(max) {
		return nil, fmt.Errorf("signal inbox dead-letter batch: item count exceeds max_items")
	}
	results := make([]*contracts.InboxDeadLetterOutput, 0, len(items))
	for _, item := range items {
		result, err := ExecuteSignalInboxDeadLetter(ctx, sdk.TypedStepRequest[*contracts.InboxDeadLetterConfig, *contracts.InboxDeadLetterInput]{
			Config: &contracts.InboxDeadLetterConfig{StoreRef: req.Config.GetStoreRef()},
			Input:  &contracts.InboxDeadLetterInput{StoreRef: req.Input.GetStoreRef(), EnvelopeRef: item.GetEnvelopeRef(), LeaseRef: item.GetLeaseRef(), DeadLetteredByRef: item.GetDeadLetteredByRef(), ReasonRef: item.GetReasonRef(), RequestedAtUnix: req.Input.GetRequestedAtUnix()},
		})
		if err != nil {
			return nil, err
		}
		results = append(results, result.Output)
	}
	return &sdk.TypedStepResult[*contracts.InboxDeadLetterBatchOutput]{Output: &contracts.InboxDeadLetterBatchOutput{Items: results, DeadLetteredCount: uint32(len(results))}}, nil
}

func ExecuteSignalDevicePublish(context.Context, sdk.TypedStepRequest[*contracts.DevicePublishConfig, *contracts.DevicePublishInput]) (*sdk.TypedStepResult[*contracts.DevicePublishOutput], error) {
	return nil, fmt.Errorf("signal device publish: not implemented")
}

func ExecuteSignalDeviceList(context.Context, sdk.TypedStepRequest[*contracts.DeviceListConfig, *contracts.DeviceListInput]) (*sdk.TypedStepResult[*contracts.DeviceListOutput], error) {
	return nil, fmt.Errorf("signal device list: not implemented")
}

func ExecuteSignalDeviceRevoke(context.Context, sdk.TypedStepRequest[*contracts.DeviceRevokeConfig, *contracts.DeviceRevokeInput]) (*sdk.TypedStepResult[*contracts.DeviceRevokeOutput], error) {
	return nil, fmt.Errorf("signal device revoke: not implemented")
}

func ExecuteSignalDeviceFanoutPrepare(context.Context, sdk.TypedStepRequest[*contracts.DeviceFanoutPrepareConfig, *contracts.DeviceFanoutPrepareInput]) (*sdk.TypedStepResult[*contracts.DeviceFanoutPrepareOutput], error) {
	return nil, fmt.Errorf("signal device fanout prepare: not implemented")
}
