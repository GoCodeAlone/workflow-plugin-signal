package internal

import (
	"context"
	"fmt"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

func ExecuteSignalOutboxEnqueue(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.OutboxEnqueueConfig, *contracts.OutboxEnqueueInput],
) (*sdk.TypedStepResult[*contracts.OutboxEnqueueOutput], error) {
	store, err := lookupSignalEnvelopeStore(firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()))
	if err != nil {
		return nil, err
	}
	record, err := store.enqueueOutbox(req.Input)
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.OutboxEnqueueOutput]{
		Output: &contracts.OutboxEnqueueOutput{
			EnvelopeRef: record.EnvelopeRef,
			Status:      record.Status,
			Metadata:    envelopeMetadata(record),
		},
	}, nil
}

func ExecuteSignalOutboxEnqueueBatch(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.OutboxEnqueueBatchConfig, *contracts.OutboxEnqueueBatchInput],
) (*sdk.TypedStepResult[*contracts.OutboxEnqueueBatchOutput], error) {
	input := &contracts.OutboxEnqueueBatchInput{
		StoreRef:        firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()),
		Items:           req.Input.GetItems(),
		BatchRef:        req.Input.GetBatchRef(),
		RequestedAtUnix: req.Input.GetRequestedAtUnix(),
	}
	store, err := lookupSignalEnvelopeStore(input.GetStoreRef())
	if err != nil {
		return nil, err
	}
	results, err := store.enqueueOutboxBatch(input, req.Config.GetMaxItems())
	if err != nil {
		return nil, err
	}
	var enqueuedCount, existingCount uint32
	for _, result := range results {
		if result.GetExisting() {
			existingCount++
		} else {
			enqueuedCount++
		}
	}
	return &sdk.TypedStepResult[*contracts.OutboxEnqueueBatchOutput]{
		Output: &contracts.OutboxEnqueueBatchOutput{
			BatchRef:      firstNonEmpty(input.GetBatchRef(), "signal-outbox-batch://"+sanitizeEnvelopeRefPart(input.GetStoreRef())),
			Items:         results,
			EnqueuedCount: enqueuedCount,
			ExistingCount: existingCount,
		},
	}, nil
}

func ExecuteSignalOutboxClaim(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.OutboxClaimConfig, *contracts.OutboxClaimInput],
) (*sdk.TypedStepResult[*contracts.OutboxClaimOutput], error) {
	store, err := lookupSignalEnvelopeStore(firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()))
	if err != nil {
		return nil, err
	}
	record, err := store.claimOutbox(req.Input)
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.OutboxClaimOutput]{
		Output: &contracts.OutboxClaimOutput{
			EnvelopeRef: record.EnvelopeRef,
			Status:      record.Status,
			Envelope:    cloneSignalEnvelope(record.Envelope),
			LeaseRef:    record.LeaseRef,
			Metadata:    envelopeMetadata(record),
		},
	}, nil
}

func ExecuteSignalOutboxClaimNext(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.OutboxClaimNextConfig, *contracts.OutboxClaimNextInput],
) (*sdk.TypedStepResult[*contracts.OutboxClaimNextOutput], error) {
	input := &contracts.OutboxClaimNextInput{
		StoreRef:        firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()),
		ClaimantRef:     req.Input.GetClaimantRef(),
		LeaseId:         req.Input.GetLeaseId(),
		Status:          firstNonEmpty(req.Input.GetStatus(), req.Config.GetStatus()),
		SenderRef:       req.Input.GetSenderRef(),
		RecipientRef:    req.Input.GetRecipientRef(),
		MessageRef:      req.Input.GetMessageRef(),
		EnvelopeRefs:    req.Input.GetEnvelopeRefs(),
		OlderThanUnix:   req.Input.GetOlderThanUnix(),
		NotBeforeUnix:   req.Input.GetNotBeforeUnix(),
		MaxAttempts:     firstNonZero(req.Input.GetMaxAttempts(), req.Config.GetMaxAttempts()),
		RequestedAtUnix: req.Input.GetRequestedAtUnix(),
	}
	store, err := lookupSignalEnvelopeStore(input.GetStoreRef())
	if err != nil {
		return nil, err
	}
	record, err := store.claimOutboxNext(input)
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.OutboxClaimNextOutput]{
		Output: &contracts.OutboxClaimNextOutput{
			EnvelopeRef: record.EnvelopeRef,
			Status:      record.Status,
			Envelope:    cloneSignalEnvelope(record.Envelope),
			LeaseRef:    record.LeaseRef,
			Metadata:    envelopeMetadata(record),
		},
	}, nil
}

func ExecuteSignalOutboxClaimBatch(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.OutboxClaimBatchConfig, *contracts.OutboxClaimBatchInput],
) (*sdk.TypedStepResult[*contracts.OutboxClaimBatchOutput], error) {
	input := &contracts.OutboxClaimBatchInput{
		StoreRef:        firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()),
		ClaimantRef:     req.Input.GetClaimantRef(),
		LeaseId:         req.Input.GetLeaseId(),
		Status:          firstNonEmpty(req.Input.GetStatus(), req.Config.GetStatus()),
		Limit:           req.Input.GetLimit(),
		SenderRef:       req.Input.GetSenderRef(),
		RecipientRef:    req.Input.GetRecipientRef(),
		MessageRef:      req.Input.GetMessageRef(),
		EnvelopeRefs:    req.Input.GetEnvelopeRefs(),
		OlderThanUnix:   req.Input.GetOlderThanUnix(),
		NotBeforeUnix:   req.Input.GetNotBeforeUnix(),
		MaxAttempts:     firstNonZero(req.Input.GetMaxAttempts(), req.Config.GetMaxAttempts()),
		RequestedAtUnix: req.Input.GetRequestedAtUnix(),
	}
	store, err := lookupSignalEnvelopeStore(input.GetStoreRef())
	if err != nil {
		return nil, err
	}
	records, err := store.claimOutboxBatch(input, req.Config.GetMaxItems())
	if err != nil {
		return nil, err
	}
	items := make([]*contracts.OutboxClaimOutput, 0, len(records))
	for _, record := range records {
		items = append(items, &contracts.OutboxClaimOutput{
			EnvelopeRef: record.EnvelopeRef,
			Status:      record.Status,
			Envelope:    cloneSignalEnvelope(record.Envelope),
			LeaseRef:    record.LeaseRef,
			Metadata:    envelopeMetadata(record),
		})
	}
	return &sdk.TypedStepResult[*contracts.OutboxClaimBatchOutput]{
		Output: &contracts.OutboxClaimBatchOutput{
			Items:        items,
			ClaimedCount: uint32(len(items)),
		},
	}, nil
}

func ExecuteSignalOutboxAck(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.OutboxAckConfig, *contracts.OutboxAckInput],
) (*sdk.TypedStepResult[*contracts.OutboxAckOutput], error) {
	store, err := lookupSignalEnvelopeStore(firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()))
	if err != nil {
		return nil, err
	}
	record, err := store.ackOutbox(req.Input)
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.OutboxAckOutput]{
		Output: &contracts.OutboxAckOutput{
			EnvelopeRef: record.EnvelopeRef,
			Status:      record.Status,
			Metadata:    envelopeMetadata(record),
		},
	}, nil
}

func ExecuteSignalOutboxRelease(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.OutboxReleaseConfig, *contracts.OutboxReleaseInput],
) (*sdk.TypedStepResult[*contracts.OutboxReleaseOutput], error) {
	store, err := lookupSignalEnvelopeStore(firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()))
	if err != nil {
		return nil, err
	}
	deadLetterOnMaxAttempts := req.Config.GetDeadLetterOnMaxAttempts() || req.Input.GetDeadLetterOnMaxAttempts()
	record, err := store.releaseOutbox(req.Input, deadLetterOnMaxAttempts)
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.OutboxReleaseOutput]{
		Output: &contracts.OutboxReleaseOutput{
			EnvelopeRef: record.EnvelopeRef,
			Status:      record.Status,
			Metadata:    envelopeMetadata(record),
		},
	}, nil
}

func ExecuteSignalEnvelopeStatus(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.EnvelopeStatusConfig, *contracts.EnvelopeStatusInput],
) (*sdk.TypedStepResult[*contracts.EnvelopeStatusOutput], error) {
	input := &contracts.EnvelopeStatusInput{
		StoreRef:     firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()),
		Queue:        firstNonEmpty(req.Input.GetQueue(), req.Config.GetQueue()),
		Status:       firstNonEmpty(req.Input.GetStatus(), req.Config.GetStatus()),
		EnvelopeRef:  firstNonEmpty(req.Input.GetEnvelopeRef(), req.Config.GetEnvelopeRef()),
		MessageRef:   firstNonEmpty(req.Input.GetMessageRef(), req.Config.GetMessageRef()),
		SenderRef:    firstNonEmpty(req.Input.GetSenderRef(), req.Config.GetSenderRef()),
		RecipientRef: firstNonEmpty(req.Input.GetRecipientRef(), req.Config.GetRecipientRef()),
		Limit:        firstNonZero(req.Input.GetLimit(), req.Config.GetLimit()),
	}
	store, err := lookupSignalEnvelopeStore(input.GetStoreRef())
	if err != nil {
		return nil, err
	}
	items, truncated, err := store.status(input)
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.EnvelopeStatusOutput]{
		Output: &contracts.EnvelopeStatusOutput{
			Items:     items,
			Count:     uint32(len(items)),
			Truncated: truncated,
			StatusRef: "signal-envelope-status://" + sanitizeEnvelopeRefPart(input.GetStoreRef()),
		},
	}, nil
}

func ExecuteSignalOutboxDeadLetter(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.OutboxDeadLetterConfig, *contracts.OutboxDeadLetterInput],
) (*sdk.TypedStepResult[*contracts.OutboxDeadLetterOutput], error) {
	store, err := lookupSignalEnvelopeStore(firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()))
	if err != nil {
		return nil, err
	}
	record, err := store.deadLetterOutbox(req.Input)
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.OutboxDeadLetterOutput]{
		Output: &contracts.OutboxDeadLetterOutput{
			EnvelopeRef: record.EnvelopeRef,
			Status:      record.Status,
			Metadata:    envelopeMetadata(record),
		},
	}, nil
}

func ExecuteSignalOutboxRequeue(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.OutboxRequeueConfig, *contracts.OutboxRequeueInput],
) (*sdk.TypedStepResult[*contracts.OutboxRequeueOutput], error) {
	input := &contracts.OutboxRequeueInput{
		StoreRef:        firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()),
		EnvelopeRef:     req.Input.GetEnvelopeRef(),
		RequeuedByRef:   req.Input.GetRequeuedByRef(),
		ReasonRef:       req.Input.GetReasonRef(),
		RequestedAtUnix: req.Input.GetRequestedAtUnix(),
		ClearLastError:  req.Input.GetClearLastError(),
	}
	store, err := lookupSignalEnvelopeStore(input.GetStoreRef())
	if err != nil {
		return nil, err
	}
	record, err := store.requeueOutbox(input)
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.OutboxRequeueOutput]{
		Output: &contracts.OutboxRequeueOutput{
			EnvelopeRef: record.EnvelopeRef,
			Status:      record.Status,
			Metadata:    envelopeMetadata(record),
		},
	}, nil
}

func ExecuteSignalEnvelopePurge(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.EnvelopePurgeConfig, *contracts.EnvelopePurgeInput],
) (*sdk.TypedStepResult[*contracts.EnvelopePurgeOutput], error) {
	input := &contracts.EnvelopePurgeInput{
		StoreRef:        firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()),
		Queue:           firstNonEmpty(req.Input.GetQueue(), req.Config.GetQueue()),
		Status:          firstNonEmpty(req.Input.GetStatus(), req.Config.GetStatus()),
		EnvelopeRef:     firstNonEmpty(req.Input.GetEnvelopeRef(), req.Config.GetEnvelopeRef()),
		MessageRef:      firstNonEmpty(req.Input.GetMessageRef(), req.Config.GetMessageRef()),
		SenderRef:       firstNonEmpty(req.Input.GetSenderRef(), req.Config.GetSenderRef()),
		RecipientRef:    firstNonEmpty(req.Input.GetRecipientRef(), req.Config.GetRecipientRef()),
		OlderThanUnix:   firstNonZeroInt64(req.Input.GetOlderThanUnix(), req.Config.GetOlderThanUnix()),
		Limit:           firstNonZero(req.Input.GetLimit(), req.Config.GetLimit()),
		ExecutePurge:    req.Input.GetExecutePurge() || req.Config.GetExecutePurge(),
		PurgedByRef:     req.Input.GetPurgedByRef(),
		ReasonRef:       req.Input.GetReasonRef(),
		RequestedAtUnix: req.Input.GetRequestedAtUnix(),
	}
	store, err := lookupSignalEnvelopeStore(input.GetStoreRef())
	if err != nil {
		return nil, err
	}
	items, matchedCount, _, err := store.purge(input)
	if err != nil {
		return nil, err
	}
	purgedCount := uint32(0)
	if input.GetExecutePurge() {
		purgedCount = uint32(len(items))
	}
	return &sdk.TypedStepResult[*contracts.EnvelopePurgeOutput]{
		Output: &contracts.EnvelopePurgeOutput{
			Items:        items,
			MatchedCount: uint32(matchedCount),
			PurgedCount:  purgedCount,
			Preview:      !input.GetExecutePurge(),
			PurgeRef:     "signal-envelope-purge://" + sanitizeEnvelopeRefPart(input.GetStoreRef()),
		},
	}, nil
}

func ExecuteSignalInboxReceive(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.InboxReceiveConfig, *contracts.InboxReceiveInput],
) (*sdk.TypedStepResult[*contracts.InboxReceiveOutput], error) {
	store, err := lookupSignalEnvelopeStore(firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()))
	if err != nil {
		return nil, err
	}
	record, err := store.receiveInbox(req.Input)
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.InboxReceiveOutput]{
		Output: &contracts.InboxReceiveOutput{
			EnvelopeRef: record.EnvelopeRef,
			Status:      record.Status,
			Metadata:    envelopeMetadata(record),
		},
	}, nil
}

func ExecuteSignalInboxClaim(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.InboxClaimConfig, *contracts.InboxClaimInput],
) (*sdk.TypedStepResult[*contracts.InboxClaimOutput], error) {
	input := &contracts.InboxClaimInput{
		StoreRef:        firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()),
		EnvelopeRef:     req.Input.GetEnvelopeRef(),
		ClaimantRef:     req.Input.GetClaimantRef(),
		LeaseId:         req.Input.GetLeaseId(),
		RequestedAtUnix: req.Input.GetRequestedAtUnix(),
		LeaseTtlSeconds: firstNonZero(req.Input.GetLeaseTtlSeconds(), req.Config.GetLeaseTtlSeconds()),
	}
	store, err := lookupSignalEnvelopeStore(input.GetStoreRef())
	if err != nil {
		return nil, err
	}
	record, err := store.claimInbox(input)
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.InboxClaimOutput]{
		Output: &contracts.InboxClaimOutput{
			EnvelopeRef: record.EnvelopeRef,
			Status:      record.Status,
			Envelope:    cloneSignalEnvelope(record.Envelope),
			LeaseRef:    record.LeaseRef,
			Metadata:    envelopeMetadata(record),
		},
	}, nil
}

func ExecuteSignalInboxReclaimStale(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.InboxReclaimStaleConfig, *contracts.InboxReclaimStaleInput],
) (*sdk.TypedStepResult[*contracts.InboxReclaimStaleOutput], error) {
	input := &contracts.InboxReclaimStaleInput{
		StoreRef:        firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()),
		EnvelopeRef:     req.Input.GetEnvelopeRef(),
		ReclaimedByRef:  req.Input.GetReclaimedByRef(),
		ReasonRef:       req.Input.GetReasonRef(),
		RequestedAtUnix: req.Input.GetRequestedAtUnix(),
	}
	store, err := lookupSignalEnvelopeStore(input.GetStoreRef())
	if err != nil {
		return nil, err
	}
	record, err := store.reclaimStaleInbox(input)
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.InboxReclaimStaleOutput]{
		Output: &contracts.InboxReclaimStaleOutput{
			EnvelopeRef: record.EnvelopeRef,
			Status:      record.Status,
			Metadata:    envelopeMetadata(record),
		},
	}, nil
}

func ExecuteSignalInboxRelease(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.InboxReleaseConfig, *contracts.InboxReleaseInput],
) (*sdk.TypedStepResult[*contracts.InboxReleaseOutput], error) {
	input := &contracts.InboxReleaseInput{
		StoreRef:                firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()),
		EnvelopeRef:             req.Input.GetEnvelopeRef(),
		LeaseRef:                req.Input.GetLeaseRef(),
		ReleasedByRef:           req.Input.GetReleasedByRef(),
		LastErrorRef:            req.Input.GetLastErrorRef(),
		MaxAttempts:             req.Input.GetMaxAttempts(),
		RequestedAtUnix:         req.Input.GetRequestedAtUnix(),
		DeadLetterOnMaxAttempts: req.Input.GetDeadLetterOnMaxAttempts(),
	}
	store, err := lookupSignalEnvelopeStore(input.GetStoreRef())
	if err != nil {
		return nil, err
	}
	record, err := store.releaseInbox(input, req.Config.GetDeadLetterOnMaxAttempts() || input.GetDeadLetterOnMaxAttempts())
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.InboxReleaseOutput]{
		Output: &contracts.InboxReleaseOutput{
			EnvelopeRef: record.EnvelopeRef,
			Status:      record.Status,
			Metadata:    envelopeMetadata(record),
		},
	}, nil
}

func ExecuteSignalInboxAck(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.InboxAckConfig, *contracts.InboxAckInput],
) (*sdk.TypedStepResult[*contracts.InboxAckOutput], error) {
	input := &contracts.InboxAckInput{
		StoreRef:        firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()),
		EnvelopeRef:     req.Input.GetEnvelopeRef(),
		LeaseRef:        req.Input.GetLeaseRef(),
		AckedByRef:      req.Input.GetAckedByRef(),
		RequestedAtUnix: req.Input.GetRequestedAtUnix(),
	}
	store, err := lookupSignalEnvelopeStore(input.GetStoreRef())
	if err != nil {
		return nil, err
	}
	record, err := store.ackInbox(input)
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.InboxAckOutput]{
		Output: &contracts.InboxAckOutput{
			EnvelopeRef: record.EnvelopeRef,
			Status:      record.Status,
			Metadata:    envelopeMetadata(record),
		},
	}, nil
}

func ExecuteSignalInboxDeadLetter(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.InboxDeadLetterConfig, *contracts.InboxDeadLetterInput],
) (*sdk.TypedStepResult[*contracts.InboxDeadLetterOutput], error) {
	input := &contracts.InboxDeadLetterInput{
		StoreRef:          firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()),
		EnvelopeRef:       req.Input.GetEnvelopeRef(),
		LeaseRef:          req.Input.GetLeaseRef(),
		DeadLetteredByRef: req.Input.GetDeadLetteredByRef(),
		ReasonRef:         req.Input.GetReasonRef(),
		RequestedAtUnix:   req.Input.GetRequestedAtUnix(),
	}
	store, err := lookupSignalEnvelopeStore(input.GetStoreRef())
	if err != nil {
		return nil, err
	}
	record, err := store.deadLetterInbox(input)
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.InboxDeadLetterOutput]{
		Output: &contracts.InboxDeadLetterOutput{
			EnvelopeRef: record.EnvelopeRef,
			Status:      record.Status,
			Metadata:    envelopeMetadata(record),
		},
	}, nil
}

func ExecuteSignalInboxRequeue(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.InboxRequeueConfig, *contracts.InboxRequeueInput],
) (*sdk.TypedStepResult[*contracts.InboxRequeueOutput], error) {
	input := &contracts.InboxRequeueInput{
		StoreRef:        firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()),
		EnvelopeRef:     req.Input.GetEnvelopeRef(),
		RequeuedByRef:   req.Input.GetRequeuedByRef(),
		ReasonRef:       req.Input.GetReasonRef(),
		RequestedAtUnix: req.Input.GetRequestedAtUnix(),
		ClearLastError:  req.Input.GetClearLastError(),
	}
	store, err := lookupSignalEnvelopeStore(input.GetStoreRef())
	if err != nil {
		return nil, err
	}
	record, err := store.requeueInbox(input)
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.InboxRequeueOutput]{
		Output: &contracts.InboxRequeueOutput{
			EnvelopeRef: record.EnvelopeRef,
			Status:      record.Status,
			Metadata:    envelopeMetadata(record),
		},
	}, nil
}

func ExecuteSignalInboxClaimNext(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.InboxClaimNextConfig, *contracts.InboxClaimNextInput],
) (*sdk.TypedStepResult[*contracts.InboxClaimNextOutput], error) {
	input := &contracts.InboxClaimNextInput{
		StoreRef:        firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()),
		ClaimantRef:     req.Input.GetClaimantRef(),
		LeaseId:         req.Input.GetLeaseId(),
		Status:          firstNonEmpty(req.Input.GetStatus(), req.Config.GetStatus()),
		RecipientRef:    req.Input.GetRecipientRef(),
		MessageRef:      req.Input.GetMessageRef(),
		EnvelopeRefs:    req.Input.GetEnvelopeRefs(),
		OlderThanUnix:   req.Input.GetOlderThanUnix(),
		NotBeforeUnix:   req.Input.GetNotBeforeUnix(),
		LeaseTtlSeconds: firstNonZero(req.Input.GetLeaseTtlSeconds(), req.Config.GetLeaseTtlSeconds()),
		MaxAttempts:     firstNonZero(req.Input.GetMaxAttempts(), req.Config.GetMaxAttempts()),
		RequestedAtUnix: req.Input.GetRequestedAtUnix(),
	}
	store, err := lookupSignalEnvelopeStore(input.GetStoreRef())
	if err != nil {
		return nil, err
	}
	record, err := store.claimInboxNext(input)
	if err != nil {
		return nil, err
	}
	return &sdk.TypedStepResult[*contracts.InboxClaimNextOutput]{
		Output: &contracts.InboxClaimNextOutput{
			EnvelopeRef: record.EnvelopeRef,
			Status:      record.Status,
			Envelope:    cloneSignalEnvelope(record.Envelope),
			LeaseRef:    record.LeaseRef,
			Metadata:    envelopeMetadata(record),
		},
	}, nil
}

func ExecuteSignalInboxClaimBatch(
	_ context.Context,
	req sdk.TypedStepRequest[*contracts.InboxClaimBatchConfig, *contracts.InboxClaimBatchInput],
) (*sdk.TypedStepResult[*contracts.InboxClaimBatchOutput], error) {
	input := &contracts.InboxClaimBatchInput{
		StoreRef:        firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()),
		ClaimantRef:     req.Input.GetClaimantRef(),
		LeaseId:         req.Input.GetLeaseId(),
		Status:          firstNonEmpty(req.Input.GetStatus(), req.Config.GetStatus()),
		Limit:           req.Input.GetLimit(),
		RecipientRef:    req.Input.GetRecipientRef(),
		MessageRef:      req.Input.GetMessageRef(),
		EnvelopeRefs:    req.Input.GetEnvelopeRefs(),
		OlderThanUnix:   req.Input.GetOlderThanUnix(),
		NotBeforeUnix:   req.Input.GetNotBeforeUnix(),
		LeaseTtlSeconds: firstNonZero(req.Input.GetLeaseTtlSeconds(), req.Config.GetLeaseTtlSeconds()),
		MaxAttempts:     firstNonZero(req.Input.GetMaxAttempts(), req.Config.GetMaxAttempts()),
		RequestedAtUnix: req.Input.GetRequestedAtUnix(),
	}
	store, err := lookupSignalEnvelopeStore(input.GetStoreRef())
	if err != nil {
		return nil, err
	}
	records, err := store.claimInboxBatch(input, req.Config.GetMaxItems())
	if err != nil {
		return nil, err
	}
	items := make([]*contracts.InboxClaimOutput, 0, len(records))
	for _, record := range records {
		items = append(items, &contracts.InboxClaimOutput{
			EnvelopeRef: record.EnvelopeRef,
			Status:      record.Status,
			Envelope:    cloneSignalEnvelope(record.Envelope),
			LeaseRef:    record.LeaseRef,
			Metadata:    envelopeMetadata(record),
		})
	}
	return &sdk.TypedStepResult[*contracts.InboxClaimBatchOutput]{
		Output: &contracts.InboxClaimBatchOutput{
			Items:        items,
			ClaimedCount: uint32(len(items)),
		},
	}, nil
}

func ExecuteSignalInboxDecrypt(
	ctx context.Context,
	req sdk.TypedStepRequest[*contracts.InboxDecryptConfig, *contracts.InboxDecryptInput],
) (*sdk.TypedStepResult[*contracts.InboxDecryptOutput], error) {
	store, err := lookupSignalEnvelopeStore(firstNonEmpty(req.Input.GetStoreRef(), req.Config.GetStoreRef()))
	if err != nil {
		return nil, err
	}
	if req.Input.GetCustodyRef() == "" {
		return nil, fmt.Errorf("signal inbox decrypt: custody_ref is required")
	}
	if req.Input.GetAuthzRef() == "" {
		return nil, fmt.Errorf("signal inbox decrypt: authz_ref is required")
	}
	record, err := store.inbox(req.Input.GetEnvelopeRef(), req.Input.GetLeaseRef())
	if err != nil {
		return nil, err
	}
	decrypted, err := ExecuteSignalDecrypt(ctx, sdk.TypedStepRequest[*contracts.SignalDecryptConfig, *contracts.SignalDecryptInput]{
		Config: &contracts.SignalDecryptConfig{
			IdentityRef:       firstNonEmpty(req.Input.GetIdentityRef(), req.Config.GetIdentityRef()),
			RequiredPrincipal: req.Config.GetRequiredPrincipal(),
		},
		Input: &contracts.SignalDecryptInput{
			IdentityRef: firstNonEmpty(req.Input.GetIdentityRef(), req.Config.GetIdentityRef()),
			Principal:   req.Input.GetPrincipal(),
			Envelope:    cloneSignalEnvelope(record.Envelope),
		},
	})
	if err != nil {
		return nil, err
	}
	metadata := envelopeMetadata(record)
	metadata.CustodyRef = req.Input.GetCustodyRef()
	metadata.AuthzRef = req.Input.GetAuthzRef()
	return &sdk.TypedStepResult[*contracts.InboxDecryptOutput]{
		Output: &contracts.InboxDecryptOutput{
			Denied:    decrypted.Output.GetDenied(),
			Error:     decrypted.Output.GetError(),
			Plaintext: decrypted.Output.GetPlaintext(),
			Metadata:  metadata,
		},
	}, nil
}
