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
	record, err := store.inbox(req.Input.GetEnvelopeRef())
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
