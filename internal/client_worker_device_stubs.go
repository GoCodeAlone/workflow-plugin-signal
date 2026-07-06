package internal

import (
	"context"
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

func ExecuteSignalOutboxHandoffBatch(context.Context, sdk.TypedStepRequest[*contracts.OutboxHandoffBatchConfig, *contracts.OutboxHandoffBatchInput]) (*sdk.TypedStepResult[*contracts.OutboxHandoffBatchOutput], error) {
	return nil, fmt.Errorf("signal outbox handoff batch: not implemented")
}

func ExecuteSignalTransportAdmitBatch(context.Context, sdk.TypedStepRequest[*contracts.TransportAdmitBatchConfig, *contracts.TransportAdmitBatchInput]) (*sdk.TypedStepResult[*contracts.TransportAdmitBatchOutput], error) {
	return nil, fmt.Errorf("signal transport admit batch: not implemented")
}

func ExecuteSignalTransportReceiptVerifyBatch(context.Context, sdk.TypedStepRequest[*contracts.TransportReceiptVerifyBatchConfig, *contracts.TransportReceiptVerifyBatchInput]) (*sdk.TypedStepResult[*contracts.TransportReceiptVerifyBatchOutput], error) {
	return nil, fmt.Errorf("signal transport receipt verify batch: not implemented")
}

func ExecuteSignalOutboxAckBatch(context.Context, sdk.TypedStepRequest[*contracts.OutboxAckBatchConfig, *contracts.OutboxAckBatchInput]) (*sdk.TypedStepResult[*contracts.OutboxAckBatchOutput], error) {
	return nil, fmt.Errorf("signal outbox ack batch: not implemented")
}

func ExecuteSignalOutboxReleaseBatch(context.Context, sdk.TypedStepRequest[*contracts.OutboxReleaseBatchConfig, *contracts.OutboxReleaseBatchInput]) (*sdk.TypedStepResult[*contracts.OutboxReleaseBatchOutput], error) {
	return nil, fmt.Errorf("signal outbox release batch: not implemented")
}

func ExecuteSignalInboxAckBatch(context.Context, sdk.TypedStepRequest[*contracts.InboxAckBatchConfig, *contracts.InboxAckBatchInput]) (*sdk.TypedStepResult[*contracts.InboxAckBatchOutput], error) {
	return nil, fmt.Errorf("signal inbox ack batch: not implemented")
}

func ExecuteSignalInboxReleaseBatch(context.Context, sdk.TypedStepRequest[*contracts.InboxReleaseBatchConfig, *contracts.InboxReleaseBatchInput]) (*sdk.TypedStepResult[*contracts.InboxReleaseBatchOutput], error) {
	return nil, fmt.Errorf("signal inbox release batch: not implemented")
}

func ExecuteSignalInboxDeadLetterBatch(context.Context, sdk.TypedStepRequest[*contracts.InboxDeadLetterBatchConfig, *contracts.InboxDeadLetterBatchInput]) (*sdk.TypedStepResult[*contracts.InboxDeadLetterBatchOutput], error) {
	return nil, fmt.Errorf("signal inbox dead-letter batch: not implemented")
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
