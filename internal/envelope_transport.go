package internal

import (
	"context"
	"fmt"

	"github.com/GoCodeAlone/workflow/plugin/external/sdk"

	contracts "github.com/GoCodeAlone/workflow-plugin-signal/internal/contracts"
)

func ExecuteSignalOutboxHandoff(
	_ context.Context,
	_ sdk.TypedStepRequest[*contracts.OutboxHandoffConfig, *contracts.OutboxHandoffInput],
) (*sdk.TypedStepResult[*contracts.OutboxHandoffOutput], error) {
	return nil, fmt.Errorf("signal outbox handoff: not implemented")
}

func ExecuteSignalTransportAdmit(
	_ context.Context,
	_ sdk.TypedStepRequest[*contracts.TransportAdmitConfig, *contracts.TransportAdmitInput],
) (*sdk.TypedStepResult[*contracts.TransportAdmitOutput], error) {
	return nil, fmt.Errorf("signal transport admit: not implemented")
}
