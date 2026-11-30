package model

import (
	"context"
	"io.mazewall/experiments/hotspot-agentless/internal/bridge/wire"
)

type Stats = wire.Stats
type Summary = wire.Summary
type SelectedAccountingDiagnostic = wire.SelectedAccountingDiagnostic
type EventFinalizationObservation = wire.EventFinalizationObservation
type DefinitionStopObservation = wire.DefinitionStopObservation
type LossObservation = wire.LossObservation
type ReaderObservation = wire.ReaderObservation
type Record = wire.Record
type Lifecycle = wire.Lifecycle
type RecoveryResult = wire.RecoveryResult

type Sink interface {
	Write(context.Context, Record) error
}
