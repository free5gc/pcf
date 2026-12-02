package processor

import (
	"context"
	"errors"

	"github.com/free5gc/pcf/internal/db"
	"github.com/free5gc/pcf/internal/sbi/consumer"
	"github.com/free5gc/pcf/pkg/app"
)

type PCF interface {
	app.App
	Consumer() *consumer.Consumer
}

type Processor struct {
	PCF
	store db.PcfDbOperation
}

func NewProcessor(pcf PCF, store db.PcfDbOperation) (*Processor, error) {
	p := &Processor{
		PCF:   pcf,
		store: store,
	}

	return p, nil
}

func (p *Processor) lookupChargingData(ctx context.Context, key db.ChargingDataKey) (db.Document, error) {
	doc, err := p.store.GetChargingData(ctx, key)
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return doc, err
}
