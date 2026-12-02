package processor

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/pcf/internal/db"
)

type chargingTemplateStub struct {
	db.PcfDbOperation
	err error
}

func (s chargingTemplateStub) GetChargingData(context.Context, db.ChargingDataKey) (db.Document, error) {
	return nil, s.err
}

func TestMissingChargingTemplate(t *testing.T) {
	proc := Processor{store: chargingTemplateStub{err: db.ErrNotFound}}
	doc, err := proc.lookupChargingData(t.Context(), db.ChargingDataKey{})
	require.NoError(t, err)
	require.Nil(t, doc)
	failure := errors.New("read failed")
	proc.store = chargingTemplateStub{err: failure}
	_, err = proc.lookupChargingData(t.Context(), db.ChargingDataKey{})
	require.ErrorIs(t, err, failure)
}
