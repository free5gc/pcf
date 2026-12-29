package db

import (
	"context"
	"errors"

	"github.com/free5gc/openapi/models"
)

type Document = map[string]any

var ErrNotFound = errors.New("charging data not found")

type ChargingCopy struct {
	ID          string
	UeID        string
	RatingGroup int32
}

type ChargingDataKey struct {
	QosRef *float64
	UeID   string
	Snssai models.Snssai
	Dnn    string
	Filter string
}

type PcfDbOperation interface {
	ListQosFlows(ctx context.Context, ueID string, snssai models.Snssai, dnn string) ([]Document, error)
	ListFlowRules(ctx context.Context, ueID string, snssai models.Snssai, dnn string) ([]Document, error)
	GetChargingData(ctx context.Context, key ChargingDataKey) (Document, error)
	HasChargingCopy(ctx context.Context, ueID string, ratingGroup int32) (bool, error)
	InsertChargingCopy(ctx context.Context, ueID string, ratingGroup int32, template Document) (ChargingCopy, error)
	DeleteChargingCopy(ctx context.Context, handle ChargingCopy) error
	DeleteChargingDataByRatingGroup(ctx context.Context, ueID string, ratingGroup int32) error
	Close(context.Context) error
}
