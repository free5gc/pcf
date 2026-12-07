package mongodb

import (
	"context"
	"errors"
	"fmt"
	"maps"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"

	"github.com/free5gc/openapi/models"
	"github.com/free5gc/pcf/internal/db"
	"github.com/free5gc/pcf/internal/util"
)

const (
	qosCollection  = "policyData.ues.qosFlow"
	flowCollection = "policyData.ues.flowRule"
)

func policyFilter(ueID string, snssai models.Snssai, dnn string) bson.D {
	return bson.D{
		{Key: "ueId", Value: ueID},
		{Key: "snssai", Value: util.SnssaiModelsToHex(snssai)},
		{Key: "dnn", Value: dnn},
	}
}

func (s *store) ListQosFlows(
	ctx context.Context, ueID string, snssai models.Snssai, dnn string,
) ([]db.Document, error) {
	return s.list(ctx, qosCollection, policyFilter(ueID, snssai, dnn))
}

func (s *store) ListFlowRules(
	ctx context.Context, ueID string, snssai models.Snssai, dnn string,
) ([]db.Document, error) {
	return s.list(ctx, flowCollection, policyFilter(ueID, snssai, dnn))
}

func (s *store) list(ctx context.Context, collection string, filter bson.D) ([]db.Document, error) {
	cursor, err := s.database.Collection(collection).Find(ctx, filter, options.Find().SetCollation(ignoreCase))
	if err != nil {
		return nil, err
	}
	var docs []db.Document
	if err := cursor.All(ctx, &docs); err != nil {
		return nil, err
	}
	for _, doc := range docs {
		delete(doc, "_id")
		for _, field := range []string{"precedence", "qosRef", "5qi"} {
			switch value := doc[field].(type) {
			case int32:
				doc[field] = float64(value)
			case int64:
				doc[field] = float64(value)
			}
		}
	}
	return docs, nil
}

func chargingFilter(key db.ChargingDataKey) bson.D {
	return append(policyFilter(key.UeID, key.Snssai, key.Dnn), bson.E{Key: "filter", Value: key.Filter})
}

func (s *store) GetChargingData(ctx context.Context, key db.ChargingDataKey) (db.Document, error) {
	filter := append(chargingFilter(key), bson.E{Key: "ratingGroup", Value: nil})
	if key.QosRef != nil {
		var value any = *key.QosRef
		if *key.QosRef == 0 {
			value = bson.M{"$in": bson.A{nil, 0}}
		}
		filter = append(filter, bson.E{Key: "qosRef", Value: value})
	}
	opts := options.FindOne().SetCollation(ignoreCase)
	return readDocument(s.database.Collection(chargingCollection).FindOne(ctx, filter, opts))
}

func (s *store) HasChargingCopy(ctx context.Context, ueID string, ratingGroup int32) (bool, error) {
	filter := bson.M{"ueId": ueID, "ratingGroup": ratingGroup}
	err := s.database.Collection(chargingCollection).FindOne(ctx, filter, options.FindOne().SetCollation(ignoreCase)).Err()
	if errors.Is(err, mongo.ErrNoDocuments) {
		return false, nil
	}
	return err == nil, err
}

func (s *store) InsertChargingCopy(
	ctx context.Context, ueID string, ratingGroup int32, template db.Document,
) (db.ChargingCopy, error) {
	id := primitive.NewObjectID()
	handle := db.ChargingCopy{ID: id.Hex(), UeID: ueID, RatingGroup: ratingGroup}
	inUse, err := s.HasChargingCopy(ctx, ueID, ratingGroup)
	if err != nil {
		return handle, err
	}
	if inUse {
		return handle, fmt.Errorf("charging data already exists for rating group %d", ratingGroup)
	}
	doc := maps.Clone(template)
	doc["_id"], doc["ueId"], doc["ratingGroup"] = id, ueID, ratingGroup
	_, err = s.database.Collection(chargingCollection).InsertOne(ctx, doc)
	return handle, err
}

func (s *store) DeleteChargingCopy(ctx context.Context, handle db.ChargingCopy) error {
	id, err := primitive.ObjectIDFromHex(handle.ID)
	if err != nil {
		return err
	}
	filter := bson.M{"_id": id, "ueId": handle.UeID, "ratingGroup": handle.RatingGroup}
	_, err = s.database.Collection(chargingCollection).DeleteOne(ctx, filter)
	return err
}

func (s *store) DeleteChargingDataByRatingGroup(ctx context.Context, ueID string, ratingGroup int32) error {
	_, err := s.database.Collection(chargingCollection).DeleteMany(ctx, bson.M{"ueId": ueID, "ratingGroup": ratingGroup})
	return err
}

func (s *store) ensureIndexes(ctx context.Context) error {
	keys := bson.D{{Key: "ueId", Value: 1}, {Key: "snssai", Value: 1}, {Key: "dnn", Value: 1}}
	for _, collection := range []string{qosCollection, flowCollection} {
		if _, err := s.database.Collection(collection).Indexes().CreateOne(ctx, index(keys, ignoreCase)); err != nil {
			return err
		}
	}
	keys = append(keys, bson.E{Key: "filter", Value: 1}, bson.E{Key: "ratingGroup", Value: 1})
	_, err := s.database.Collection(chargingCollection).Indexes().CreateMany(ctx, []mongo.IndexModel{
		index(keys, ignoreCase),
		{Keys: bson.D{{Key: "ratingGroup", Value: 1}}},
	})
	return err
}
