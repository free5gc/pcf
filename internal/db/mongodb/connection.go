package mongodb

import (
	"context"
	"errors"
	"fmt"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"

	"github.com/free5gc/pcf/internal/db"
)

const chargingCollection = "policyData.ues.chargingData"

var ignoreCase = &options.Collation{Locale: "en_US", Strength: 2}

type store struct {
	client   *mongo.Client
	database *mongo.Database
}

var _ db.PcfDbOperation = (*store)(nil)

// NewStore binds policy operations to an existing MongoDB database.
func NewStore(database *mongo.Database) db.PcfDbOperation {
	return &store{client: database.Client(), database: database}
}

func Open(ctx context.Context, name, uri string, indexes bool) (db.PcfDbOperation, error) {
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		return nil, fmt.Errorf("connect MongoDB: %w", err)
	}
	s := &store{client: client, database: client.Database(name)}
	if err := client.Ping(ctx, nil); err != nil {
		return nil, errors.Join(fmt.Errorf("ping MongoDB: %w", err), s.Close(context.Background()))
	}
	if indexes {
		if err := s.ensureIndexes(ctx); err != nil {
			return nil, errors.Join(fmt.Errorf("create MongoDB indexes: %w", err), s.Close(context.Background()))
		}
	}
	return s, nil
}

func (s *store) Close(ctx context.Context) error {
	return s.client.Disconnect(ctx)
}

func readDocument(out *mongo.SingleResult) (db.Document, error) {
	var doc db.Document
	if err := out.Decode(&doc); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, db.ErrNotFound
		}
		return nil, err
	}
	delete(doc, "_id")
	return doc, nil
}

func index(keys bson.D, collation *options.Collation) mongo.IndexModel {
	return mongo.IndexModel{Keys: keys, Options: options.Index().SetCollation(collation)}
}
