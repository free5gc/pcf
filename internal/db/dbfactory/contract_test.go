package dbfactory_test

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"

	"github.com/free5gc/openapi/models"
	"github.com/free5gc/pcf/internal/db"
	"github.com/free5gc/pcf/internal/db/dbfactory"
	"github.com/free5gc/pcf/pkg/factory"
)

type fixture struct {
	ctx     context.Context
	store   db.PcfDbOperation
	mongo   *mongo.Database
	interop bool
}

func openFixture(t *testing.T, indexes bool) fixture {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	namespace := os.Getenv("FREE5GC_DB_TEST_NAMESPACE")
	interop := namespace != ""
	if namespace == "" {
		namespace = fmt.Sprintf("db45_%s_%d", "pcf", time.Now().UnixNano())
	}
	require.Regexp(t, regexp.MustCompile(`^db45_[a-z0-9_]{1,48}$`), namespace)
	if indexes {
		namespace += "_idx"
	}
	cfg := &factory.DbConfig{Type: "mongodb", EnsureIndexes: indexes}
	f := fixture{ctx: ctx, interop: interop}
	uri := os.Getenv("FREE5GC_TEST_MONGODB_URL")
	if uri == "" {
		t.Skip("set FREE5GC_TEST_MONGODB_URL to run MongoDB contracts")
	}
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, client.Disconnect(ctx)) })
	f.mongo = client.Database(namespace)
	if !interop {
		t.Cleanup(func() { require.NoError(t, f.mongo.Drop(ctx)) })
	}
	cfg.Mongodb = &factory.Mongodb{Name: namespace, Url: uri}
	f.store, err = dbfactory.Open(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.store.Close(ctx)) })
	return f
}

func TestStoreContract(t *testing.T) {
	if testing.Short() {
		t.Skip("requires live databases")
	}
	for _, indexes := range []bool{false, true} {
		t.Run(fmt.Sprintf("mongodb/indexes=%t", indexes), func(t *testing.T) {
			f := openFixture(t, indexes)
			checkContract(t, f)
		})
	}
}

func (f fixture) seed(t *testing.T, collection string, doc db.Document) {
	t.Helper()
	_, err := f.mongo.Collection(collection).InsertOne(f.ctx, doc)
	require.NoError(t, err)
}

func checkContract(t *testing.T, f fixture) {
	ctx, store := f.ctx, f.store
	slice := models.Snssai{Sst: 1, Sd: "AF1010"}
	key := db.ChargingDataKey{UeID: "IMSI-208930000000021", Snssai: slice, Dnn: "INTERNET", Filter: "permit out"}
	const ueID = "imsi-208930000000021"
	for _, item := range []struct {
		collection string
		read       func(context.Context, string, models.Snssai, string) ([]db.Document, error)
	}{
		{"policyData.ues.qosFlow", store.ListQosFlows},
		{"policyData.ues.flowRule", store.ListFlowRules},
	} {
		f.seed(t, item.collection, db.Document{
			"ueId": ueID, "snssai": "01af1010", "dnn": "internet", "qosRef": int32(6),
		})
		docs, err := item.read(ctx, key.UeID, slice, key.Dnn)
		require.NoError(t, err)
		require.Len(t, docs, 1)
		require.Equal(t, float64(6), docs[0]["qosRef"])
		require.NotContains(t, docs[0], "_id")
		docs, err = item.read(ctx, key.UeID, slice, "wrong")
		require.NoError(t, err)
		require.Empty(t, docs)
	}
	_, err := store.GetChargingData(ctx, key)
	require.ErrorIs(t, err, db.ErrNotFound)

	// An existing session has the same policy key as its provisioning template.
	// Its current balance must never become the starting balance for a new group.
	_, err = store.InsertChargingCopy(ctx, ueID, 4240, db.Document{"quota": "17"})
	require.NoError(t, err)
	_, err = store.GetChargingData(ctx, key)
	require.ErrorIs(t, err, db.ErrNotFound)
	f.seed(t, "policyData.ues.chargingData", db.Document{
		"ueId": ueID, "snssai": "01af1010", "dnn": "internet", "filter": "permit out",
		"chargingMethod": "Online", "quota": "750", "unitCost": "3",
	})
	doc, err := store.GetChargingData(ctx, key)
	require.NoError(t, err)
	require.Equal(t, "Online", doc["chargingMethod"])
	require.Equal(t, "750", doc["quota"])
	require.NoError(t, store.DeleteChargingDataByRatingGroup(ctx, ueID, 4240))
	require.NotContains(t, doc, "_id")
	handle, err := store.InsertChargingCopy(ctx, ueID, 4241, doc)
	require.NoError(t, err)
	duplicate, err := store.InsertChargingCopy(ctx, ueID, 4241, doc)
	require.Error(t, err)
	require.NoError(t, store.DeleteChargingCopy(ctx, duplicate))
	require.NoError(t, store.DeleteChargingCopy(ctx, handle))
	_, err = store.InsertChargingCopy(ctx, ueID, 4242, doc)
	require.NoError(t, err)

	rows, err := f.mongo.Collection("policyData.ues.chargingData").CountDocuments(ctx, bson.M{"ueId": ueID})
	require.NoError(t, err)
	require.Equal(t, int64(2), rows)
}
