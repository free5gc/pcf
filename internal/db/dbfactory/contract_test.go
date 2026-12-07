package dbfactory_test

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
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
	pg      *pgx.Conn
	interop bool
}

func openFixture(t *testing.T, backend string, indexes bool) fixture {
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
	cfg := &factory.DbConfig{Type: backend, EnsureIndexes: indexes}
	f := fixture{ctx: ctx, interop: interop}
	switch backend {
	case "mongodb":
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
	case "postgresql":
		uri := os.Getenv("FREE5GC_TEST_POSTGRESQL_URL")
		if uri == "" {
			t.Skip("set FREE5GC_TEST_POSTGRESQL_URL to run PostgreSQL contracts")
		}
		parsed, err := url.Parse(uri)
		require.NoError(t, err)
		params := parsed.Query()
		require.Empty(t, params.Get("search_path"), "contract suite manages its own search path")
		conn, err := pgx.Connect(ctx, uri)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, conn.Close(ctx)) })
		_, err = conn.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS "+namespace)
		require.NoError(t, err)
		if !interop {
			t.Cleanup(func() {
				_, err := conn.Exec(ctx, "DROP SCHEMA "+namespace+" CASCADE")
				require.NoError(t, err)
			})
		}
		_, err = conn.Exec(ctx, "SET search_path TO "+namespace)
		require.NoError(t, err)
		f.pg = conn
		params.Set("search_path", namespace)
		parsed.RawQuery = params.Encode()
		cfg.Postgresql = &factory.PostgresqlConfig{URL: parsed.String()}
	}
	var err error
	f.store, err = dbfactory.Open(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.store.Close(ctx)) })
	return f
}

func TestStoreContract(t *testing.T) {
	if testing.Short() {
		t.Skip("requires live databases")
	}
	for _, backend := range []string{"mongodb", "postgresql"} {
		for _, indexes := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/indexes=%t", backend, indexes), func(t *testing.T) {
				f := openFixture(t, backend, indexes)
				checkContract(t, f)
			})
		}
	}
}

func (f fixture) seed(t *testing.T, collection, table string, doc db.Document) {
	t.Helper()
	if f.mongo != nil {
		_, err := f.mongo.Collection(collection).InsertOne(f.ctx, doc)
		require.NoError(t, err)
	} else {
		_, err := f.pg.Exec(f.ctx, "INSERT INTO "+table+" (doc) VALUES ($1::jsonb)", doc)
		require.NoError(t, err)
	}
}

func checkContract(t *testing.T, f fixture) {
	ctx, store := f.ctx, f.store
	slice := models.Snssai{Sst: 1, Sd: "AF1010"}
	key := db.ChargingDataKey{UeID: "IMSI-208930000000021", Snssai: slice, Dnn: "INTERNET", Filter: "permit out"}
	const ueID = "imsi-208930000000021"
	for _, item := range []struct {
		collection, table string
		read              func(context.Context, string, models.Snssai, string) ([]db.Document, error)
	}{
		{"policyData.ues.qosFlow", "policy_ues_qos_flow", store.ListQosFlows},
		{"policyData.ues.flowRule", "policy_ues_flow_rule", store.ListFlowRules},
	} {
		f.seed(t, item.collection, item.table, db.Document{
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
	f.seed(t, "policyData.ues.chargingData", "policy_ues_charging_data", db.Document{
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
	inUse, err := store.HasChargingCopy(ctx, key.UeID, 4241)
	require.NoError(t, err)
	require.True(t, inUse)
	inUse, err = store.HasChargingCopy(ctx, "other-ue", 4241)
	require.NoError(t, err)
	require.False(t, inUse)
	duplicate, err := store.InsertChargingCopy(ctx, ueID, 4241, doc)
	require.Error(t, err)
	require.NotEqual(t, handle.ID, duplicate.ID)
	require.NoError(t, store.DeleteChargingCopy(ctx, duplicate))
	_, err = store.InsertChargingCopy(ctx, ueID, 4241, doc)
	require.Error(t, err, "rolling back a failed insert must preserve the original row")
	require.NoError(t, store.DeleteChargingCopy(ctx, handle))
	_, err = store.InsertChargingCopy(ctx, ueID, 4242, doc)
	require.NoError(t, err)

	var rows int64
	if f.mongo != nil {
		rows, err = f.mongo.Collection("policyData.ues.chargingData").CountDocuments(ctx, bson.M{"ueId": ueID})
		require.NoError(t, err)
	} else {
		err = f.pg.QueryRow(ctx, "SELECT count(*) FROM policy_ues_charging_data WHERE doc->>'ueId' = $1", ueID).Scan(&rows)
		require.NoError(t, err)
	}
	require.Equal(t, int64(2), rows)

	zero, six, seven := float64(0), float64(6), float64(7)
	key.QosRef = &zero
	_, err = store.GetChargingData(ctx, key)
	require.NoError(t, err, "zero selects an unqualified template")
	f.seed(t, "policyData.ues.chargingData", "policy_ues_charging_data", db.Document{
		"ueId": ueID, "snssai": "01af1010", "dnn": "internet", "filter": "permit out",
		"qosRef": six, "quota": "250",
	})
	key.QosRef = &six
	selected, err := store.GetChargingData(ctx, key)
	require.NoError(t, err)
	require.Equal(t, "250", selected["quota"])
	key.QosRef = &seven
	_, err = store.GetChargingData(ctx, key)
	require.ErrorIs(t, err, db.ErrNotFound)
}

func TestConcurrentPostgresChargingCopies(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	f := openFixture(t, "postgresql", false)
	const ue = "imsi-concurrent-copy"
	start := make(chan struct{})
	type result struct {
		handle db.ChargingCopy
		err    error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			<-start
			handle, err := f.store.InsertChargingCopy(f.ctx, ue, 17, db.Document{"quota": "10"})
			results <- result{handle, err}
		}()
	}
	close(start)
	first, second := <-results, <-results
	if first.err != nil {
		first, second = second, first
	}
	require.NoError(t, first.err)
	require.Error(t, second.err)
	require.NotEqual(t, first.handle.ID, second.handle.ID)
	require.NoError(t, f.store.DeleteChargingCopy(f.ctx, second.handle))
	var rows int
	err := f.pg.QueryRow(f.ctx, "SELECT count(*) FROM policy_ues_charging_data WHERE doc->>'ueId' = $1", ue).Scan(&rows)
	require.NoError(t, err)
	require.Equal(t, 1, rows)
	require.NoError(t, f.store.DeleteChargingCopy(f.ctx, first.handle))
}
