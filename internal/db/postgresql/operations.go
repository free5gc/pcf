package postgresql

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/free5gc/openapi/models"
	"github.com/free5gc/pcf/internal/db"
	"github.com/free5gc/pcf/internal/util"
)

const (
	policyWhere = " WHERE lower(doc->>'ueId') = lower($1)" +
		" AND lower(doc->>'snssai') = lower($2) AND lower(doc->>'dnn') = lower($3)"
	chargingWhere = policyWhere + " AND lower(doc->>'filter') = lower($4)"
)

func (s *store) ListQosFlows(
	ctx context.Context, ueID string, snssai models.Snssai, dnn string,
) ([]db.Document, error) {
	return s.list(ctx, "SELECT doc - '_id' FROM policy_ues_qos_flow"+policyWhere+" ORDER BY id", ueID, snssai, dnn)
}

func (s *store) ListFlowRules(
	ctx context.Context, ueID string, snssai models.Snssai, dnn string,
) ([]db.Document, error) {
	return s.list(ctx, "SELECT doc - '_id' FROM policy_ues_flow_rule"+policyWhere+" ORDER BY id", ueID, snssai, dnn)
}

func (s *store) list(ctx context.Context, query, ueID string, snssai models.Snssai, dnn string) ([]db.Document, error) {
	rows, err := s.pool.Query(ctx, query, ueID, util.SnssaiModelsToHex(snssai), dnn)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[db.Document])
}

func (s *store) GetChargingData(ctx context.Context, key db.ChargingDataKey) (db.Document, error) {
	var doc db.Document
	const query = "SELECT doc - '_id' FROM policy_ues_charging_data" + chargingWhere +
		" AND doc->>'ratingGroup' IS NULL" +
		" AND ($5::double precision IS NULL OR doc->'qosRef' = to_jsonb($5::double precision)" +
		" OR ($5 = 0 AND doc->>'qosRef' IS NULL)) ORDER BY id LIMIT 1"
	err := s.pool.QueryRow(ctx, query,
		key.UeID, util.SnssaiModelsToHex(key.Snssai), key.Dnn, key.Filter, key.QosRef).Scan(&doc)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, db.ErrNotFound
	}
	return doc, err
}

const chargingCopyFilter = "lower(doc->>'ueId') = lower($1) AND doc->'ratingGroup' = to_jsonb($2::integer)"

func (s *store) HasChargingCopy(ctx context.Context, ueID string, ratingGroup int32) (bool, error) {
	var inUse bool
	err := s.pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM policy_ues_charging_data WHERE "+
		chargingCopyFilter+")", ueID, ratingGroup).Scan(&inUse)
	return inUse, err
}

func (s *store) InsertChargingCopy(
	ctx context.Context, ueID string, ratingGroup int32, template db.Document,
) (db.ChargingCopy, error) {
	// Reserve the rollback handle before inserting, including when the commit outcome is unknown.
	var id int64
	err := s.pool.QueryRow(ctx,
		"SELECT nextval(pg_get_serial_sequence('policy_ues_charging_data', 'id'))").Scan(&id)
	if err != nil {
		return db.ChargingCopy{}, err
	}
	handle := db.ChargingCopy{ID: strconv.FormatInt(id, 10), UeID: ueID, RatingGroup: ratingGroup}
	doc := maps.Clone(template)
	delete(doc, "_id")
	doc["ueId"], doc["ratingGroup"] = ueID, ratingGroup
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Serialize inserts for this subscriber and group even with optional indexes disabled.
		if _, err := tx.Exec(ctx,
			"SELECT pg_advisory_xact_lock(hashtextextended(lower($1), $2::bigint))", ueID, int64(ratingGroup)); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `INSERT INTO policy_ues_charging_data (id, doc)
            OVERRIDING SYSTEM VALUE SELECT $3, $4::jsonb WHERE NOT EXISTS (
                SELECT 1 FROM policy_ues_charging_data
                WHERE `+chargingCopyFilter+`)`,
			ueID, ratingGroup, id, doc)
		if err == nil && result.RowsAffected() == 0 {
			return fmt.Errorf("charging data already exists for rating group %d", ratingGroup)
		}
		return err
	})
	return handle, err
}

func (s *store) DeleteChargingCopy(ctx context.Context, handle db.ChargingCopy) error {
	id, err := strconv.ParseInt(handle.ID, 10, 64)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `DELETE FROM policy_ues_charging_data
        WHERE id = $1 AND doc->>'ueId' = $2 AND doc->'ratingGroup' = to_jsonb($3::integer)`,
		id, handle.UeID, handle.RatingGroup)
	return err
}

func (s *store) DeleteChargingDataByRatingGroup(ctx context.Context, ueID string, ratingGroup int32) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM policy_ues_charging_data
        WHERE doc->>'ueId' = $1 AND doc->'ratingGroup' = to_jsonb($2::integer)`, ueID, ratingGroup)
	return err
}
