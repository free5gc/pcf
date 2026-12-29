package postgresql

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/free5gc/pcf/internal/db"
)

//go:embed schema.sql
var schema string

//go:embed indexes.sql
var indexSchema string

type store struct {
	pool *pgxpool.Pool
}

var _ db.PcfDbOperation = (*store)(nil)

func Open(ctx context.Context, uri string, indexes bool) (db.PcfDbOperation, error) {
	pool, err := pgxpool.New(ctx, uri)
	if err != nil {
		return nil, fmt.Errorf("invalid PostgreSQL connection configuration")
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping PostgreSQL: %w", err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		pool.Close()
		return nil, err
	}
	// Serialize schema initialization across processes sharing this database.
	_, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(50050405)")
	if err == nil {
		_, err = tx.Exec(ctx, schema)
	}
	if err == nil && indexes {
		_, err = tx.Exec(ctx, indexSchema)
	}
	if err != nil {
		err = errors.Join(err, tx.Rollback(context.Background()))
		pool.Close()
		return nil, fmt.Errorf("initialize PostgreSQL schema: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("commit PostgreSQL schema: %w", err)
	}
	return &store{pool: pool}, nil
}

func (s *store) Close(context.Context) error {
	s.pool.Close()
	return nil
}
