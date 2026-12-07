package factory

import (
	"fmt"
	"net/url"
	"strings"
)

type DbConfig struct {
	Type          string            `yaml:"type"`
	Mongodb       *Mongodb          `yaml:"mongodb,omitempty"`
	Postgresql    *PostgresqlConfig `yaml:"postgresql,omitempty"`
	EnsureIndexes bool              `yaml:"ensureIndexes,omitempty"`
}

type PostgresqlConfig struct {
	URL string `yaml:"url"`
}

func (c *Configuration) DatabaseConfig() (*DbConfig, error) {
	config := c.Db
	if config == nil && c.Mongodb != nil {
		config = &DbConfig{Type: "mongodb", Mongodb: c.Mongodb}
	}
	if config == nil {
		return nil, fmt.Errorf("configuration.db or legacy mongodb is required")
	}
	switch config.Type {
	case "mongodb":
		if config.Mongodb == nil || strings.TrimSpace(config.Mongodb.Name) == "" ||
			!validDBURL(config.Mongodb.Url, "mongodb", "mongodb+srv") {
			return nil, fmt.Errorf("configuration.db.mongodb requires a name and MongoDB URL")
		}
	case "postgresql":
		if config.Postgresql == nil || !validDBURL(config.Postgresql.URL, "postgresql", "postgres") {
			return nil, fmt.Errorf("configuration.db.postgresql requires a PostgreSQL URL")
		}
	default:
		return nil, fmt.Errorf("unsupported configuration.db.type %q", config.Type)
	}
	return config, nil
}

func validDBURL(raw string, schemes ...string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return false
	}
	for _, scheme := range schemes {
		if parsed.Scheme == scheme {
			return true
		}
	}
	return false
}
