package main

import (
	"context"
	"log"
	"os"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var DB *gorm.DB
var RDB *redis.Client

// InitDB opens PostgreSQL (production) or SQLite (local) and migrates the edge schema.
func InitDB() {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		dsn = "sqlite://sentinel_edge.db"
	}

	cfg := &gorm.Config{Logger: logger.Default.LogMode(logger.Warn)}
	var err error
	if strings.HasPrefix(dsn, "postgres") {
		DB, err = gorm.Open(postgres.Open(dsn), cfg)
	} else {
		// Accept sqlite:///abs/path, sqlite://rel/path and bare paths.
		path := strings.TrimPrefix(dsn, "sqlite://")
		DB, err = gorm.Open(sqlite.Open(path), cfg)
	}
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}

	if sqlDB, err := DB.DB(); err == nil {
		sqlDB.SetMaxOpenConns(envInt("DB_MAX_OPEN_CONNS", 25))
		sqlDB.SetMaxIdleConns(envInt("DB_MAX_IDLE_CONNS", 10))
		sqlDB.SetConnMaxLifetime(30 * time.Minute)
	}

	if err := DB.AutoMigrate(&Transaction{}, &RiskAssessment{}, &AccountProfile{}, &MerchantProfile{}); err != nil {
		log.Fatalf("Failed to auto-migrate database: %v", err)
	}
	log.Printf("Database ready (%s)", DB.Dialector.Name())
}

// InitRedis accepts redis://[:password@]host:port/db URLs or a bare host:port.
// Redis is optional: BotShield fails open (never blocks) when it is unreachable.
func InitRedis() {
	raw := os.Getenv("REDIS_URL")
	if raw == "" {
		raw = "redis://localhost:6379/0"
	}
	var opts *redis.Options
	if strings.Contains(raw, "://") {
		parsed, err := redis.ParseURL(raw)
		if err != nil {
			log.Printf("Warning: invalid REDIS_URL %q (%v); BotShield disabled", raw, err)
			return
		}
		opts = parsed
	} else {
		opts = &redis.Options{Addr: raw}
	}
	opts.DialTimeout = 500 * time.Millisecond
	opts.ReadTimeout = 200 * time.Millisecond
	opts.WriteTimeout = 200 * time.Millisecond
	RDB = redis.NewClient(opts)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := RDB.Ping(ctx).Err(); err != nil {
		log.Printf("Warning: Redis unreachable at %s (%v); BotShield will fail open", opts.Addr, err)
	} else {
		log.Printf("Connected to Redis at %s for BotShield", opts.Addr)
	}
}

// coreAccountFrozen checks the Python core's account table, so an analyst
// freezing an account in the console blocks it at the edge too. Returns false
// if the core table does not exist (e.g. the edge running standalone).
func coreAccountFrozen(db *gorm.DB, accountID string) bool {
	var status string
	quiet := db.Session(&gorm.Session{Logger: logger.Discard})
	err := quiet.Raw(`SELECT CAST(status AS TEXT) FROM accountprofile WHERE account_id = ?`, accountID).
		Row().Scan(&status)
	return err == nil && strings.EqualFold(status, StatusFrozen)
}

// pingDB reports database liveness for the readiness probe.
func pingDB(ctx context.Context) error {
	sqlDB, err := DB.DB()
	if err != nil {
		return err
	}
	return sqlDB.PingContext(ctx)
}
