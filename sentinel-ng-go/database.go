package main

import (
	"context"
	"crypto/tls"
	"log"
	"net/url"
	"os"
	"strings"

	"github.com/redis/go-redis/v9"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

var DB *gorm.DB
var RDB *redis.Client

func InitDB() {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		if isProduction() {
			log.Fatal("DATABASE_URL must be set in production")
		}
		dsn = "sqlite:///data/sentinel.db"
	}

	var err error
	if strings.HasPrefix(dsn, "postgres") {
		DB, err = gorm.Open(postgres.Open(dsn), &gorm.Config{})
		log.Println("Connected to PostgreSQL via GORM")
	} else {
		// Clean SQLite path
		dbPath := strings.TrimPrefix(dsn, "sqlite://")
		DB, err = gorm.Open(sqlite.Open(dbPath), &gorm.Config{})
		log.Println("Connected to SQLite via GORM")
	}

	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}

	// Auto Migrate the schemas
	err = DB.AutoMigrate(&Transaction{}, &RiskAssessment{}, &AccountProfile{}, &MerchantProfile{})
	if err != nil {
		log.Fatalf("Failed to auto-migrate database: %v", err)
	}
}

func InitRedis() {
	redisURL := os.Getenv("REDIS_URL")
	if redisURL == "" {
		if isProduction() {
			log.Fatal("REDIS_URL must be set in production")
		}
		redisURL = "redis://localhost:6379/0"
	}
	parsed, err := url.Parse(redisURL)
	if err != nil || parsed.Host == "" {
		log.Fatalf("Invalid REDIS_URL: %v", err)
	}
	password, _ := parsed.User.Password()
	options := &redis.Options{
		Addr:     parsed.Host,
		Password: password,
		DB:       0,
	}
	if parsed.Scheme == "rediss" {
		options.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	RDB = redis.NewClient(options)
	if err := RDB.Ping(context.Background()).Err(); err != nil && isProduction() {
		log.Fatalf("Redis is unavailable in production: %v", err)
	}
	log.Println("Redis client initialized for Sentinel BotShield")
}
