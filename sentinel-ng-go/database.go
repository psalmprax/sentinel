package main

import (
	"log"
	"os"
	"strings"

	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

var DB *gorm.DB

func InitDB() {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		dsn = "sqlite:///data/sentinel.db" // Fallback matching Python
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
	err = DB.AutoMigrate(&Transaction{}, &RiskAssessment{})
	if err != nil {
		log.Fatalf("Failed to auto-migrate database: %v", err)
	}
}
