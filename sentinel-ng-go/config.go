package main

import (
	"fmt"
	"net/url"
	"os"
	"strings"
)

func isProduction() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("ENV")), "production")
}

func validateRuntimeConfig() error {
	if !isProduction() {
		return nil
	}

	required := []string{"SENTINEL_API_KEY", "DATABASE_URL", "NATS_URL", "REDIS_URL"}
	for _, name := range required {
		if strings.TrimSpace(os.Getenv(name)) == "" {
			return fmt.Errorf("%s must be set in production", name)
		}
	}
	if strings.HasPrefix(os.Getenv("DATABASE_URL"), "sqlite") {
		return fmt.Errorf("DATABASE_URL must use PostgreSQL in production")
	}
	databaseURL, err := url.Parse(os.Getenv("DATABASE_URL"))
	if err != nil || (databaseURL.Scheme != "postgres" && databaseURL.Scheme != "postgresql") || databaseURL.Query().Get("sslmode") != "verify-full" {
		return fmt.Errorf("DATABASE_URL must use PostgreSQL with sslmode=verify-full in production")
	}
	if !strings.HasPrefix(os.Getenv("NATS_URL"), "tls://") {
		return fmt.Errorf("NATS_URL must use tls:// in production")
	}
	if !strings.HasPrefix(os.Getenv("REDIS_URL"), "rediss://") {
		return fmt.Errorf("REDIS_URL must use rediss:// in production")
	}
	for _, name := range []string{"DATABASE_URL", "NATS_URL", "REDIS_URL"} {
		parsed, err := url.Parse(os.Getenv(name))
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return fmt.Errorf("%s must be a valid URL", name)
		}
	}
	return nil
}
