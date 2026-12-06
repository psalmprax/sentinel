package main

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

func isProduction() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("ENV")), "production")
}

// fallbackReviewAmount is EDGE_FALLBACK_REVIEW_AMOUNT: payments at or above it that the edge decides alone,
// because the core didn't answer, are held for review. set is false when unset or "off".
func fallbackReviewAmount() (amount float64, set bool, err error) {
	raw := strings.TrimSpace(os.Getenv("EDGE_FALLBACK_REVIEW_AMOUNT"))
	switch strings.ToLower(raw) {
	case "":
		return 0, false, nil
	case "off":
		return 0, true, nil
	}
	amount, err = strconv.ParseFloat(raw, 64)
	if err != nil || amount < 0 {
		return 0, false, fmt.Errorf("EDGE_FALLBACK_REVIEW_AMOUNT must be an amount of 0 or more, or \"off\": %q", raw)
	}
	return amount, true, nil
}

// fallbackRate is how many units of EDGE_FALLBACK_CURRENCY (default NGN) one unit of currency is worth, from
// EDGE_FALLBACK_RATES ("USD=1500,EUR=1650"); ok is false when there is no rate for it.
func fallbackRate(currency string) (rate float64, ok bool) {
	base := strings.ToUpper(strings.TrimSpace(os.Getenv("EDGE_FALLBACK_CURRENCY")))
	if base == "" {
		base = "NGN"
	}
	currency = strings.ToUpper(strings.TrimSpace(currency))
	if currency == "" || currency == base {
		return 1, true
	}
	for _, pair := range strings.Split(os.Getenv("EDGE_FALLBACK_RATES"), ",") {
		code, value, found := strings.Cut(strings.TrimSpace(pair), "=")
		if !found || !strings.EqualFold(strings.TrimSpace(code), currency) {
			continue
		}
		if v, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil && v > 0 {
			return v, true
		}
	}
	return 0, false
}

func rulesOnly() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("EDGE_RULES_ONLY")), "true")
}

// edgeAPIKeys are the keys callers of the edge present. EDGE_API_KEYS (comma-separated, so a key can be
// rotated with two in place) is the edge's own credential: it scores payments and nothing else. Without it
// the edge falls back to SENTINEL_API_KEY, the core's master key, which grants every permission in the core;
// that is kept only so existing deployments keep working.
func edgeAPIKeys() []string {
	var keys []string
	for _, k := range strings.Split(os.Getenv("EDGE_API_KEYS"), ",") {
		if k = strings.TrimSpace(k); k != "" {
			keys = append(keys, k)
		}
	}
	if len(keys) > 0 {
		return keys
	}
	if k := strings.TrimSpace(os.Getenv("SENTINEL_API_KEY")); k != "" {
		return []string{k}
	}
	return nil
}

func validateRuntimeConfig() error {
	if edgeTenant() == legacyBank {
		// The marker of rows whose bank is unknown, never a bank: an edge with it would read them all
		return fmt.Errorf("EDGE_TENANT_ID can't be %q", legacyBank)
	}
	if !isProduction() {
		return nil
	}

	keys := edgeAPIKeys()
	if len(keys) == 0 {
		return fmt.Errorf("EDGE_API_KEYS must be set in production")
	}
	for _, k := range keys {
		if len(k) < 32 {
			return fmt.Errorf("each edge API key must have at least 32 characters")
		}
	}

	// Payments get the core's full decision (core.go); rules-only is an explicit choice.
	if strings.TrimSpace(os.Getenv("CORE_SCORE_URL")) == "" {
		if !rulesOnly() {
			return fmt.Errorf("CORE_SCORE_URL must be set in production (or EDGE_RULES_ONLY=true to skip the core's checks)")
		}
	} else if len(strings.TrimSpace(os.Getenv("CORE_API_KEY"))) < 32 {
		return fmt.Errorf("CORE_API_KEY (a core key with the score scope, 32+ characters) must be set with CORE_SCORE_URL")
	}
	// What the edge does with a larger payment it decides without the core (core unavailable, or rules-only)
	// is the bank's decision: a later rescore can't recall money already sent.
	if _, set, err := fallbackReviewAmount(); err != nil || !set {
		return fmt.Errorf("EDGE_FALLBACK_REVIEW_AMOUNT must be set in production: the amount (in "+
			"EDGE_FALLBACK_CURRENCY, default NGN) from which a payment the edge decides without the core is held "+
			"for review, or \"off\" (%v)", err)
	}

	required := []string{"DATABASE_URL", "NATS_URL", "REDIS_URL"}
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
	if natsURL, err := url.Parse(os.Getenv("NATS_URL")); err == nil {
		if _, hasPassword := natsURL.User.Password(); !hasPassword &&
			(strings.TrimSpace(os.Getenv("NATS_USER")) == "" || os.Getenv("NATS_PASSWORD") == "") {
			return fmt.Errorf("NATS_USER and NATS_PASSWORD (or NATS_PASSWORD_FILE) must be set in production: the NATS server accepts only named clients")
		}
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
