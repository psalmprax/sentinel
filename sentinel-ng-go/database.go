package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var DB *gorm.DB
var RDB *redis.Client

// InitDB opens PostgreSQL (production) or SQLite (local). In production the edge's tables must already be
// migrated (`sentinel-go migrate`, run before the rollout); locally the edge migrates them itself.
func InitDB() {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		if isProduction() {
			log.Fatal("DATABASE_URL must be set in production")
		}
		dsn = "sqlite://sentinel_edge.db"
	}
	var err error
	if DB, err = openDB(dsn); err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}
	if isProduction() {
		if err := prepareEdgeTables(DB, edgeBank()); err != nil {
			log.Fatalf("The edge's tables are not ready (%v). Run the edge migration before the rollout: "+
				"sentinel-go migrate (infra/k8s/edge-migrate-job.yaml, or the chart's pre-upgrade hook)", err)
		}
	} else if err := migrateEdgeTables(DB, edgeBank(), os.Getenv("EDGE_LEGACY_ROWS")); err != nil {
		log.Fatalf("Failed to migrate database: %v", err)
	}
	log.Printf("Database ready (%s)", DB.Dialector.Name())
}

func openDB(dsn string) (*gorm.DB, error) {
	cfg := &gorm.Config{Logger: logger.Default.LogMode(logger.Warn)}
	var db *gorm.DB
	var err error
	if strings.HasPrefix(dsn, "postgres") {
		// Fail with a message rather than hang when the database (or a network policy) drops the connection.
		dsn = withConnectTimeout(dsn, 10)
		log.Printf("Connecting to PostgreSQL at %s", dsnHost(dsn))
		db, err = gorm.Open(postgres.Open(dsn), cfg)
	} else {
		// Accept sqlite:///abs/path, sqlite://rel/path and bare paths.
		db, err = gorm.Open(sqlite.Open(strings.TrimPrefix(dsn, "sqlite://")), cfg)
	}
	if err != nil {
		return nil, err
	}
	if sqlDB, err := db.DB(); err == nil {
		sqlDB.SetMaxOpenConns(envInt("DB_MAX_OPEN_CONNS", 25))
		sqlDB.SetMaxIdleConns(envInt("DB_MAX_IDLE_CONNS", 10))
		sqlDB.SetConnMaxLifetime(30 * time.Minute)
	}
	return db, nil
}

// runMigrate is `sentinel-go migrate`: migrate the edge's tables over DATABASE_URL (a direct connection, not
// PgBouncer) and exit; 0 on success. EDGE_TENANT_ID and EDGE_LEGACY_ROWS as for the edge it prepares.
func runMigrate() int {
	dsn := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dsn == "" {
		log.Print("DATABASE_URL must be set")
		return 2
	}
	db, err := openDB(dsn)
	if err != nil {
		log.Printf("Failed to connect to database: %v", err)
		return 1
	}
	if err := migrateEdgeTables(db, edgeBank(), os.Getenv("EDGE_LEGACY_ROWS")); err != nil {
		log.Printf("Edge migration not done (nothing was changed): %v", err)
		return 1
	}
	log.Print("Edge tables migrated")
	return 0
}

// InitRedis accepts redis://[:password@]host:port/db URLs or a bare host:port.
// Redis is optional: BotShield fails open (never blocks) when it is unreachable.
func InitRedis() {
	raw := os.Getenv("REDIS_URL")
	if raw == "" {
		if isProduction() {
			log.Fatal("REDIS_URL must be set in production")
		}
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
	applyRedisTimeouts(opts, 500*time.Millisecond, 200*time.Millisecond)
	if opts.TLSConfig != nil { // rediss://: trust the cluster's private CA when REDIS_CA_FILE is set
		cfg, err := withCA(opts.TLSConfig, "REDIS_CA_FILE")
		if err != nil {
			log.Fatalf("Redis TLS: %v", err)
		}
		opts.TLSConfig = cfg
	}
	RDB = redis.NewClient(opts)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := RDB.Ping(ctx).Err(); err != nil {
		if isProduction() {
			log.Fatalf("Redis is unavailable in production at %s: %v", opts.Addr, err)
		}
		log.Printf("Warning: Redis unreachable at %s (%v); BotShield will fail open", opts.Addr, err)
	} else {
		log.Printf("Connected to Redis at %s for BotShield", opts.Addr)
	}
}

// coreAccountFrozen checks the Python core's account table, so an analyst
// freezing an account in the console blocks it at the edge too. Returns false
// if the core table does not exist (e.g. the edge running standalone).
// edgeTenant is the bank this edge serves (EDGE_TENANT_ID). Account numbers are unique only within a bank,
// so in a deployment shared by several banks every read of a per-account core table is limited to it.
// Unset: a single-bank deployment, no filter.
func edgeTenant() string { return strings.TrimSpace(os.Getenv("EDGE_TENANT_ID")) }

// edgeBank is the bank stamped on and required of this edge's own rows: EDGE_TENANT_ID, or "" for none.
func edgeBank() string { return edgeTenant() }

// The core treats a deployment as serving banks once any API key belongs to a bank (worker.py does the same).
// Rechecked once a minute, so an edge started before the first bank's key notices it. A failed check keeps
// what was last known (scoping never switches off because the database blipped) and is retried on the next call.
var banksCache struct {
	sync.Mutex
	at    time.Time
	known bool
	value bool
}

func deploymentServesBanks(db *gorm.DB) bool {
	banksCache.Lock()
	defer banksCache.Unlock()
	if banksCache.known && time.Since(banksCache.at) < time.Minute {
		return banksCache.value
	}
	var found int
	err := db.Session(&gorm.Session{Logger: logger.Discard}).
		Raw(`SELECT 1 FROM api_key WHERE tenant_id IS NOT NULL LIMIT 1`).Row().Scan(&found)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return banksCache.known && banksCache.value // no core table (standalone edge) or a failed query
	}
	value := err == nil && found == 1
	if value && edgeTenant() == "" && !(banksCache.known && banksCache.value) {
		log.Printf("ERROR: this deployment serves banks but EDGE_TENANT_ID is not set: the edge reads only " +
			"data that belongs to no bank, so bank freezes, lists and limits are not applied. Set EDGE_TENANT_ID.")
	}
	banksCache.at, banksCache.known, banksCache.value = time.Now(), true, value
	return value
}

// checkEdgeBank refuses an edge without EDGE_TENANT_ID in a deployment that serves banks: it can't tell
// which bank an account number belongs to.
func checkEdgeBank(db *gorm.DB) error {
	if edgeTenant() == "" && deploymentServesBanks(db) {
		return fmt.Errorf("EDGE_TENANT_ID must be set: this deployment serves several banks (API keys belong to banks), " +
			"and account numbers are unique only within a bank")
	}
	return nil
}

// tenantCond limits a per-bank core table (accountprofile, paymentpreference, devicebinding, transaction):
// to the edge's bank; without one, in a deployment that serves banks, to rows of no bank (never another
// bank's); otherwise (single bank) no filter.
func tenantCond(db *gorm.DB, col string) (string, []interface{}) {
	if t := edgeTenant(); t != "" {
		return " AND " + col + " = ?", []interface{}{t}
	}
	if deploymentServesBanks(db) {
		return " AND " + col + " IS NULL", nil
	}
	return "", nil
}

// sharedCond limits a shared core table (listentry: rows of no bank apply to every bank) the same way.
func sharedCond(db *gorm.DB, col string) (string, []interface{}) {
	if t := edgeTenant(); t != "" {
		return " AND (" + col + " IS NULL OR " + col + " = ?)", []interface{}{t}
	}
	if deploymentServesBanks(db) {
		return " AND " + col + " IS NULL", nil
	}
	return "", nil
}

// lastKnown is the core's device and network baseline for an account (empty when unknown).
type lastKnown struct{ IMEI, IP, Device string }

// coreLastKnown reads the core's account baseline, so edge-rule decisions use what the core saw while it
// was scoring. Empty when the table or the row is absent.
func coreLastKnown(db *gorm.DB, accountID string) lastKnown {
	var imei, ip, device *string
	quiet := db.Session(&gorm.Session{Logger: logger.Discard})
	cond, targs := tenantCond(db, "tenant_id")
	err := quiet.Raw(`SELECT last_known_imei, last_known_ip, last_known_device_id FROM accountprofile WHERE account_id = ?`+cond,
		append([]interface{}{accountID}, targs...)...).Row().Scan(&imei, &ip, &device)
	if err != nil {
		return lastKnown{}
	}
	deref := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	return lastKnown{IMEI: deref(imei), IP: deref(ip), Device: deref(device)}
}

func coreAccountFrozen(db *gorm.DB, accountID string) bool {
	var status string
	quiet := db.Session(&gorm.Session{Logger: logger.Discard})
	cond, targs := tenantCond(db, "tenant_id")
	err := quiet.Raw(`SELECT CAST(status AS TEXT) FROM accountprofile WHERE account_id = ?`+cond,
		append([]interface{}{accountID}, targs...)...).Row().Scan(&status)
	return err == nil && strings.EqualFold(status, StatusFrozen)
}

// coreListMatch returns the list type ("block", "watch", "allow") of the first
// active entry in the core's list table matching any of the given account,
// device or IP values. Empty when nothing matches or the table is absent.
func coreListMatch(db *gorm.DB, accounts, devices, ips []string) (string, string) {
	quiet := db.Session(&gorm.Session{Logger: logger.Discard})
	type hit struct {
		ListType string
		Value    string
	}
	var hits []hit
	now := time.Now().UTC().Format(time.RFC3339)
	cond, targs := sharedCond(db, "tenant_id") // another bank's block or allow entry is not this bank's
	err := quiet.Raw(`SELECT list_type, value FROM listentry
		WHERE is_active = ? AND (expires_at IS NULL OR expires_at > ?)
		AND ((entity_type = 'account' AND value IN ?) OR (entity_type = 'device' AND value IN ?) OR (entity_type = 'ip' AND value IN ?))`+cond,
		append([]interface{}{true, now, nonEmpty(accounts, strings.ToUpper), nonEmpty(devices, strings.ToUpper), nonEmpty(ips, strings.ToLower)}, targs...)...).
		Scan(&hits).Error
	if err != nil {
		return "", ""
	}
	// Block wins over watch.
	best, value := "", ""
	for _, h := range hits {
		if h.ListType == "block" || (h.ListType == "watch" && best == "") {
			best, value = h.ListType, h.Value
		}
	}
	return best, value
}

func nonEmpty(values []string, norm func(string) string) []string {
	out := []string{"\x00"} // never-matching sentinel keeps IN () valid
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, norm(v))
		}
	}
	return out
}

// pingDB reports database liveness for the readiness probe.
func pingDB(ctx context.Context) error {
	sqlDB, err := DB.DB()
	if err != nil {
		return err
	}
	return sqlDB.PingContext(ctx)
}

// corePolicyFacts gathers the inputs to the CBN instant-payment controls from the core's tables
// (rules, payment settings, device bindings) and from payments recorded by both the core and this edge.
// Any query that fails (for example a core table missing when the edge runs standalone) leaves the
// corresponding control at its permissive default, and the controls are off if the rules can't be read.
func corePolicyFacts(db *gorm.DB, accountID, device string, now time.Time) PolicyFacts {
	quiet := db.Session(&gorm.Session{Logger: logger.Discard})
	facts := PolicyFacts{CoolDownCap: 20000, DailyLimit: 25_000_000}

	type ruleRow struct {
		RuleKey   string
		RuleValue string
	}
	var rules []ruleRow
	if err := quiet.Raw(`SELECT rule_key, rule_value FROM systemrule WHERE rule_key IN ?`,
		[]string{"cbn_ip_controls_enabled", "new_device_limit_amount", "new_device_cooldown_hours",
			"instant_limit_individual", "instant_limit_corporate"}).Scan(&rules).Error; err != nil || len(rules) == 0 {
		return facts
	}
	values := map[string]string{}
	for _, r := range rules {
		values[r.RuleKey] = strings.TrimSpace(r.RuleValue)
	}
	facts.ControlsEnabled = !strings.EqualFold(values["cbn_ip_controls_enabled"], "false")
	if v, err := strconv.ParseFloat(values["new_device_limit_amount"], 64); err == nil {
		facts.CoolDownCap = v
	}
	coolHours := 24.0
	if v, err := strconv.ParseFloat(values["new_device_cooldown_hours"], 64); err == nil && v > 0 {
		coolHours = v
	}

	// Customer settings: opt-out and limits.
	var instantEnabled sql.NullBool
	var dailyLimit sql.NullFloat64
	var accountType sql.NullString
	cond, targs := tenantCond(db, "tenant_id")
	if err := quiet.Raw(`SELECT instant_transfers_enabled, daily_limit, account_type FROM paymentpreference WHERE account_id = ?`+cond,
		append([]interface{}{accountID}, targs...)...).Row().Scan(&instantEnabled, &dailyLimit, &accountType); err == nil {
		facts.InstantDisabled = instantEnabled.Valid && !instantEnabled.Bool
	}
	limitKey := "instant_limit_individual"
	if accountType.Valid && accountType.String == "corporate" {
		limitKey = "instant_limit_corporate"
	}
	if v, err := strconv.ParseFloat(values[limitKey], 64); err == nil {
		facts.DailyLimit = v
	}
	if dailyLimit.Valid && dailyLimit.Float64 > 0 {
		facts.DailyLimit = dailyLimit.Float64
	}

	// Device binding. The core owns bindings; the edge only reads them.
	coolStart := now.Add(-time.Duration(coolHours * float64(time.Hour)))
	var boundDevice, boundAt sql.NullString
	_ = quiet.Raw(`SELECT device_id, bound_at FROM devicebinding WHERE account_id = ? AND active = ?`+cond+` ORDER BY id DESC LIMIT 1`,
		append([]interface{}{accountID, true}, targs...)...).Row().Scan(&boundDevice, &boundAt)
	var otherDevices int64
	_ = quiet.Raw(`SELECT COUNT(*) FROM devicebinding WHERE account_id = ? AND device_id <> ?`+cond,
		append([]interface{}{accountID, device}, targs...)...).Row().Scan(&otherDevices)
	if device != "" {
		switch {
		case boundDevice.Valid && boundDevice.String != device && otherDevices+1 > 1:
			// A device the core hasn't bound yet: treat it as just activated (nothing sent from it yet).
			facts.InCoolDown, facts.SentInCoolDown = true, 0
		case boundDevice.Valid && boundDevice.String == device && otherDevices > 0 && boundAt.Valid:
			if t, err := time.Parse(time.RFC3339Nano, boundAt.String); err == nil && t.After(coolStart) {
				facts.InCoolDown = true
				facts.SentInCoolDown = outflowSince(quiet, accountID, t)
			}
		}
	}
	facts.SentLast24h = outflowSince(quiet, accountID, now.Add(-24*time.Hour))
	return facts
}

// outflowSince sums the customer's outflows recorded by the core and by this edge since t.
func outflowSince(db *gorm.DB, accountID string, since time.Time) float64 {
	var core, edge sql.NullFloat64
	cond, targs := tenantCond(db, "t.tenant_id")
	_ = db.Raw(`SELECT COALESCE(SUM(t.amount), 0) FROM "transaction" t JOIN riskassessment a ON a.transaction_id = t.transaction_id
		WHERE t.sender_id = ? AND a.created_at >= ? AND (t.direction IS NULL OR t.direction <> 'inflow')`+cond,
		append([]interface{}{accountID, since.UTC().Format(time.RFC3339Nano)}, targs...)...).Row().Scan(&core)
	_ = db.Raw(`SELECT COALESCE(SUM(amount), 0) FROM transactions WHERE tenant_id = ? AND sender_id = ? AND timestamp >= ?`,
		edgeBank(), accountID, since).Row().Scan(&edge)
	return core.Float64 + edge.Float64
}

// applyRedisTimeouts keeps Redis on the scoring path fast when Redis is down. Since go-redis 9.20 a failed
// dial is retried (default 5 attempts, 100ms apart), which with a 500ms dial timeout would add about 2.9s to
// every scoring request during an outage. BotShield fails open, so one attempt per command is enough;
// REDIS_DIAL_ATTEMPTS raises it.
func applyRedisTimeouts(opts *redis.Options, dial, readWrite time.Duration) {
	opts.DialTimeout = dial
	opts.ReadTimeout = readWrite
	opts.WriteTimeout = readWrite
	opts.DialerRetries = envInt("REDIS_DIAL_ATTEMPTS", 1)
	opts.MaxRetries = -1 // no command retries either: a cache miss is cheaper than a slow payment
}

// withConnectTimeout adds connect_timeout (seconds) to a PostgreSQL URL that has none.
func withConnectTimeout(dsn string, seconds int) string {
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme == "" {
		return dsn
	}
	q := u.Query()
	if q.Get("connect_timeout") == "" {
		q.Set("connect_timeout", strconv.Itoa(seconds))
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// dsnHost is host:port of a PostgreSQL URL, for logs (never the credentials).
func dsnHost(dsn string) string {
	if u, err := url.Parse(dsn); err == nil && u.Host != "" {
		return u.Host
	}
	return "(unparsed DATABASE_URL)"
}
