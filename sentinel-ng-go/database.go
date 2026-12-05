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

// InitDB opens PostgreSQL (production) or SQLite (local) and migrates the edge schema.
func InitDB() {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		if isProduction() {
			log.Fatal("DATABASE_URL must be set in production")
		}
		dsn = "sqlite://sentinel_edge.db"
	}

	cfg := &gorm.Config{Logger: logger.Default.LogMode(logger.Warn)}
	var err error
	if strings.HasPrefix(dsn, "postgres") {
		// Fail with a message rather than hang when the database (or a network policy) drops the connection.
		dsn = withConnectTimeout(dsn, 10)
		log.Printf("Connecting to PostgreSQL at %s", dsnHost(dsn))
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

	if err := migrateEdgeTables(DB, edgeBank()); err != nil {
		log.Fatalf("Failed to migrate database: %v", err)
	}
	log.Printf("Database ready (%s)", DB.Dialector.Name())
}

// edgeModels are the edge's own tables.
func edgeModels() []interface{} {
	return []interface{}{&Transaction{}, &RiskAssessment{}, &AccountProfile{}, &MerchantProfile{}, &EdgeOutbox{}, &EdgeRescore{}}
}

// bankKeyed are the tables keyed by (tenant_id, ID) since 2.10.3; before, by the ID alone.
var bankKeyed = []struct {
	table, key string
	model      interface{}
}{
	{"transactions", "transaction_id", &Transaction{}},
	{"account_profiles", "account_id", &AccountProfile{}},
	{"merchant_profiles", "merchant_id", &MerchantProfile{}},
}

// migrateEdgeTables creates or updates the edge's tables. Tables from before 2.10.3 get a bank column and
// (bank, ID) primary keys; their existing rows, which have no bank recorded, are given this edge's bank
// (bank), the edge that wrote them in a deployment where each bank's edge has its own database. The queues
// (edge_outbox, edge_rescore) are adopted the same way, so payments waiting for the core still go out.
func migrateEdgeTables(db *gorm.DB, bank string) error {
	migrated := false
	for _, t := range bankKeyed {
		if !db.Migrator().HasTable(t.table) {
			continue
		}
		done, err := migrateBankKey(db, t.table, t.key, t.model)
		if err != nil {
			return fmt.Errorf("%s: %w", t.table, err)
		}
		migrated = migrated || done
	}
	if err := db.AutoMigrate(edgeModels()...); err != nil {
		return err
	}
	if migrated && bank != "" {
		for _, table := range []string{"transactions", "account_profiles", "merchant_profiles", "risk_assessments",
			"edge_outbox", "edge_rescore"} {
			res := db.Exec(`UPDATE `+quoteIdent(table)+` SET tenant_id = ? WHERE tenant_id = ''`, bank)
			if res.Error != nil {
				return fmt.Errorf("%s: %w", table, res.Error)
			}
			log.Printf("%s: %d row(s) from before 2.10.3 now belong to bank %s", table, res.RowsAffected, bank)
		}
	}
	return nil
}

// migrateBankKey moves one table to a (tenant_id, key) primary key; false when it already has one.
func migrateBankKey(db *gorm.DB, table, key string, model interface{}) (bool, error) {
	done := false
	err := db.Transaction(func(tx *gorm.DB) error {
		if tx.Dialector.Name() == "postgres" {
			// Replicas starting together: one migrates, the others then find the new key
			if err := tx.Exec(`LOCK TABLE ` + quoteIdent(table) + ` IN ACCESS EXCLUSIVE MODE`).Error; err != nil {
				return err
			}
		}
		cols, err := primaryKeyColumns(tx, table)
		if err != nil {
			return err
		}
		for _, c := range cols {
			if c == "tenant_id" {
				return nil
			}
		}
		log.Printf("%s: adding the bank to its primary key", table)
		done = true
		switch tx.Dialector.Name() {
		case "postgres":
			var name string
			if err := tx.Raw(`SELECT conname FROM pg_constraint WHERE conrelid = ?::regclass AND contype = 'p'`, table).
				Row().Scan(&name); err != nil {
				return err
			}
			return tx.Exec(`ALTER TABLE ` + quoteIdent(table) +
				` ADD COLUMN IF NOT EXISTS tenant_id varchar(64) NOT NULL DEFAULT '',` +
				` DROP CONSTRAINT ` + quoteIdent(name) + `,` +
				` ADD PRIMARY KEY (tenant_id, ` + quoteIdent(key) + `)`).Error
		case "sqlite":
			// SQLite can't change a primary key: rebuild the table and copy the rows
			var old []string
			if err := tx.Raw(`SELECT name FROM pragma_table_info(?)`, table).Scan(&old).Error; err != nil {
				return err
			}
			var indexes []string
			if err := tx.Raw(`SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = ? AND sql IS NOT NULL`,
				table).Scan(&indexes).Error; err != nil {
				return err
			}
			for _, idx := range indexes {
				if err := tx.Exec(`DROP INDEX ` + quoteIdent(idx)).Error; err != nil {
					return err
				}
			}
			previous := table + "_before_bank"
			if err := tx.Exec(`ALTER TABLE ` + quoteIdent(table) + ` RENAME TO ` + quoteIdent(previous)).Error; err != nil {
				return err
			}
			if err := tx.Migrator().CreateTable(model); err != nil {
				return err
			}
			var copied []string
			for _, c := range old {
				if c != "tenant_id" {
					copied = append(copied, quoteIdent(c))
				}
			}
			list := strings.Join(copied, ", ")
			if err := tx.Exec(`INSERT INTO ` + quoteIdent(table) + ` (` + list + `, tenant_id) SELECT ` + list +
				`, '' FROM ` + quoteIdent(previous)).Error; err != nil {
				return err
			}
			return tx.Exec(`DROP TABLE ` + quoteIdent(previous)).Error
		}
		return fmt.Errorf("cannot change the primary key on %s", tx.Dialector.Name())
	})
	return done, err
}

func primaryKeyColumns(db *gorm.DB, table string) ([]string, error) {
	var cols []string
	var err error
	switch db.Dialector.Name() {
	case "postgres":
		err = db.Raw(`SELECT a.attname FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
			WHERE i.indrelid = ?::regclass AND i.indisprimary`, table).Scan(&cols).Error
	default:
		err = db.Raw(`SELECT name FROM pragma_table_info(?) WHERE pk > 0`, table).Scan(&cols).Error
	}
	return cols, err
}

func quoteIdent(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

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
