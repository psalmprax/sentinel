package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func scoreAs(t *testing.T, app *fiber.App, bank, body string) int {
	t.Helper()
	t.Setenv("EDGE_TENANT_ID", bank)
	resp, err := authedReq(app, fiber.MethodPost, "/v1/score", body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode
}

func TestEdgesOfTwoBanksShareADatabase(t *testing.T) {
	resetBanksCache(t)
	app := newTestApp(t)
	body := scoreBody("GO_SHARED_ID", 2500) // the same payment ID and account numbers at two banks

	if code := scoreAs(t, app, "bank-a", body); code != fiber.StatusOK {
		t.Fatalf("bank-a: %d", code)
	}
	if code := scoreAs(t, app, "bank-b", body); code != fiber.StatusOK {
		t.Fatalf("bank-b's payment was refused because bank-a used the same ID: %d", code)
	}
	if code := scoreAs(t, app, "bank-b", strings.Replace(body, "2500", "9999", 1)); code != fiber.StatusConflict {
		t.Fatalf("a different payment reusing bank-b's own ID must still conflict, got %d", code)
	}
	for _, bank := range []string{"bank-a", "bank-b"} {
		var txns, profiles, merchants, assessments int64
		DB.Model(&Transaction{}).Where("tenant_id = ? AND transaction_id = ?", bank, "GO_SHARED_ID").Count(&txns)
		DB.Model(&AccountProfile{}).Where("tenant_id = ? AND account_id = ?", bank, "SENDER_A").Count(&profiles)
		DB.Model(&MerchantProfile{}).Where("tenant_id = ? AND merchant_id = ?", bank, "RECV_B").Count(&merchants)
		DB.Model(&RiskAssessment{}).Where("tenant_id = ? AND transaction_id = ?", bank, "GO_SHARED_ID").Count(&assessments)
		if txns != 1 || profiles != 1 || merchants != 1 || assessments != 1 {
			t.Fatalf("%s: txns=%d profiles=%d merchants=%d assessments=%d", bank, txns, profiles, merchants, assessments)
		}
	}
	var profile AccountProfile
	DB.First(&profile, "tenant_id = ? AND account_id = ?", "bank-b", "SENDER_A")
	if profile.TotalWithdrawalVolume != 2500 {
		t.Fatalf("bank-b's baseline includes bank-a's payment: %v", profile.TotalWithdrawalVolume)
	}
	t.Setenv("EDGE_TENANT_ID", "bank-a")
	if got := outflowSince(DB, "SENDER_A", time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)); got != 2500 {
		t.Fatalf("bank-a's limit counted another bank's outflow: %v", got)
	}
}

func TestASingleBankEdgeUpdatesItsProfiles(t *testing.T) {
	resetBanksCache(t)
	app := newTestApp(t)
	t.Setenv("EDGE_TENANT_ID", "")
	for _, id := range []string{"GO_NOBANK_1", "GO_NOBANK_2"} { // the second updates the profile the first made
		if code := scoreAs(t, app, "", scoreBody(id, 100)); code != fiber.StatusOK {
			t.Fatalf("%s: %d", id, code)
		}
	}
	var profile AccountProfile
	DB.First(&profile, "tenant_id = ? AND account_id = ?", "", "SENDER_A")
	if profile.TotalWithdrawalVolume < 200 {
		t.Fatalf("the profile was not updated: %+v", profile)
	}
}

func TestEachEdgeSendsOnlyItsOwnBanksPaymentsToTheCore(t *testing.T) {
	newTestApp(t)
	var mu sync.Mutex
	var sent []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		sent = append(sent, string(data))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"risk_score":10}`))
	}))
	t.Cleanup(srv.Close)
	c := newCoreClient(srv.URL, "bank-a-core-key", 50*time.Millisecond, 5, 30*time.Second)

	t.Setenv("EDGE_TENANT_ID", "bank-b")
	_ = enqueueRescore(DB, "B_QUEUED", []byte(scoreBody("B_QUEUED", 1)))
	_ = enqueueEvent(DB, "sentinel.risk.alert", map[string]string{"transaction_id": "B_QUEUED"})
	t.Setenv("EDGE_TENANT_ID", "bank-a")
	_ = enqueueRescore(DB, "A_QUEUED", []byte(scoreBody("A_QUEUED", 1)))

	if RescoreBacklog(DB) != 1 || OutboxBacklog(DB) != 0 {
		t.Fatalf("bank-a's backlogs include bank-b's rows: rescore=%d outbox=%d", RescoreBacklog(DB), OutboxBacklog(DB))
	}
	if n := FlushRescores(context.Background(), DB, c, 10); n != 1 {
		t.Fatalf("expected bank-a's one payment, got %d", n)
	}
	if len(sent) != 1 || !strings.Contains(sent[0], "A_QUEUED") {
		t.Fatalf("bank-a's edge sent another bank's payment to the core with its key: %v", sent)
	}
	var waiting EdgeRescore
	if err := DB.First(&waiting, "transaction_id = ?", "B_QUEUED").Error; err != nil || waiting.DeliveredAt != nil {
		t.Fatalf("bank-b's payment must wait for bank-b's edge: %+v %v", waiting, err)
	}
}

// The edge's models before 2.10.3 (keyed by ID alone), to build the tables an existing deployment has.
type legacyTransaction struct {
	TransactionID string    `gorm:"primaryKey;size:128"`
	Amount        float64   ``
	Currency      string    `gorm:"size:8"`
	SenderID      string    `gorm:"index;size:128"`
	ReceiverID    string    `gorm:"index;size:128"`
	Channel       string    `gorm:"size:32"`
	Timestamp     time.Time ``
	CreatedAt     time.Time ``
}

func (legacyTransaction) TableName() string { return "transactions" }

type legacyAccountProfile struct {
	AccountID             string `gorm:"primaryKey;size:128"`
	Status                string
	TotalWithdrawalVolume float64
	LastKnownIMEI         string
}

func (legacyAccountProfile) TableName() string { return "account_profiles" }

type legacyMerchantProfile struct {
	MerchantID      string `gorm:"primaryKey;size:128"`
	DailyVolume     float64
	VolumeDate      string `gorm:"size:10"`
	VolumeThreshold float64
	Status          string
}

func (legacyMerchantProfile) TableName() string { return "merchant_profiles" }

type legacyRiskAssessment struct {
	gorm.Model
	TransactionID string `gorm:"index;size:128"`
	RiskScore     float64
	RiskLevel     string
}

func (legacyRiskAssessment) TableName() string { return "risk_assessments" }

type legacyRescore struct {
	ID            uint   `gorm:"primaryKey"`
	TransactionID string `gorm:"size:128;index"`
	Body          string `gorm:"type:text"`
	NextAttemptAt time.Time
	DeliveredAt   *time.Time `gorm:"index"`
}

func (legacyRescore) TableName() string { return "edge_rescore" }

type legacyOutbox struct {
	ID          uint   `gorm:"primaryKey"`
	Subject     string `gorm:"size:128;index"`
	Payload     string `gorm:"type:text"`
	Attempts    int
	LastError   string `gorm:"size:512"`
	CreatedAt   time.Time
	PublishedAt *time.Time `gorm:"index"`
}

func (legacyOutbox) TableName() string { return "edge_outbox" }

var allEdgeTables = []string{"transactions", "account_profiles", "merchant_profiles", "risk_assessments",
	"edge_outbox", "edge_rescore", "edge_migration_log", "api_key", "bank"}

func resetEdgeTables(db *gorm.DB) {
	for _, table := range allEdgeTables {
		db.Exec(`DROP TABLE IF EXISTS ` + quoteIdent(table))
	}
}

// legacyTables creates the edge's tables as they were before 2.10.3, with rows: a payment, a profile with a
// column the model no longer has, a merchant, an assessment, a pending rescore, and a pending and a
// published alert; plus an index the models don't define.
func legacyTables(t *testing.T, db *gorm.DB) {
	t.Helper()
	resetEdgeTables(db)
	if err := db.AutoMigrate(&legacyTransaction{}, &legacyAccountProfile{}, &legacyMerchantProfile{},
		&legacyRiskAssessment{}, &legacyRescore{}, &legacyOutbox{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, row := range []interface{}{
		&legacyTransaction{TransactionID: "OLD-1", Amount: 50, Currency: "NGN", SenderID: "ACC-OLD", ReceiverID: "MER-OLD",
			Channel: "WEB", Timestamp: now},
		&legacyAccountProfile{AccountID: "ACC-OLD", Status: "ACTIVE", TotalWithdrawalVolume: 50, LastKnownIMEI: "IMEI-OLD"},
		&legacyMerchantProfile{MerchantID: "MER-OLD", DailyVolume: 50, VolumeDate: "2026-12-01", VolumeThreshold: 1e6, Status: "ACTIVE"},
		&legacyRiskAssessment{TransactionID: "OLD-1", RiskScore: 10, RiskLevel: "LOW"},
		&legacyRescore{TransactionID: "OLD-1", Body: "{}", NextAttemptAt: now},
		&legacyOutbox{Subject: "sentinel.risk.alert", Payload: `{"transaction_id":"OLD-1"}`, Attempts: 2, LastError: "nats down"},
		&legacyOutbox{Subject: "sentinel.risk.alert", Payload: `{"transaction_id":"OLD-0"}`, Attempts: 1, PublishedAt: &now},
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, stmt := range []string{
		`ALTER TABLE account_profiles ADD COLUMN legacy_note varchar(64)`,
		`UPDATE account_profiles SET legacy_note = 'kept'`,
		`CREATE INDEX custom_transactions_amount ON transactions (amount)`,
	} {
		if err := db.Exec(stmt).Error; err != nil {
			t.Fatalf("%v: %s", err, stmt)
		}
	}
}

func coreKeys(t *testing.T, db *gorm.DB, banks ...string) {
	t.Helper()
	if err := db.Exec(`CREATE TABLE api_key (id integer PRIMARY KEY, tenant_id varchar(64))`).Error; err != nil {
		t.Fatal(err)
	}
	for i, b := range banks {
		db.Exec(`INSERT INTO api_key (id, tenant_id) VALUES (?, ?)`, i+1, b)
	}
}

func countWhere(db *gorm.DB, table, bank string) int64 {
	var n int64
	db.Table(table).Where("tenant_id = ?", bank).Count(&n)
	return n
}

func hasIndex(db *gorm.DB, name string) bool {
	var n int64
	if db.Dialector.Name() == "postgres" {
		db.Raw(`SELECT COUNT(*) FROM pg_indexes WHERE indexname = ?`, name).Row().Scan(&n)
	} else {
		db.Raw(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, name).Row().Scan(&n)
	}
	return n == 1
}

func states(t *testing.T, db *gorm.DB) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, tbl := range edgeTables() {
		if !db.Migrator().HasTable(tbl.table) {
			out[tbl.table] = "absent"
			continue
		}
		state, err := tableState(db, tbl)
		if err != nil {
			t.Fatalf("%s: %v", tbl.table, err)
		}
		out[tbl.table] = state
	}
	return out
}

func allMigrated(t *testing.T, db *gorm.DB) {
	t.Helper()
	for table, state := range states(t, db) {
		if state != "migrated" {
			t.Fatalf("%s: %s", table, state)
		}
	}
}

// checkMigration is the one-way door: nothing changes until the operator decides about old rows.
func checkMigration(t *testing.T, db *gorm.DB) {
	t.Helper()
	legacyTables(t, db)
	before := states(t, db)

	// No decision: refused, and nothing changed.
	err := migrateEdgeTables(db, "bank-a", "")
	if err == nil || !strings.Contains(err.Error(), "EDGE_LEGACY_ROWS") {
		t.Fatalf("an edge with a bank must not migrate before old rows are decided: %v", err)
	}
	after := states(t, db)
	for table, state := range before {
		if after[table] != state {
			t.Fatalf("%s changed from %s to %s although the migration was refused", table, state, after[table])
		}
	}
	if err := migrateEdgeTables(db, "bank-a", "adopt-all"); err == nil || !strings.Contains(err.Error(), "EDGE_LEGACY_ROWS must be") {
		t.Fatalf("an unknown decision must be refused: %v", err)
	}

	// The operator adopts them: this database held only bank-a's edge data.
	if err := migrateEdgeTables(db, "bank-a", "adopt"); err != nil {
		t.Fatal(err)
	}
	allMigrated(t, db)
	for _, tbl := range edgeTables() {
		if countWhere(db, tbl.table, legacyBank) != 0 || (tbl.table != "edge_outbox" && countWhere(db, tbl.table, "bank-a") == 0) {
			t.Fatalf("%s: not adopted by bank-a", tbl.table)
		}
	}
	for _, required := range []string{
		"idx_risk_assessments_tenant_transaction",
		"idx_edge_outbox_pending",
		"idx_edge_rescore_pending",
	} {
		if !hasIndex(db, required) {
			t.Fatalf("migration did not create required tenant-scoped index %s", required)
		}
	}
	for _, table := range edgeTables() {
		notNull, err := tenantColumnNotNull(db, table.table)
		if err != nil || !notNull {
			t.Fatalf("%s.tenant_id is not enforced as NOT NULL: %v", table.table, err)
		}
	}
	if !hasIndex(db, "custom_transactions_amount") {
		t.Fatal("an index the models don't define was lost")
	}
	var note string
	db.Raw(`SELECT legacy_note FROM account_profiles WHERE account_id = 'ACC-OLD'`).Row().Scan(&note)
	if note != "kept" {
		t.Fatalf("a column the model no longer has lost its data: %q", note)
	}
	var outbox []EdgeOutbox
	db.Order("id").Find(&outbox)
	if len(outbox) != 2 || outbox[0].TenantID != "bank-a" || outbox[0].Attempts != 2 || outbox[0].LastError != "nats down" ||
		outbox[0].PublishedAt != nil || outbox[1].PublishedAt == nil {
		t.Fatalf("the outbox did not survive intact: %+v", outbox)
	}
	var stored Transaction
	if err := db.First(&stored, "tenant_id = ? AND transaction_id = ?", "bank-a", "OLD-1").Error; err != nil ||
		stored.Amount != 50 || stored.SenderID != "ACC-OLD" {
		t.Fatalf("the payment was not kept: %+v %v", stored, err)
	}
	var log EdgeMigrationLog
	if err := db.First(&log, "name = ? AND decision = ?", "legacy_rows", "adopt").Error; err != nil || log.Bank != "bank-a" {
		t.Fatalf("the decision was not recorded: %+v %v", log, err)
	}
	// Another bank may use the same IDs; the production start-up path accepts the schema.
	if err := db.Create(&Transaction{TenantID: "bank-b", TransactionID: "OLD-1", SenderID: "ACC-OLD"}).Error; err != nil {
		t.Fatalf("bank-b could not record its own OLD-1: %v", err)
	}
	if err := prepareEdgeTables(db, "bank-a"); err != nil {
		t.Fatalf("a migrated schema was not accepted at start-up: %v", err)
	}
}

func sqliteDB(t *testing.T, name string) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+name+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			sqlDB.Close()
		}
	})
	return db
}

// postgresDB is a scratch database (EDGE_TEST_POSTGRES_URL; CI's go-service job provides one).
func postgresDB(t *testing.T) *gorm.DB {
	t.Helper()
	url := os.Getenv("EDGE_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("EDGE_TEST_POSTGRES_URL not set")
	}
	db, err := gorm.Open(postgres.Open(url), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	resetEdgeTables(db)
	t.Cleanup(func() {
		resetEdgeTables(db)
		if sqlDB, err := db.DB(); err == nil {
			sqlDB.Close()
		}
	})
	return db
}


// Registry ownership is authoritative: a single registered bank cannot adopt unknown rows into a different bank.
func TestLegacyAdoptionMustMatchTheRegisteredBankOnSQLite(t *testing.T) {
	db := sqliteDB(t, "legacy-registered-bank")
	legacyTables(t, db)
	if err := db.Exec(`CREATE TABLE bank (id integer PRIMARY KEY, bank_code varchar(64) NOT NULL UNIQUE)`).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO bank (id, bank_code) VALUES (1, 'bank-a')`).Error; err != nil {
		t.Fatal(err)
	}
	if err := migrateEdgeTables(db, "bank-b", "adopt"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("legacy rows registered to bank-a must not be assigned to bank-b: %v", err)
	}
	if states(t, db)["transactions"] != "legacy" {
		t.Fatal("the schema changed after refusing adoption for a different registered bank")
	}
	if err := migrateEdgeTables(db, "bank-a", "adopt"); err != nil {
		t.Fatalf("the registered bank should be able to make the explicit single-bank adoption: %v", err)
	}
}

func TestSQLiteMigrationRefusesUniqueConstraintsWithoutDroppingThem(t *testing.T) {
	db := sqliteDB(t, "legacy-unique")
	legacyTables(t, db)
	if err := db.Exec(`DROP TABLE risk_assessments`).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`CREATE TABLE risk_assessments (
		id integer PRIMARY KEY AUTOINCREMENT,
		created_at datetime, updated_at datetime, deleted_at datetime,
		transaction_id varchar(128) UNIQUE, risk_score real, risk_level varchar(32)
	)`).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO risk_assessments (transaction_id, risk_score, risk_level) VALUES ('UNIQUE-1', 10, 'LOW')`).Error; err != nil {
		t.Fatal(err)
	}
	if err := migrateEdgeTables(db, "bank-a", "adopt"); err == nil || !strings.Contains(err.Error(), "UNIQUE") {
		t.Fatalf("a table-level UNIQUE constraint must be refused, not silently discarded: %v", err)
	}
	if states(t, db)["transactions"] != "legacy" {
		t.Fatal("the failed unique-constraint migration did not roll back earlier table rebuilds")
	}
	if err := db.Exec(`INSERT INTO risk_assessments (transaction_id) VALUES ('UNIQUE-1')`).Error; err == nil {
		t.Fatal("the original UNIQUE constraint was lost")
	}
}

func TestSQLiteMigrationRefusesUnsupportedConstraints(t *testing.T) {
	for _, tc := range []struct {
		name string
		ddl  string
		insert string
		invalid string
	}{
		{
			name: "check",
			ddl: `CREATE TABLE merchant_profiles (
				merchant_id varchar(128) PRIMARY KEY, daily_volume real CHECK(daily_volume >= 0),
				volume_date varchar(16), volume_threshold real, status varchar(32)
			)`,
			insert: `INSERT INTO merchant_profiles (merchant_id, daily_volume, status) VALUES ('MER-OLD', 10, 'ACTIVE')`,
			invalid: `INSERT INTO merchant_profiles (merchant_id, daily_volume) VALUES ('BAD', -1)`,
		},
		{
			name: "foreign-key",
			ddl: `CREATE TABLE merchant_profiles (
				merchant_id varchar(128) PRIMARY KEY, daily_volume real, volume_date varchar(16),
				volume_threshold real, status varchar(32),
				FOREIGN KEY (merchant_id) REFERENCES transactions(transaction_id)
			)`,
			insert: `INSERT INTO merchant_profiles (merchant_id, daily_volume, status) VALUES ('MER-OLD', 10, 'ACTIVE')`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := sqliteDB(t, "legacy-constraint-"+tc.name)
			legacyTables(t, db)
			if err := db.Exec(`DROP TABLE merchant_profiles`).Error; err != nil {
				t.Fatal(err)
			}
			if err := db.Exec(tc.ddl).Error; err != nil {
				t.Fatal(err)
			}
			if err := db.Exec(tc.insert).Error; err != nil {
				t.Fatal(err)
			}
			if err := migrateEdgeTables(db, "bank-a", "adopt"); err == nil {
				t.Fatal("migration should refuse an unsupported SQLite constraint instead of dropping it")
			}
			if states(t, db)["transactions"] != "legacy" {
				t.Fatal("the failed migration should roll back earlier table rebuilds")
			}
			if tc.invalid != "" {
				if err := db.Exec(tc.invalid).Error; err == nil {
					t.Fatal("the original CHECK constraint was lost")
				}
			}
		})
	}
}

func TestTablesFromBefore2103AreMigratedOnSQLite(t *testing.T) {
	checkMigration(t, sqliteDB(t, "legacy"))
}

func TestTablesFromBefore2103AreMigratedOnPostgres(t *testing.T) { checkMigration(t, postgresDB(t)) }

func checkSeveralBanks(t *testing.T, db *gorm.DB) {
	t.Helper()
	legacyTables(t, db)
	coreKeys(t, db, "bank-a", "bank-b")
	err := migrateEdgeTables(db, "bank-a", "adopt")
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("adoption must be refused where the deployment serves several banks: %v", err)
	}
	if states(t, db)["transactions"] != "legacy" {
		t.Fatal("the schema changed although the migration was refused")
	}
	if err := migrateEdgeTables(db, "", ""); err == nil || !strings.Contains(err.Error(), "EDGE_TENANT_ID") {
		t.Fatalf("an edge without a bank must be told EDGE_TENANT_ID is missing: %v", err)
	}
	if err := migrateEdgeTables(db, "bank-a", "set-aside"); err != nil {
		t.Fatal(err)
	}
	allMigrated(t, db)
	// The decision is recorded and final: a later start needs no decision, and a later "adopt" changes nothing
	if err := migrateEdgeTables(db, "bank-b", ""); err != nil {
		t.Fatalf("a later start needed the decision again: %v", err)
	}
	if err := migrateEdgeTables(db, "bank-b", "adopt"); err != nil {
		t.Fatalf("a later adopt must be ignored, not fail: %v", err)
	}
	for _, tbl := range edgeTables() {
		if countWhere(db, tbl.table, "bank-a")+countWhere(db, tbl.table, "bank-b") != 0 {
			t.Fatalf("%s: set-aside rows reached a bank", tbl.table)
		}
	}
	t.Setenv("EDGE_TENANT_ID", "bank-a")
	if n := RescoreBacklog(db); n != 0 {
		t.Fatalf("bank-a's edge sees a set-aside rescore: %d", n)
	}
}

func TestSeveralBanksCantAdoptLegacyRowsOnSQLite(t *testing.T) {
	checkSeveralBanks(t, sqliteDB(t, "legacy-banks"))
}

func TestSeveralBanksCantAdoptLegacyRowsOnPostgres(t *testing.T) { checkSeveralBanks(t, postgresDB(t)) }

func TestASingleBankDeploymentKeepsItsRowsWithoutADecision(t *testing.T) {
	db := sqliteDB(t, "legacy-single")
	legacyTables(t, db)
	if err := migrateEdgeTables(db, "", ""); err != nil {
		t.Fatal(err)
	}
	if countWhere(db, "transactions", "") != 1 || countWhere(db, "edge_outbox", "") != 2 {
		t.Fatal("a single-bank deployment's rows must stay its own")
	}
}

func TestProductionStartUpNeedsAMigratedSchema(t *testing.T) {
	db := sqliteDB(t, "legacy-unmigrated")
	legacyTables(t, db)
	if err := prepareEdgeTables(db, ""); err == nil || !strings.Contains(err.Error(), "not migrated") {
		t.Fatalf("start-up must refuse an unmigrated schema, not migrate it: %v", err)
	}
	if states(t, db)["transactions"] != "legacy" {
		t.Fatal("start-up changed the schema")
	}
}

func TestAnUnexpectedPrimaryKeyStopsTheMigration(t *testing.T) {
	db := sqliteDB(t, "legacy-odd")
	db.Exec(`CREATE TABLE transactions (sender_id varchar(128), transaction_id varchar(128), PRIMARY KEY (sender_id, transaction_id))`)
	err := migrateEdgeTables(db, "", "")
	if err == nil || !strings.Contains(err.Error(), "unexpected schema") {
		t.Fatalf("a primary key of another shape must stop the migration: %v", err)
	}
}

func TestATableWithTriggersIsNotRebuiltWithoutThem(t *testing.T) {
	db := sqliteDB(t, "legacy-trigger")
	legacyTables(t, db)
	// On the last table migrated, so the tables before it were already rebuilt when it fails
	db.Exec(`CREATE TRIGGER keep_audit AFTER INSERT ON edge_rescore BEGIN SELECT 1; END`)
	err := migrateEdgeTables(db, "", "")
	if err == nil || !strings.Contains(err.Error(), "triggers") {
		t.Fatalf("a table with triggers must be refused: %v", err)
	}
	for table, state := range states(t, db) {
		if state != "legacy" {
			t.Fatalf("%s is %s although the migration failed: the earlier tables' changes were not rolled back", table, state)
		}
	}
	if countWhere(db, "transactions", legacyBank) != 0 {
		t.Fatal("rows changed although the migration failed")
	}
}

func TestTheLegacyMarkerIsNotABank(t *testing.T) {
	if err := migrateEdgeTables(sqliteDB(t, "legacy-marker"), legacyBank, ""); err == nil {
		t.Fatal("EDGE_TENANT_ID must not be the legacy marker")
	}
}

// ── PostgreSQL: rollout and concurrency ───────────────────────────────────

func TestA2102EdgeStillRunningCantWriteRowsOfNoBankOnPostgres(t *testing.T) {
	db := postgresDB(t)
	legacyTables(t, db)
	if err := migrateEdgeTables(db, "bank-a", "adopt"); err != nil {
		t.Fatal(err)
	}
	// What a 2.10.2 edge writes: no bank. Refused, rather than becoming a row of no bank.
	if err := db.Exec(`INSERT INTO transactions (transaction_id, amount, sender_id) VALUES ('ROLLOUT-1', 5, 'ACC-OLD')`).Error; err == nil {
		t.Fatal("a write without a bank was accepted after the migration")
	}
	if err := db.Exec(`INSERT INTO edge_rescore (transaction_id, body, next_attempt_at) VALUES ('ROLLOUT-1', '{}', now())`).Error; err == nil {
		t.Fatal("a rescore without a bank was accepted after the migration")
	}
}

func TestStartUpChangesNothingOnPostgres(t *testing.T) {
	db := postgresDB(t)
	legacyTables(t, db)
	coreKeys(t, db, "bank-a", "bank-b")
	if err := migrateEdgeTables(db, "bank-a", "set-aside"); err != nil {
		t.Fatal(err)
	}
	// A running payment's table lock (which any table lock taken by start-up would wait for), and a
	// migration in progress elsewhere: starting replicas must wait for neither
	busy := db.Begin()
	defer busy.Rollback()
	for _, stmt := range []string{`LOCK TABLE transactions IN ROW EXCLUSIVE MODE`, `SELECT pg_advisory_xact_lock(7210203)`} {
		if err := busy.Exec(stmt).Error; err != nil {
			t.Fatal(err)
		}
	}
	for name, run := range map[string]func() error{
		"start-up":                 func() error { return prepareEdgeTables(db, "bank-a") },
		"a migration with no work": func() error { return migrateEdgeTables(db, "bank-a", "") },
	} {
		done := make(chan error, 1)
		go func() { done <- run() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s waited on a running payment or migration", name)
		}
	}
	if countWhere(db, "transactions", legacyBank) != 1 {
		t.Fatal("start-up changed rows")
	}
}

func TestAdoptionNeverOverwritesTheBanksOwnRows(t *testing.T) {
	db := sqliteDB(t, "legacy-conflict")
	legacyTables(t, db)
	if err := migrateEdgeTables(db, "bank-a", "set-aside"); err != nil {
		t.Fatal(err)
	}
	// Simulate a key that exists both as a legacy row and as the bank's own row, then adopt directly
	db.Exec(`DELETE FROM edge_migration_log`)
	if err := db.Create(&Transaction{TenantID: "bank-a", TransactionID: "OLD-1", SenderID: "ACC-NEW", Amount: 7}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Transaction(func(tx *gorm.DB) error { return applyDecision(tx, "bank-a", legacyAdopt) }); err != nil {
		t.Fatalf("a key the bank already has must not fail the adoption: %v", err)
	}
	var own Transaction
	db.First(&own, "tenant_id = ? AND transaction_id = ?", "bank-a", "OLD-1")
	if own.SenderID != "ACC-NEW" || countWhere(db, "transactions", legacyBank) != 1 {
		t.Fatalf("the bank's own row was overwritten, or the conflicting legacy row moved: %+v", own)
	}
	if countWhere(db, "account_profiles", "bank-a") != 1 {
		t.Fatal("rows without a conflict were not adopted")
	}
}

func TestTheLegacyMarkerIsRefusedAtStartUp(t *testing.T) {
	t.Setenv("EDGE_TENANT_ID", legacyBank)
	if err := validateRuntimeConfig(); err == nil {
		t.Fatal("an edge must not serve with the legacy marker as its bank")
	}
}

func TestReplicasMigratingTogetherOnPostgres(t *testing.T) {
	db := postgresDB(t)
	legacyTables(t, db)
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		go func() { errs <- migrateEdgeTables(db, "bank-a", "adopt") }()
	}
	for i := 0; i < 4; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("a replica's migration failed: %v", err)
		}
	}
	allMigrated(t, db)
	var adoptions int64
	db.Model(&EdgeMigrationLog{}).Where("decision = ?", "adopt").Count(&adoptions)
	if adoptions != 1 || countWhere(db, "transactions", "bank-a") != 1 {
		t.Fatalf("expected one adoption of one payment, got %d adoption(s)", adoptions)
	}
}

func TestTwoBanksPayingFromTheSameAccountNumberAtOnceOnPostgres(t *testing.T) {
	db := postgresDB(t)
	if err := migrateEdgeTables(db, "", ""); err != nil {
		t.Fatal(err)
	}
	const per = 20
	today := time.Now().UTC().Format("2006-01-02")
	var wg sync.WaitGroup
	errs := make(chan error, 2*per)
	for _, bank := range []string{"bank-a", "bank-b"} {
		for i := 0; i < per; i++ {
			wg.Add(1)
			go func(bank string, i int) {
				defer wg.Done()
				errs <- db.Transaction(func(tx *gorm.DB) error {
					// The handler's own locking (lockProfiles), then its update
					p, m, err := lockProfiles(tx, bank, "SAME-ACC", "SAME-SHOP", today)
					if err != nil {
						return err
					}
					p.TotalWithdrawalVolume++
					m.DailyVolume++
					if err := tx.Create(&Transaction{TenantID: bank, TransactionID: fmt.Sprintf("SAME-%d", i),
						SenderID: "SAME-ACC", Amount: 1}).Error; err != nil {
						return err
					}
					if err := tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(&p).Error; err != nil {
						return err
					}
					return tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(&m).Error
				})
			}(bank, i)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("a concurrent payment failed: %v", err)
		}
	}
	for _, bank := range []string{"bank-a", "bank-b"} {
		var p AccountProfile
		var m MerchantProfile
		db.First(&p, "tenant_id = ? AND account_id = ?", bank, "SAME-ACC")
		db.First(&m, "tenant_id = ? AND merchant_id = ?", bank, "SAME-SHOP")
		if p.TotalWithdrawalVolume != per || m.DailyVolume != per {
			t.Fatalf("%s: baseline %v and merchant volume %v after %d payments (lost or another bank's updates)",
				bank, p.TotalWithdrawalVolume, m.DailyVolume, per)
		}
	}
}

func TestTwoBanksFlushingAtOnceOnPostgres(t *testing.T) {
	db := postgresDB(t)
	if err := migrateEdgeTables(db, "", ""); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		for _, bank := range []string{"bank-a", "bank-b"} {
			db.Create(&EdgeRescore{TenantID: bank, TransactionID: fmt.Sprintf("%s-%d", bank, i), Body: bank,
				NextAttemptAt: time.Now()})
		}
	}
	var mu sync.Mutex
	got := map[string][]string{}
	core := func(bank string) *coreClient {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			got[bank] = append(got[bank], string(body))
			mu.Unlock()
			_, _ = w.Write([]byte(`{}`))
		}))
		t.Cleanup(srv.Close)
		return newCoreClient(srv.URL, bank+"-key", 50*time.Millisecond, 5, 30*time.Second)
	}
	var wg sync.WaitGroup
	for _, bank := range []string{"bank-a", "bank-b"} {
		for r := 0; r < 3; r++ { // three replicas per bank
			wg.Add(1)
			go func(bank string, c *coreClient) {
				defer wg.Done()
				flushRescoresFor(context.Background(), db, c, 4, bank)
			}(bank, core(bank))
		}
	}
	wg.Wait()
	seen := map[string]int{}
	for _, bank := range []string{"bank-a", "bank-b"} {
		for _, body := range got[bank] {
			if body != bank {
				t.Fatalf("%s's core received another bank's payment: %q", bank, body)
			}
			seen[body]++
		}
	}
	var pending int64
	db.Model(&EdgeRescore{}).Where("delivered_at IS NULL").Count(&pending)
	if delivered := len(got["bank-a"]) + len(got["bank-b"]); delivered+int(pending) != 20 {
		t.Fatalf("payments delivered twice or lost: %d delivered, %d pending of 20", delivered, pending)
	}
}
