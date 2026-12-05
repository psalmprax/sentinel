package main

import (
	"context"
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

// legacyTables creates the edge's tables as they were before 2.10.3, with one row each.
func legacyTables(t *testing.T, db *gorm.DB) {
	t.Helper()
	for _, table := range []string{"transactions", "account_profiles", "merchant_profiles", "risk_assessments",
		"edge_outbox", "edge_rescore"} {
		db.Exec(`DROP TABLE IF EXISTS ` + quoteIdent(table))
	}
	if err := db.AutoMigrate(&legacyTransaction{}, &legacyAccountProfile{}, &legacyMerchantProfile{},
		&legacyRiskAssessment{}, &legacyRescore{}); err != nil {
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
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func checkMigration(t *testing.T, db *gorm.DB) {
	t.Helper()
	legacyTables(t, db)
	if err := migrateEdgeTables(db, "bank-a"); err != nil {
		t.Fatalf("migration failed: %v", err)
	}
	for _, k := range bankKeyed {
		cols, err := primaryKeyColumns(db, k.table)
		if err != nil || len(cols) != 2 || !(contains(cols, "tenant_id") && contains(cols, k.key)) {
			t.Fatalf("%s: primary key %v (%v)", k.table, cols, err)
		}
	}
	var stored Transaction
	if err := db.First(&stored, "tenant_id = ? AND transaction_id = ?", "bank-a", "OLD-1").Error; err != nil ||
		stored.Amount != 50 || stored.SenderID != "ACC-OLD" {
		t.Fatalf("the existing payment was not kept for the migrating edge's bank: %+v %v", stored, err)
	}
	var profile AccountProfile
	if err := db.First(&profile, "tenant_id = ? AND account_id = ?", "bank-a", "ACC-OLD").Error; err != nil ||
		profile.LastKnownIMEI != "IMEI-OLD" {
		t.Fatalf("the baseline was not kept: %+v %v", profile, err)
	}
	for _, table := range []string{"risk_assessments", "edge_rescore", "merchant_profiles"} {
		var n int64
		db.Table(table).Where("tenant_id = ?", "bank-a").Count(&n)
		if n != 1 {
			t.Fatalf("%s: %d row(s) adopted, want 1", table, n)
		}
	}
	// Another bank may now use the same IDs
	if err := db.Create(&Transaction{TenantID: "bank-b", TransactionID: "OLD-1", SenderID: "ACC-OLD"}).Error; err != nil {
		t.Fatalf("bank-b could not record its own OLD-1: %v", err)
	}
	// A second start changes nothing (another bank's edge must not adopt bank-a's or bank-b's rows)
	if err := migrateEdgeTables(db, "bank-c"); err != nil {
		t.Fatal(err)
	}
	var adopted int64
	db.Model(&Transaction{}).Where("tenant_id = ?", "bank-c").Count(&adopted)
	if adopted != 0 {
		t.Fatalf("a second migration adopted %d row(s)", adopted)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestTablesFromBefore2103AreMigratedOnSQLite(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:legacy?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			sqlDB.Close()
		}
	})
	checkMigration(t, db)
}

// EDGE_TEST_POSTGRES_URL: a scratch database (CI's go-service job provides one).
func TestTablesFromBefore2103AreMigratedOnPostgres(t *testing.T) {
	url := os.Getenv("EDGE_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("EDGE_TEST_POSTGRES_URL not set")
	}
	db, err := gorm.Open(postgres.Open(url), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			sqlDB.Close()
		}
	})
	checkMigration(t, db)
}

func TestASingleBankMigrationKeepsRowsWithoutABank(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:legacy-single?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			sqlDB.Close()
		}
	})
	legacyTables(t, db)
	if err := migrateEdgeTables(db, ""); err != nil {
		t.Fatal(err)
	}
	var n int64
	db.Model(&Transaction{}).Where("tenant_id = '' AND transaction_id = 'OLD-1'").Count(&n)
	if n != 1 {
		t.Fatal("a single-bank edge's rows must keep no bank")
	}
}
