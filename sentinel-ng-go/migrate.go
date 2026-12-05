package main

// Migration of the edge's own tables to per-bank rows (2.10.3).
//
// Before 2.10.3 the ledger and profile tables were keyed by ID alone and no table recorded a bank. Each table
// is now migrated in one transaction: it gains tenant_id (and, for the keyed tables, a (tenant_id, ID)
// primary key), and every row it already held is marked legacyBank. A crash leaves each table either wholly
// old or wholly new, and the next start finds that from the schema itself.
//
// Legacy rows belong to an unknown bank, so no edge reads them. Giving them to a bank is a one-way door: it
// needs the operator's decision (EDGE_LEGACY_ROWS), is refused where the deployment serves several banks
// (where the rows can't be attributed), and is recorded in edge_migration_log.

import (
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"gorm.io/gorm"
)

// legacyBank marks rows written before 2.10.3, whose bank is unknown. No edge's bank can take this value.
const legacyBank = "__legacy__"

// Decisions for legacy rows (EDGE_LEGACY_ROWS).
const (
	legacyAdopt    = "adopt"     // the operator states this database held only this bank's edge data
	legacySetAside = "set-aside" // keep them unread: the edge's own baselines restart for this bank
)

// migrationLock serialises migrations of replicas starting together (PostgreSQL advisory lock key).
const migrationLock = 7210203

// EdgeMigrationLog records each decision about legacy rows: who decided what, and how many rows it moved.
type EdgeMigrationLog struct {
	ID        uint      `gorm:"primaryKey"`
	Name      string    `gorm:"size:64;index"`
	Bank      string    `gorm:"size:64"`
	Decision  string    `gorm:"size:32"`
	Rows      int64     ``
	CreatedAt time.Time ``
}

func (EdgeMigrationLog) TableName() string { return "edge_migration_log" }

type edgeTable struct {
	table string
	key   string // the ID in the primary key; "" when the primary key is a surrogate id
	model interface{}
}

func edgeTables() []edgeTable {
	return []edgeTable{
		{"transactions", "transaction_id", &Transaction{}},
		{"account_profiles", "account_id", &AccountProfile{}},
		{"merchant_profiles", "merchant_id", &MerchantProfile{}},
		{"risk_assessments", "", &RiskAssessment{}},
		{"edge_outbox", "", &EdgeOutbox{}},
		{"edge_rescore", "", &EdgeRescore{}},
	}
}

func edgeModels() []interface{} {
	models := []interface{}{&EdgeMigrationLog{}}
	for _, t := range edgeTables() {
		models = append(models, t.model)
	}
	return models
}

// migrateEdgeTables brings the edge's tables up to date. bank is this edge's EDGE_TENANT_ID ("" for none);
// decision is EDGE_LEGACY_ROWS. It returns an error, and the edge must not start, when legacy rows need a
// decision it hasn't been given or can't safely take.
func migrateEdgeTables(db *gorm.DB, bank, decision string) error {
	if bank == legacyBank {
		return fmt.Errorf("EDGE_TENANT_ID can't be %q", legacyBank)
	}
	return withMigrationLock(db, func(conn *gorm.DB) error {
		for _, t := range edgeTables() {
			if err := migrateTable(conn, t); err != nil {
				return fmt.Errorf("%s: %w", t.table, err)
			}
		}
		if err := conn.AutoMigrate(edgeModels()...); err != nil {
			return err
		}
		return settleLegacyRows(conn, bank, decision)
	})
}

// withMigrationLock runs fn on one connection holding a PostgreSQL advisory lock, so replicas migrate one
// after another (the later ones find the work done). SQLite serialises writers itself.
func withMigrationLock(db *gorm.DB, fn func(*gorm.DB) error) error {
	if db.Dialector.Name() != "postgres" {
		return fn(db)
	}
	return db.Connection(func(conn *gorm.DB) error {
		if err := conn.Exec(`SELECT pg_advisory_lock(?)`, migrationLock).Error; err != nil {
			return err
		}
		defer conn.Exec(`SELECT pg_advisory_unlock(?)`, migrationLock)
		return fn(conn)
	})
}

// migrateTable migrates one table from before 2.10.3, in one transaction. A table that doesn't exist yet
// (AutoMigrate creates it) or is already migrated is left alone; any other shape is an error.
func migrateTable(db *gorm.DB, t edgeTable) error {
	if !db.Migrator().HasTable(t.table) {
		return nil
	}
	state, err := tableState(db, t)
	if err != nil || state == "migrated" {
		return err
	}
	log.Printf("%s: recording the bank of each row (existing rows are marked %s)", t.table, legacyBank)
	return db.Transaction(func(tx *gorm.DB) error {
		if tx.Dialector.Name() == "postgres" {
			stmts := []string{
				`ALTER TABLE ` + quoteIdent(t.table) + ` ADD COLUMN tenant_id varchar(64) NOT NULL DEFAULT '` + legacyBank + `'`,
				`ALTER TABLE ` + quoteIdent(t.table) + ` ALTER COLUMN tenant_id DROP DEFAULT`,
			}
			if t.key != "" {
				var name string
				if err := tx.Raw(`SELECT conname FROM pg_constraint WHERE conrelid = ?::regclass AND contype = 'p'`,
					t.table).Row().Scan(&name); err != nil {
					return err
				}
				stmts = append(stmts, `ALTER TABLE `+quoteIdent(t.table)+` DROP CONSTRAINT `+quoteIdent(name)+
					`, ADD PRIMARY KEY (tenant_id, `+quoteIdent(t.key)+`)`)
			}
			for _, stmt := range stmts {
				if err := tx.Exec(stmt).Error; err != nil {
					return err
				}
			}
			return nil
		}
		return rebuildSQLiteTable(tx, t)
	})
}

// tableState is "legacy" (no bank yet) or "migrated", and an error for a shape this code doesn't know:
// a migration must not guess.
func tableState(db *gorm.DB, t edgeTable) (string, error) {
	cols, err := columnNames(db, t.table)
	if err != nil {
		return "", err
	}
	hasBank := contains(cols, "tenant_id")
	if t.key == "" {
		if hasBank {
			return "migrated", nil
		}
		return "legacy", nil
	}
	pk, err := primaryKeyColumns(db, t.table)
	if err != nil {
		return "", err
	}
	switch {
	case !hasBank && len(pk) == 1 && pk[0] == t.key:
		return "legacy", nil
	case hasBank && len(pk) == 2 && pk[0] == "tenant_id" && pk[1] == t.key:
		return "migrated", nil
	}
	return "", fmt.Errorf("unexpected schema: primary key %v (tenant_id column: %v); expected [%s] or [tenant_id %s]",
		pk, hasBank, t.key, t.key)
}

// rebuildSQLiteTable rebuilds a table (SQLite can't change a primary key or add a NOT NULL column well):
// the new table has the model's columns plus every column the old one had, all rows are copied and marked
// legacyBank, and indexes the model doesn't create are restored from their original SQL.
func rebuildSQLiteTable(tx *gorm.DB, t edgeTable) error {
	type column struct {
		Name    string
		Type    string
		Default *string `gorm:"column:dflt_value"`
	}
	var old []column
	if err := tx.Raw(`SELECT name, type, dflt_value FROM pragma_table_info(?)`, t.table).Scan(&old).Error; err != nil {
		return err
	}
	type index struct {
		Name string
		SQL  string `gorm:"column:sql"`
	}
	var indexes []index
	if err := tx.Raw(`SELECT name, sql FROM sqlite_master WHERE type = 'index' AND tbl_name = ? AND sql IS NOT NULL`,
		t.table).Scan(&indexes).Error; err != nil {
		return err
	}
	for _, idx := range indexes {
		if err := tx.Exec(`DROP INDEX ` + quoteIdent(idx.Name)).Error; err != nil {
			return err
		}
	}
	previous := t.table + "_before_bank"
	if err := tx.Exec(`ALTER TABLE ` + quoteIdent(t.table) + ` RENAME TO ` + quoteIdent(previous)).Error; err != nil {
		return err
	}
	if err := tx.Migrator().CreateTable(t.model); err != nil {
		return err
	}
	current, err := columnNames(tx, t.table)
	if err != nil {
		return err
	}
	var copied []string
	for _, c := range old {
		if c.Name == "tenant_id" {
			continue
		}
		if !contains(current, c.Name) { // a column the model no longer has: keep it and its data
			stmt := `ALTER TABLE ` + quoteIdent(t.table) + ` ADD COLUMN ` + quoteIdent(c.Name) + ` ` + c.Type
			if c.Default != nil {
				stmt += ` DEFAULT ` + *c.Default
			}
			if err := tx.Exec(stmt).Error; err != nil {
				return err
			}
		}
		copied = append(copied, quoteIdent(c.Name))
	}
	list := strings.Join(copied, ", ")
	if err := tx.Exec(`INSERT INTO ` + quoteIdent(t.table) + ` (` + list + `, tenant_id) SELECT ` + list + `, '` +
		legacyBank + `' FROM ` + quoteIdent(previous)).Error; err != nil {
		return err
	}
	if err := tx.Exec(`DROP TABLE ` + quoteIdent(previous)).Error; err != nil {
		return err
	}
	for _, idx := range indexes {
		var exists int64
		if err := tx.Raw(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, idx.Name).
			Row().Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			if err := tx.Exec(idx.SQL).Error; err != nil {
				return fmt.Errorf("restoring index %s: %w", idx.Name, err)
			}
		}
	}
	return nil
}

// legacyRowCounts counts, per table, the rows written before 2.10.3.
func legacyRowCounts(db *gorm.DB) (map[string]int64, int64, error) {
	counts := map[string]int64{}
	var total int64
	for _, t := range edgeTables() {
		var n int64
		if err := db.Table(t.table).Where("tenant_id = ?", legacyBank).Count(&n).Error; err != nil {
			return nil, 0, err
		}
		counts[t.table] = n
		total += n
	}
	return counts, total, nil
}

// settleLegacyRows applies the decision about rows written before 2.10.3.
func settleLegacyRows(db *gorm.DB, bank, decision string) error {
	decision = strings.TrimSpace(strings.ToLower(decision))
	counts, total, err := legacyRowCounts(db)
	if err != nil || total == 0 {
		return err
	}
	var setAside int64
	if err := db.Model(&EdgeMigrationLog{}).Where("name = ? AND decision = ?", "legacy_rows", legacySetAside).
		Count(&setAside).Error; err != nil {
		return err
	}
	if setAside > 0 && decision != legacyAdopt {
		return nil // set aside earlier; they stay unread
	}
	banks, err := deploymentBanks(db)
	if err != nil {
		return err
	}
	if decision == "" && bank == "" && len(banks) == 0 {
		decision = legacyAdopt // a single-bank deployment: every row was this deployment's, and has no bank
	}
	switch decision {
	case legacyAdopt:
		if len(banks) > 1 || (len(banks) == 1 && banks[0] != bank) {
			return fmt.Errorf("EDGE_LEGACY_ROWS=adopt refused: this deployment serves %v, so the %d row(s) written "+
				"before 2.10.3 can't be attributed to %q. Set EDGE_LEGACY_ROWS=set-aside (the edge's own baselines "+
				"restart; the core's are unaffected)", banks, total, bank)
		}
		return db.Transaction(func(tx *gorm.DB) error {
			var moved int64
			for _, t := range edgeTables() {
				res := tx.Table(t.table).Where("tenant_id = ?", legacyBank).Update("tenant_id", bank)
				if res.Error != nil {
					return fmt.Errorf("%s: %w", t.table, res.Error)
				}
				moved += res.RowsAffected
			}
			log.Printf("%d row(s) written before 2.10.3 now belong to bank %q", moved, bank)
			return tx.Create(&EdgeMigrationLog{Name: "legacy_rows", Bank: bank, Decision: legacyAdopt, Rows: moved}).Error
		})
	case legacySetAside:
		log.Printf("%d row(s) written before 2.10.3 set aside, unread (%v). Pending ones: %d rescore(s) and %d "+
			"alert(s) will not be sent", total, counts, pendingLegacy(db, "edge_rescore", "delivered_at"),
			pendingLegacy(db, "edge_outbox", "published_at"))
		return db.Create(&EdgeMigrationLog{Name: "legacy_rows", Bank: bank, Decision: legacySetAside, Rows: total}).Error
	}
	return fmt.Errorf("%d row(s) were written before 2.10.3 (%v) and their bank is unknown. Set EDGE_LEGACY_ROWS: "+
		"adopt (this database held only this bank's edge data; allowed only where the deployment serves one bank) "+
		"or set-aside (keep them unread; this edge's own baselines restart)", total, counts)
}

func pendingLegacy(db *gorm.DB, table, doneColumn string) int64 {
	var n int64
	db.Table(table).Where("tenant_id = ? AND "+doneColumn+" IS NULL", legacyBank).Count(&n)
	return n
}

// deploymentBanks are the banks the core's API keys belong to (none: a single-bank deployment, or an edge
// without the core's tables).
func deploymentBanks(db *gorm.DB) ([]string, error) {
	if !db.Migrator().HasTable("api_key") {
		return nil, nil
	}
	var banks []string
	err := db.Raw(`SELECT DISTINCT tenant_id FROM api_key WHERE tenant_id IS NOT NULL ORDER BY tenant_id`).Scan(&banks).Error
	return banks, err
}

func columnNames(db *gorm.DB, table string) ([]string, error) {
	var cols []string
	var err error
	if db.Dialector.Name() == "postgres" {
		err = db.Raw(`SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema()
			AND table_name = ?`, table).Scan(&cols).Error
	} else {
		err = db.Raw(`SELECT name FROM pragma_table_info(?)`, table).Scan(&cols).Error
	}
	if err == nil && len(cols) == 0 {
		err = errors.New("no columns found")
	}
	return cols, err
}

// primaryKeyColumns lists the primary key's columns in key order.
func primaryKeyColumns(db *gorm.DB, table string) ([]string, error) {
	var cols []string
	var err error
	if db.Dialector.Name() == "postgres" {
		err = db.Raw(`SELECT a.attname FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid
			AND a.attnum = ANY(i.indkey) WHERE i.indrelid = ?::regclass AND i.indisprimary
			ORDER BY array_position(i.indkey::int2[], a.attnum)`, table).Scan(&cols).Error
	} else {
		err = db.Raw(`SELECT name FROM pragma_table_info(?) WHERE pk > 0 ORDER BY pk`, table).Scan(&cols).Error
	}
	return cols, err
}

func quoteIdent(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
