package main

// Migration of the edge's own tables to per-bank rows (2.10.3).
//
// Before 2.10.3 the ledger and profile tables were keyed by ID alone and no table recorded a bank. Now every
// row carries tenant_id (the edge's EDGE_TENANT_ID, "" for a single bank) and the keyed tables have
// (tenant_id, ID) primary keys. Rows written before, and rows that 2.10.2 edges still write during a rollout,
// carry legacyBank: their bank is unknown, so no edge reads them.
//
// The migration is one transaction under a transaction-scoped lock (safe through PgBouncer), and it checks
// that it has the decision it needs about existing rows before it changes anything. In production it runs as
// its own step (`sentinel-go migrate`, a Job over a direct database connection, like the core's alembic job),
// never at edge start-up, where a long rebuild would meet the liveness probe; the edge only verifies the
// schema and re-applies the recorded decision to rows written since. Giving rows to a bank is a one-way door:
// it needs the operator's decision (EDGE_LEGACY_ROWS), is refused where the deployment serves several banks,
// and is recorded in edge_migration_log. A set-aside is final.

import (
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"gorm.io/gorm"
)

// legacyBank marks rows whose bank is unknown (written before 2.10.3). No edge's bank can take this value.
// The column has no default: rows written after the migration must name their bank.
const legacyBank = "__legacy__"

// Decisions for legacy rows (EDGE_LEGACY_ROWS).
const (
	legacyAdopt    = "adopt"     // the operator states this database held only this bank's edge data
	legacySetAside = "set-aside" // keep them unread, for good: this edge's own baselines restart
	legacyNone     = ""          // nothing to do
)

// migrationLock serialises migrations (PostgreSQL transaction-level advisory lock key).
const migrationLock = 7210203

// pgTable names a table of the current schema for catalog lookups (the same schema GORM's HasTable uses).
const pgTable = `(quote_ident(current_schema()) || '.' || quote_ident(?))::regclass`

// EdgeMigrationLog records the decision about legacy rows: which bank decided what, and when.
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
	key   string // the ID in the primary key; "" for tables keyed by a surrogate id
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

func normaliseDecision(decision string) (string, error) {
	switch d := strings.TrimSpace(strings.ToLower(decision)); d {
	case "", legacyAdopt, legacySetAside:
		return d, nil
	}
	return "", fmt.Errorf("EDGE_LEGACY_ROWS must be %q or %q, not %q", legacyAdopt, legacySetAside, decision)
}

// migrateEdgeTables creates or migrates the edge's tables and settles legacy rows, in one transaction.
// bank is this edge's EDGE_TENANT_ID ("" for none); decision is EDGE_LEGACY_ROWS. Nothing changes when it
// returns an error.
func migrateEdgeTables(db *gorm.DB, bank, decision string) error {
	decision, err := normaliseDecision(decision)
	if err != nil {
		return err
	}
	if bank == legacyBank {
		return fmt.Errorf("EDGE_TENANT_ID can't be %q", legacyBank)
	}
	// Nothing to do (the usual case on every upgrade after 2.10.3): don't take the edge's tables from running
	// payments at all.
	if current, err := schemaCurrent(db, decision); err == nil && current {
		log.Print("Edge tables are already migrated; nothing to do")
		return nil
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := lockMigration(tx); err != nil {
			return err
		}
		// 1. Read every table's state before changing anything.
		var pending []edgeTable
		var pendingRows int64
		for _, t := range edgeTables() {
			if !tx.Migrator().HasTable(t.table) {
				continue
			}
			state, err := tableState(tx, t)
			if err != nil {
				return fmt.Errorf("%s: %w", t.table, err)
			}
			if state == "legacy" {
				var n int64
				if err := tx.Table(t.table).Count(&n).Error; err != nil {
					return err
				}
				pending, pendingRows = append(pending, t), pendingRows+n
			}
		}
		legacyRows, err := countLegacyRows(tx)
		if err != nil {
			return err
		}
		// 2. Decide what happens to rows of unknown bank, and refuse before any change if it can't be decided.
		effective := legacyNone
		if pendingRows+legacyRows > 0 {
			if effective, err = chooseDecision(tx, bank, decision); err != nil {
				return err
			}
		}
		// 3. Schema.
		for _, t := range pending {
			log.Printf("%s: recording the bank of each row (existing rows are marked %s)", t.table, legacyBank)
			if err := migrateTable(tx, t); err != nil {
				return fmt.Errorf("%s: %w", t.table, err)
			}
		}
		if err := tx.AutoMigrate(edgeModels()...); err != nil {
			return err
		}
		// 4. Rows.
		return applyDecision(tx, bank, effective)
	})
}

// prepareEdgeTables is the production start-up path: it only checks that the schema is migrated (sentinel-go
// migrate) and changes nothing, so starting replicas never lock the edge's tables. Rows of unknown bank left
// undecided are reported, not a reason to stop serving: they simply stay unread.
func prepareEdgeTables(db *gorm.DB, bank string) error {
	for _, t := range edgeTables() {
		if !db.Migrator().HasTable(t.table) {
			return fmt.Errorf("%s does not exist", t.table)
		}
		state, err := tableState(db, t)
		if err != nil {
			return fmt.Errorf("%s: %w", t.table, err)
		}
		if state != "migrated" {
			return fmt.Errorf("%s is not migrated", t.table)
		}
		notNull, err := tenantColumnNotNull(db, t.table)
		if err != nil || !notNull {
			return fmt.Errorf("%s.tenant_id must be NOT NULL; rerun sentinel-go migrate (check: %v)", t.table, err)
		}
	}
	if err := ensureEdgeIndexes(db); err != nil {
		return err
	}
	legacyRows, err := countLegacyRows(db)
	if err != nil {
		return err
	}
	if legacyRows > 0 {
		if recorded, _, err := recordedDecision(db); err == nil && recorded == "" {
			log.Printf("Warning: %d row(s) of unknown bank stay unread until sentinel-go migrate runs with "+
				"EDGE_LEGACY_ROWS", legacyRows)
		}
	}
	return nil
}

// schemaCurrent: every edge table and the decision log exist, are migrated and have every column of their
// model, and no row of unknown bank waits for a decision this run could make. Read without locks; a run that
// finds work re-reads everything under them.
func schemaCurrent(db *gorm.DB, decision string) (bool, error) {
	if !db.Migrator().HasTable(&EdgeMigrationLog{}) {
		return false, nil
	}
	for _, t := range edgeTables() {
		if !db.Migrator().HasTable(t.table) {
			return false, nil
		}
		if state, err := tableState(db, t); err != nil || state != "migrated" {
			return false, err
		}
		notNull, err := tenantColumnNotNull(db, t.table)
		if err != nil {
			return false, err
		}
		if !notNull {
			return false, nil // run AutoMigrate under the migration transaction to enforce the tenant boundary
		}
		stmt := &gorm.Statement{DB: db}
		if err := stmt.Parse(t.model); err != nil {
			return false, err
		}
		for _, field := range stmt.Schema.Fields {
			if field.DBName != "" && !db.Migrator().HasColumn(t.model, field.DBName) {
				return false, nil
			}
		}
	}
	if err := ensureEdgeIndexes(db); err != nil {
		return false, nil
	}
	legacy, err := countLegacyRows(db)
	if err != nil || legacy == 0 {
		return err == nil, err
	}
	recorded, _, err := recordedDecision(db)
	return err == nil && recorded != "" && decision == "", err
}

// lockMigration serialises migrations (a transaction-scoped advisory lock, safe through PgBouncer) and takes
// every existing edge table before changing any, so the migration never holds one table while waiting for
// another that a payment holds (payments take transactions first, as this list does). It gives up after EDGE_MIGRATION_LOCK_TIMEOUT (default 30s) rather than
// queue an exclusive lock that stalls every payment behind a slow transaction.
func lockMigration(tx *gorm.DB) error {
	if tx.Dialector.Name() != "postgres" {
		return nil // SQLite: the transaction's write lock serialises writers
	}
	// Another migration first (no timeout: it waits its turn), then the tables (with one)
	if err := tx.Exec(`SELECT pg_advisory_xact_lock(?)`, migrationLock).Error; err != nil {
		return err
	}
	timeout := strings.TrimSpace(os.Getenv("EDGE_MIGRATION_LOCK_TIMEOUT"))
	if timeout == "" {
		timeout = "30s"
	}
	if err := tx.Exec(`SELECT set_config('lock_timeout', ?, true)`, timeout).Error; err != nil {
		return fmt.Errorf("EDGE_MIGRATION_LOCK_TIMEOUT %q: %w", timeout, err)
	}
	var tables []string
	for _, t := range edgeTables() {
		if tx.Migrator().HasTable(t.table) {
			tables = append(tables, quoteIdent(t.table))
		}
	}
	if len(tables) == 0 {
		return nil
	}
	if err := tx.Exec(`LOCK TABLE ` + strings.Join(tables, ", ") + ` IN ACCESS EXCLUSIVE MODE`).Error; err != nil {
		return fmt.Errorf("could not lock the edge's tables (is an edge still running? stop it first): %w", err)
	}
	return nil
}

// chooseDecision returns what to do with rows of unknown bank: adopt them into bank, set them aside, or
// nothing; or an error when that needs a decision the operator hasn't made or can't safely make.
func chooseDecision(tx *gorm.DB, bank, decision string) (string, error) {
	recorded, recordedBank, err := recordedDecision(tx)
	if err != nil {
		return "", err
	}
	several, keyBanks, err := deploymentBanks(tx)
	if err != nil {
		return "", err
	}
	onlyThisBank := !several && (len(keyBanks) == 0 || keyBanks[0] == bank)
	switch recorded {
	case legacySetAside:
		if decision == legacyAdopt {
			log.Printf("EDGE_LEGACY_ROWS=adopt ignored: rows of unknown bank were set aside (final)")
		}
		return legacyNone, nil
	case legacyAdopt:
		// A later run by the same single bank re-applies its adoption (to rows left by a conflict, say)
		if recordedBank == bank && onlyThisBank {
			return legacyAdopt, nil
		}
		return legacyNone, nil
	}
	if bank == "" && (several || len(keyBanks) > 0) {
		return "", fmt.Errorf("EDGE_TENANT_ID must be set: this deployment serves banks (%v)", keyBanks)
	}
	switch decision {
	case legacyAdopt:
		if !onlyThisBank {
			return "", fmt.Errorf("EDGE_LEGACY_ROWS=adopt refused: cannot establish that legacy rows belong exclusively to %q "+
				"(registered banks: %v). Use EDGE_LEGACY_ROWS=set-aside", bank, keyBanks)
		}
		return legacyAdopt, nil
	case legacySetAside:
		return legacySetAside, nil
	}
	if bank == "" {
		return legacyAdopt, nil // a single-bank deployment: every row was this deployment's, and has no bank
	}
	return "", fmt.Errorf("rows were written before 2.10.3 and their bank is unknown. Set EDGE_LEGACY_ROWS: " +
		"adopt (this database held only this bank's edge data; allowed only where the deployment serves one " +
		"bank) or set-aside (keep them unread, for good; this edge's own baselines restart)")
}

func applyDecision(tx *gorm.DB, bank, effective string) error {
	recorded, _, err := recordedDecision(tx)
	if err != nil {
		return err
	}
	switch effective {
	case legacyAdopt:
		var moved int64
		for _, t := range edgeTables() {
			q := tx.Table(t.table).Where("tenant_id = ?", legacyBank)
			if t.key != "" {
				// A row the bank already has under the same key stays where it is (logged below), never fails
				// the migration or overwrites the bank's own row.
				k := quoteIdent(t.key)
				q = q.Where(`NOT EXISTS (SELECT 1 FROM `+quoteIdent(t.table)+` own WHERE own.tenant_id = ? AND own.`+k+
					` = `+quoteIdent(t.table)+`.`+k+`)`, bank)
			}
			res := q.Update("tenant_id", bank)
			if res.Error != nil {
				return fmt.Errorf("%s: %w", t.table, res.Error)
			}
			moved += res.RowsAffected
		}
		if moved > 0 {
			log.Printf("%d row(s) of unknown bank now belong to bank %q", moved, bank)
		}
		if left, err := countLegacyRows(tx); err == nil && left > 0 {
			log.Printf("Warning: %d row(s) of unknown bank kept their marker: bank %q already has rows with the same keys", left, bank)
		}
		if recorded == "" {
			return tx.Create(&EdgeMigrationLog{Name: "legacy_rows", Bank: bank, Decision: legacyAdopt, Rows: moved}).Error
		}
	case legacySetAside:
		rows, err := countLegacyRows(tx)
		if err != nil {
			return err
		}
		log.Printf("%d row(s) of unknown bank set aside, unread for good; %d pending rescore(s) and %d alert(s) "+
			"among them will not be sent", rows, pendingLegacy(tx, "edge_rescore", "delivered_at"),
			pendingLegacy(tx, "edge_outbox", "published_at"))
		if recorded == "" {
			return tx.Create(&EdgeMigrationLog{Name: "legacy_rows", Bank: bank, Decision: legacySetAside, Rows: rows}).Error
		}
	}
	return nil
}

// recordedDecision is the first decision recorded about legacy rows ("" when none, or before the log exists).
func recordedDecision(tx *gorm.DB) (string, string, error) {
	if !tx.Migrator().HasTable(&EdgeMigrationLog{}) {
		return "", "", nil
	}
	var first []EdgeMigrationLog
	if err := tx.Where("name = ?", "legacy_rows").Order("id").Limit(1).Find(&first).Error; err != nil || len(first) == 0 {
		return "", "", err
	}
	return first[0].Decision, first[0].Bank, nil
}

// migrateTable migrates one table from before 2.10.3 (inside migrateEdgeTables' transaction).
func migrateTable(tx *gorm.DB, t edgeTable) error {
	if tx.Dialector.Name() != "postgres" {
		return rebuildSQLiteTable(tx, t)
	}
	// Existing rows get the legacy marker; new rows must name their bank (no default), so an edge from
	// before 2.10.3 still running against this schema fails its inserts rather than writing rows of no bank.
	stmts := []string{`ALTER TABLE ` + quoteIdent(t.table) + ` ADD COLUMN tenant_id varchar(64) NOT NULL DEFAULT '` +
		legacyBank + `'`, `ALTER TABLE ` + quoteIdent(t.table) + ` ALTER COLUMN tenant_id DROP DEFAULT`}
	if t.key != "" {
		var name string
		if err := tx.Raw(`SELECT conname FROM pg_constraint WHERE conrelid = `+pgTable+` AND contype = 'p'`,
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

// tableState is "legacy" (no bank yet) or "migrated", and an error for a shape this code doesn't know:
// a migration must not guess.
func tableState(db *gorm.DB, t edgeTable) (string, error) {
	cols, err := columnNames(db, t.table)
	if err != nil {
		return "", err
	}
	hasBank := contains(cols, "tenant_id")
	pk, err := primaryKeyColumns(db, t.table)
	if err != nil {
		return "", err
	}
	if t.key == "" {
		if len(pk) != 1 || pk[0] != "id" {
			return "", fmt.Errorf("unexpected schema: primary key %v; expected [id]", pk)
		}
		if hasBank {
			return "migrated", nil
		}
		return "legacy", nil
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
// legacyBank, and indexes the model doesn't create are restored from their SQL. A table with triggers, or
// with any table-level UNIQUE constraint, is refused. Development only: CHECK and foreign-key constraints, and
// NOT NULL or COLLATE on columns the model doesn't have, are not carried over.
func rebuildSQLiteTable(tx *gorm.DB, t edgeTable) error {
	var triggers, uniqueConstraints int64
	if err := tx.Raw(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ?`, t.table).
		Row().Scan(&triggers); err != nil {
		return err
	}
	// SQLite automatic indexes identify their origin: "pk" is an expected primary key, "u" is a
	// table-level UNIQUE constraint. Explicit indexes (origin "c") are saved and restored below.
	if err := tx.Raw(`SELECT COUNT(*) FROM pragma_index_list(?) WHERE origin = 'u'`, t.table).
		Row().Scan(&uniqueConstraints); err != nil {
		return err
	}
	if triggers > 0 || uniqueConstraints > 0 {
		return fmt.Errorf("has triggers or table-level UNIQUE constraints the migration cannot preserve safely; migrate it by hand")
	}
	type column struct {
		Name    string
		Type    string
		Default *string `gorm:"column:dflt_value"`
		NotNull int     `gorm:"column:notnull"`
		Hidden  int
	}
	var createSQL string
	if err := tx.Raw(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?`, t.table).Row().Scan(&createSQL); err != nil {
		return err
	}
	unsupported := regexp.MustCompile(`(?i)\b(CHECK\s*\(|COLLATE\b|FOREIGN\s+KEY\b|REFERENCES\b|GENERATED\s+ALWAYS\b)`)
	if unsupported.MatchString(createSQL) {
		return fmt.Errorf("contains CHECK, COLLATE, foreign-key or generated-column constraints the migration cannot preserve safely; migrate it by hand")
	}
	var old []column
	if err := tx.Raw(`SELECT name, type, dflt_value, "notnull", hidden FROM pragma_table_xinfo(?)`, t.table).Scan(&old).Error; err != nil {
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
	stmt := &gorm.Statement{DB: tx}
	if err := stmt.Parse(t.model); err != nil {
		return err
	}
	modelColumns := make(map[string]bool, len(stmt.Schema.Fields))
	for _, field := range stmt.Schema.Fields {
		if field.DBName != "" {
			modelColumns[field.DBName] = true
		}
	}
	for _, c := range old {
		if c.Hidden != 0 {
			return fmt.Errorf("column %s is generated or hidden and cannot be carried across the SQLite rebuild safely", c.Name)
		}
		if !modelColumns[c.Name] && c.NotNull == 1 {
			return fmt.Errorf("column %s is NOT NULL but is not in the model; the SQLite rebuild cannot preserve it safely", c.Name)
		}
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
				return fmt.Errorf("keeping column %s: %w", c.Name, err)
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


// tenantColumnNotNull verifies every edge row must carry a tenant marker. SQLite's composite-primary-key
// semantics historically permit NULL values unless the individual columns are explicitly NOT NULL.
func tenantColumnNotNull(db *gorm.DB, table string) (bool, error) {
	if db.Dialector.Name() == "postgres" {
		var nullable string
		err := db.Raw(`SELECT is_nullable FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? AND column_name = 'tenant_id'`, table).Row().Scan(&nullable)
		return nullable == "NO", err
	}
	var notNull int
	err := db.Raw(`SELECT "notnull" FROM pragma_table_info(?) WHERE name = 'tenant_id'`, table).Row().Scan(&notNull)
	return notNull == 1, err
}

// ensureEdgeIndexes checks the indexes needed by tenant-scoped read and queue paths. Migration reconciles
// missing indexes before serving; production startup refuses an unprepared schema.
func ensureEdgeIndexes(db *gorm.DB) error {
	for _, required := range []struct { model interface{}; name string }{
		{&RiskAssessment{}, "idx_risk_assessments_tenant_transaction"},
		{&EdgeOutbox{}, "idx_edge_outbox_pending"},
		{&EdgeRescore{}, "idx_edge_rescore_pending"},
	} {
		if !db.Migrator().HasIndex(required.model, required.name) {
			return fmt.Errorf("required edge index %s is missing; rerun sentinel-go migrate", required.name)
		}
	}
	return nil
}

// countLegacyRows counts rows of unknown bank in the tables that already record banks.
func countLegacyRows(tx *gorm.DB) (int64, error) {
	var total int64
	for _, t := range edgeTables() {
		if !tx.Migrator().HasTable(t.table) {
			continue
		}
		cols, err := columnNames(tx, t.table)
		if err != nil {
			return 0, err
		}
		if !contains(cols, "tenant_id") {
			continue
		}
		var n int64
		if err := tx.Table(t.table).Where("tenant_id = ?", legacyBank).Count(&n).Error; err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}

func pendingLegacy(tx *gorm.DB, table, doneColumn string) int64 {
	var n int64
	tx.Table(table).Where("tenant_id = ? AND "+doneColumn+" IS NULL", legacyBank).Count(&n)
	return n
}

// deploymentBanks reports whether the deployment serves several banks, and the banks its API keys belong to.
// The core's bank registry counts too, so a bank without keys isn't missed.
func deploymentBanks(tx *gorm.DB) (bool, []string, error) {
	var banks []string
	if tx.Migrator().HasTable("api_key") {
		if err := tx.Raw(`SELECT DISTINCT tenant_id FROM api_key WHERE tenant_id IS NOT NULL ORDER BY tenant_id`).
			Scan(&banks).Error; err != nil {
			return false, nil, err
		}
	}
	if tx.Migrator().HasTable("bank") {
		if tx.Migrator().HasColumn("bank", "bank_code") {
			var registered []string
			if err := tx.Raw(`SELECT DISTINCT bank_code FROM bank WHERE bank_code IS NOT NULL AND bank_code <> '' ORDER BY bank_code`).
				Scan(&registered).Error; err != nil {
				return false, nil, err
			}
			banks = append(banks, registered...)
		} else {
			var registered int64
			if err := tx.Raw(`SELECT COUNT(*) FROM bank`).Row().Scan(&registered); err != nil {
				return false, nil, err
			}
			if registered > 0 { banks = append(banks, "__registered_bank_without_code__") }
		}
	}
	seen := make(map[string]struct{}, len(banks))
	unique := make([]string, 0, len(banks))
	for _, bank := range banks {
		if _, ok := seen[bank]; ok { continue }
		seen[bank] = struct{}{}
		unique = append(unique, bank)
	}
	sort.Strings(unique)
	return len(unique) > 1, unique, nil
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
			AND a.attnum = ANY(i.indkey) WHERE i.indrelid = `+pgTable+` AND i.indisprimary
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
