//go:build !cli

package main

import (
	"context"
	"database/sql"
	"log"
	"maps"
	"slices"
	"strings"
)

// encryptionKeySampleRows bounds the key check: the first rows of each table
// in storage order, never a scan for a sealed value.
const encryptionKeySampleRows = 20

// encryptionKeyMismatches names the encrypted columns (`table.column`) whose
// first sealed value, among the table's first rows, the app's key does not
// open: the app runs with a key other than the one its data was written
// under. A table it cannot read, or that holds no sealed value there, says
// nothing. No value or key leaves this function.
func encryptionKeyMismatches(ctx context.Context, db *sql.DB, config *EncryptedFieldConfig) []string {
	if db == nil || config == nil {
		return nil
	}
	key, err := cryptoKeyForQuerierChecked(db)
	if err != nil {
		return nil
	}
	var mismatched []string
	for _, table := range slices.Sorted(maps.Keys(config.Fields)) {
		mismatched = append(mismatched, tableKeyMismatches(ctx, db, table, config.Fields[table], key)...)
	}
	return mismatched
}

func tableKeyMismatches(ctx context.Context, db *sql.DB, table string, defs []EncryptedFieldDef, key []byte) []string {
	if len(defs) == 0 {
		return nil
	}
	columns := make([]string, len(defs))
	for i, def := range defs {
		// The cast drops the declared type: the driver would read sealed text
		// in a date column as a time.
		columns[i] = "CAST(" + quoteIdent(def.Column) + " AS TEXT)"
	}
	rows, err := db.QueryContext(ctx, "SELECT "+strings.Join(columns, ", ")+" FROM main."+quoteIdent(table)+" LIMIT ?", encryptionKeySampleRows)
	if err != nil {
		return nil
	}
	defer rows.Close()
	tried := make([]bool, len(defs))
	var mismatched []string
	for rows.Next() {
		values, targets := make([]sql.NullString, len(defs)), make([]any, len(defs))
		for i := range values {
			targets[i] = &values[i]
		}
		if rows.Scan(targets...) != nil {
			return mismatched
		}
		for i, value := range values {
			if tried[i] || !value.Valid || !cryptoIsEncrypted(value.String) {
				continue
			}
			tried[i] = true
			if _, err := openSealedValue(key, "", value.String); err != nil {
				mismatched = append(mismatched, table+"."+defs[i].Column)
			}
		}
	}
	return mismatched
}

// logEncryptionKeyMismatch reports a key the stored data was not written
// under when the app starts. The app still serves: the values read as
// unavailable, and the key can be put back.
func logEncryptionKeyMismatch(db *sql.DB, config *EncryptedFieldConfig) {
	for _, column := range encryptionKeyMismatches(context.Background(), db, config) {
		log.Printf("ENCRYPTION KEY MISMATCH: %s holds values the app's ENCRYPTION_KEY does not open. Set the key they were written under before new values are saved under this one. See api(at:\"encryption.key_mismatch\").", column)
	}
}
