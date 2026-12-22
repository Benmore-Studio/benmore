//go:build !cli

package main

import (
	"database/sql"
	"fmt"
	"log"
)

// storedSecretColumns hold a secret fieldEncryptForDB sealed for the framework
// itself. The envelope names no column, and the app has no encrypted.yaml
// entry for them, so key rotation moves them here.
var storedSecretColumns = []struct{ table, column string }{
	{"_benmore_webhooks", "secret"},
	{"_benmore_oauth_tokens", "access_token"},
	{"_benmore_oauth_tokens", "refresh_token"},
}

type storedSecret struct {
	id     int64
	sealed string
}

// sealedStoredSecrets returns the sealed values of one column. A database
// without the table has none.
func sealedStoredSecrets(q mutationQuerier, table, column string) ([]storedSecret, error) {
	rows, err := q.Query("SELECT id, " + quoteIdent(column) + " FROM main." + quoteIdent(table) + " WHERE " + quoteIdent(column) + " IS NOT NULL")
	if isNoSuchTable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storedSecret
	for rows.Next() {
		var s storedSecret
		if err := rows.Scan(&s.id, &s.sealed); err != nil {
			return nil, err
		}
		if cryptoIsEncrypted(s.sealed) {
			out = append(out, s)
		}
	}
	return out, rows.Err()
}

func countStoredSecrets(q mutationQuerier) (int, error) {
	n := 0
	for _, c := range storedSecretColumns {
		secrets, err := sealedStoredSecrets(q, c.table, c.column)
		if err != nil {
			return 0, fmt.Errorf("%s.%s: %w", c.table, c.column, err)
		}
		n += len(secrets)
	}
	return n, nil
}

// rotateStoredSecretsTx re-seals the stored secrets under newKey in the
// rotation's transaction. A value the current key cannot open is already lost
// to the app (its owner is told so where it is used), so it stays as it is and
// does not keep the key from being rotated.
func rotateStoredSecretsTx(tx *sql.Tx, oldKey, newKey []byte) (int, error) {
	moved := 0
	for _, c := range storedSecretColumns {
		secrets, err := sealedStoredSecrets(tx, c.table, c.column)
		if err != nil {
			return 0, fmt.Errorf("%s.%s: %w", c.table, c.column, err)
		}
		unreadable := 0
		for _, s := range secrets {
			plain, err := fieldDecryptCtx(oldKey, "", s.sealed)
			if err != nil {
				unreadable++
				continue
			}
			next, err := fieldEncryptWithKey(newKey, plain)
			if err != nil {
				return 0, fmt.Errorf("%s.%s id=%d: %w", c.table, c.column, s.id, err)
			}
			if _, err := tx.Exec("UPDATE main."+quoteIdent(c.table)+" SET "+quoteIdent(c.column)+" = ? WHERE id = ?", next, s.id); err != nil {
				return 0, fmt.Errorf("%s.%s id=%d: %w", c.table, c.column, s.id, err)
			}
			moved++
		}
		if unreadable > 0 {
			log.Printf("encryption-rotate: %d value(s) of %s.%s could not be opened with the current key and were left as they are", unreadable, c.table, c.column)
		}
	}
	return moved, nil
}
