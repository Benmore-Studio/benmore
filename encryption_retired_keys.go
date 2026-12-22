//go:build !cli

package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"strings"
	"sync"

	"golang.org/x/crypto/hkdf"
)

// Keys an app's data was under before a rotation.
//
// A rotation re-seals everything the framework knows about. Two kinds of value
// stay under the old key: the encrypted values inside the audit log, whose
// entries are never rewritten, and what the app's own SQL sealed with
// benmore_encrypt in a column encrypted.yaml does not name. Without the old key
// they would be lost, so the rotation keeps it, sealed under the new one.
//
// A retired key only opens values. It never seals one, and it never opens a
// value bound to a table and column: those all moved, so one that did not is a
// restored or planted row, not old data.
const retiredKeysTable = `CREATE TABLE IF NOT EXISTS _benmore_retired_keys (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	mark TEXT NOT NULL UNIQUE,
	sealed TEXT NOT NULL,
	retired_at DATETIME DEFAULT CURRENT_TIMESTAMP
)`

// retiredKeys maps dataKeyMark(current key) to the [][]byte it replaced,
// newest first. Filled by useRetiredKeys at start and by a rotation.
var retiredKeys sync.Map

// retiredKeyWrap derives what seals retired keys under key. It is not key
// itself: benmore_decrypt and every query that opens sealed values use that
// one, and would hand the old key to app SQL.
func retiredKeyWrap(key []byte) ([]byte, error) {
	out := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, key, nil, []byte("benmore retired data keys v1")), out); err != nil {
		return nil, fmt.Errorf("retired-key derivation: %w", err)
	}
	return out, nil
}

type retiredKeyRow struct {
	id           int64
	mark, sealed string
}

func retiredKeyRows(db mutationQuerier) ([]retiredKeyRow, error) {
	rows, err := db.Query(`SELECT id, mark, sealed FROM _benmore_retired_keys ORDER BY id DESC`)
	if isNoSuchTable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []retiredKeyRow
	for rows.Next() {
		var r retiredKeyRow
		if err := rows.Scan(&r.id, &r.mark, &r.sealed); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, r)
	}
	return out, finishRows(rows)
}

func (r retiredKeyRow) open(wrap []byte) ([]byte, error) {
	text, err := fieldDecryptCtx(wrap, r.mark, r.sealed)
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(text)
	if err == nil && len(key) != 32 {
		err = fmt.Errorf("retired key has %d bytes", len(key))
	}
	return key, err
}

// retireKeyTx keeps oldKey for reading, in the transaction that moves the data
// to newKey, and re-seals the keys kept earlier. It returns them newest first,
// for retiredKeys once the transaction commits.
func retireKeyTx(tx *sql.Tx, oldKey, newKey []byte) ([][]byte, error) {
	if _, err := tx.Exec(retiredKeysTable); err != nil {
		return nil, err
	}
	oldWrap, err := retiredKeyWrap(oldKey)
	if err != nil {
		return nil, err
	}
	newWrap, err := retiredKeyWrap(newKey)
	if err != nil {
		return nil, err
	}
	rows, err := retiredKeyRows(tx)
	if err != nil {
		return nil, err
	}
	seal := func(key []byte) (mark, sealed string, err error) {
		mark = dataKeyMark(key)
		sealed, err = fieldEncryptCtx(newWrap, "_benmore_retired_keys", mark, hex.EncodeToString(key))
		return mark, sealed, err
	}
	kept := [][]byte{oldKey}
	for _, r := range rows {
		key, err := r.open(oldWrap)
		if err != nil {
			// Its key was replaced by hand. The row stays: it may open again
			// when that key is put back.
			log.Printf("encryption-rotate: retired key %d does not open under the current key and is left as it is", r.id)
			continue
		}
		_, sealed, err := seal(key)
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`UPDATE _benmore_retired_keys SET sealed = ? WHERE id = ?`, sealed, r.id); err != nil {
			return nil, err
		}
		kept = append(kept, key)
	}
	mark, sealed, err := seal(oldKey)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(`INSERT INTO _benmore_retired_keys (mark, sealed) VALUES (?, ?) ON CONFLICT(mark) DO UPDATE SET sealed = excluded.sealed`, mark, sealed)
	return kept, err
}

// useRetiredKeys loads the keys kept in db for an app whose ENCRYPTION_KEY is
// source.
func useRetiredKeys(db mutationQuerier, source string) error {
	if source == "" {
		return nil
	}
	rows, err := retiredKeyRows(db)
	if err != nil {
		return fmt.Errorf("read the keys kept from earlier rotations: %w", err)
	}
	if len(rows) == 0 {
		return nil
	}
	current, err := cryptoDeriveAppKey(source)
	if err != nil {
		return err
	}
	wrap, err := retiredKeyWrap(current)
	if err != nil {
		return err
	}
	var kept [][]byte
	for _, r := range rows {
		key, err := r.open(wrap)
		if err != nil {
			log.Printf("encryption: a key kept from an earlier rotation does not open under this ENCRYPTION_KEY; values still sealed under it cannot be read")
			continue
		}
		kept = append(kept, key)
	}
	retiredKeys.Store(dataKeyMark(current), kept)
	return nil
}

// openSealedValue is fieldDecryptCtx for a value a query returned: one bound
// to no column that key does not open is tried under the keys key replaced.
func openSealedValue(key []byte, expectColumn, value string) (string, error) {
	plain, err := fieldDecryptCtx(key, expectColumn, value)
	if err == nil || len(key) == 0 || expectColumn != "" || !sealedWithoutColumn(value) {
		return plain, err
	}
	kept, ok := retiredKeys.Load(dataKeyMark(key))
	if !ok {
		return "", err
	}
	for _, old := range kept.([][]byte) {
		if plain, oldErr := fieldDecryptCtx(old, "", value); oldErr == nil {
			return plain, nil
		}
	}
	return "", err
}

// sealedWithoutColumn reports whether a sealed value names no table and
// column: v1, or v2 with an empty binding.
func sealedWithoutColumn(value string) bool {
	return strings.HasPrefix(value, encPrefix) || strings.HasPrefix(value, encPrefixV2+hex.EncodeToString(cryptoBuildAAD("", ""))+":")
}
