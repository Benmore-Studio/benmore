//go:build !cli

package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
)

// appEncryptionRotationOpen opens a stored value of table.column. The second
// result says whether it was sealed; a value sealed for another column, or
// under another key, is an error.
func appEncryptionRotationOpen(value any, key []byte, table, column string) (string, bool, error) {
	stored, ok := value.(string)
	if !ok {
		if b, yes := value.([]byte); yes {
			stored, ok = string(b), true
		}
	}
	if !ok || !strings.HasPrefix(stored, "enc:") {
		return "", false, nil
	}
	if !strings.HasPrefix(stored, encPrefix) && !strings.HasPrefix(stored, encPrefixV2) {
		return "", false, errors.New("encrypted value has an unknown version")
	}
	if strings.HasPrefix(stored, encPrefixV2) {
		body := strings.TrimPrefix(stored, encPrefixV2)
		sep := strings.IndexByte(body, ':')
		if sep < 0 {
			return "", false, errors.New("malformed encrypted value")
		}
		aad, err := hex.DecodeString(body[:sep])
		if err != nil {
			return "", false, errors.New("malformed encrypted value")
		}
		gotTable, gotColumn, ok := cryptoParseAAD(aad)
		if !ok || gotTable != table || gotColumn != column {
			return "", false, errors.New("encrypted value has unexpected authenticated context")
		}
	}
	plain, err := fieldDecryptCtx(key, column, stored)
	if err != nil {
		return "", false, errors.New("encrypted value could not be authenticated")
	}
	return plain, true, nil
}

func appEncryptionRotationScalar(value any) (string, bool) {
	switch value.(type) {
	case string, []byte, int64, int, int32, float64, float32, bool:
		return stringifyForCrypto(value), true
	default:
		return "", false
	}
}

func appEncryptionRotationTablePresent(ctx context.Context, tx *sql.Tx, name string) (bool, error) {
	var count int
	err := tx.QueryRowContext(ctx, "SELECT count(*) FROM main.sqlite_schema WHERE type IN ('table','view') AND name=? COLLATE NOCASE", name).Scan(&count)
	if err != nil {
		return false, err
	}
	return count == 1, nil
}

func appEncryptionRotationValidateTOTPTable(ctx context.Context, tx *sql.Tx) error {
	var objectType string
	err := tx.QueryRowContext(ctx, "SELECT type FROM main.sqlite_schema WHERE name=? COLLATE NOCASE", totpSecretTable).Scan(&objectType)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil || objectType != "table" {
		return errors.New("incompatible TOTP storage object")
	}
	var tableKind string
	var withoutRowID int
	if err := tx.QueryRowContext(ctx, "SELECT type, wr FROM pragma_table_list WHERE schema='main' AND name=? COLLATE NOCASE", totpSecretTable).Scan(&tableKind, &withoutRowID); err != nil {
		return err
	}
	if tableKind != "table" || withoutRowID != 0 {
		return errors.New("unsupported TOTP row identity")
	}
	rows, err := tx.QueryContext(ctx, "PRAGMA main.table_xinfo("+quoteIdent(totpSecretTable)+")")
	if err != nil {
		return err
	}
	idFound, secretFound, invalidGenerated := false, false, false
	pkCount := 0
	for rows.Next() {
		var cid, notNull, pk, hidden int
		var name, declared string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &declared, &notNull, &defaultValue, &pk, &hidden); err != nil {
			rows.Close()
			return err
		}
		if pk > 0 {
			pkCount++
		}
		if hidden != 0 {
			invalidGenerated = true
		}
		switch sqliteIdentifierFold(name) {
		case "id":
			idFound = strings.Contains(strings.ToUpper(declared), "INT") && pk > 0
		case "totp_secret":
			secretFound = strings.EqualFold(strings.TrimSpace(declared), "TEXT")
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !idFound || pkCount != 1 || !secretFound || invalidGenerated {
		return errors.New("incompatible TOTP storage schema")
	}
	return nil
}

func appEncryptionRotationTOTPPlain(stored string, oldKey []byte) (string, bool, bool, error) {
	pending := strings.HasPrefix(stored, totpPendingPrefix)
	value := strings.TrimPrefix(stored, totpPendingPrefix)
	plain, sealed, err := appEncryptionRotationOpen(value, oldKey, totpSecretTable, totpSecretColumn)
	if err != nil {
		return "", pending, false, err
	}
	return plain, pending, sealed, nil
}
