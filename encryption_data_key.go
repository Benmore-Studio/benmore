//go:build !cli

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
)

// A key rotation changes two things that cannot commit together: the data, in
// one transaction, and the key the next start loads, in env.yaml (and, on the
// platform, in the instance's environment). Its order makes every point in
// between recoverable:
//
//  1. env.yaml gets the new key as ENCRYPTION_KEY_NEXT. Failing here refuses
//     the rotation with nothing changed.
//  2. The transaction re-seals the data and records which key it is under
//     (a mark no key can be read from).
//  3. env.yaml gets the new key as ENCRYPTION_KEY, and the entry of step 1 goes.
//
// A start compares the mark with the keys it can find (adoptDataKey), so a
// process that died between 2 and 3 comes back on the key its data is under.
// An entry left by a rotation that never committed matches no mark: it is
// ignored, and the next rotation replaces it.
const nextEncryptionKeyEntry = "ENCRYPTION_KEY_NEXT"

const dataKeyTable = `CREATE TABLE IF NOT EXISTS _benmore_data_key (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	mark TEXT NOT NULL
)`

func dataKeyMark(key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("benmore data key mark v1"))
	return hex.EncodeToString(mac.Sum(nil))
}

// recordDataKeyTx notes, with the change that re-seals the data, the key it is
// under from then on.
func recordDataKeyTx(tx *sql.Tx, key []byte) error {
	if _, err := tx.Exec(dataKeyTable); err != nil {
		return err
	}
	_, err := tx.Exec(`INSERT INTO _benmore_data_key (id, mark) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET mark = excluded.mark`, dataKeyMark(key))
	return err
}

// adoptDataKey makes env's ENCRYPTION_KEY the one the data is under when a
// rotation was cut short: env.yaml then holds that key, while env still has
// the one it replaced. With no recorded rotation, or no key that matches it
// (a restored older backup), env stays as it is.
func adoptDataKey(dir string, db mutationQuerier, env map[string]string, save bool) error {
	var mark string
	err := db.QueryRow(`SELECT mark FROM _benmore_data_key WHERE id = 1`).Scan(&mark)
	if isNoSuchTable(err) || errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read which key the data is under: %w", err)
	}
	matches := func(source string) bool {
		if source == "" {
			return false
		}
		key, err := cryptoDeriveAppKey(source)
		return err == nil && hmac.Equal([]byte(dataKeyMark(key)), []byte(mark))
	}
	if matches(env["ENCRYPTION_KEY"]) {
		return nil
	}
	data, err := readOptionalConfig(dir, "env.yaml")
	if err != nil {
		return err
	}
	file, err := parseAppEnvYAML(data)
	if err != nil {
		return err
	}
	for _, entry := range []string{"ENCRYPTION_KEY", nextEncryptionKeyEntry} {
		source := file[entry]
		if !matches(source) {
			continue
		}
		env["ENCRYPTION_KEY"] = source
		log.Printf("encryption: a key rotation was cut short; using the new key the data is under (%s in env.yaml)", entry)
		if save && entry == nextEncryptionKeyEntry {
			if err := saveRotatedEnvYamlKey(dir, source); err != nil {
				log.Printf("encryption: could not make that key env.yaml's ENCRYPTION_KEY; the next start finds it the same way: %v", err)
			}
		}
		return nil
	}
	log.Printf("encryption: the data was last rotated to a key that is neither the app's ENCRYPTION_KEY nor in env.yaml; values sealed under that key cannot be read")
	return nil
}

// stageNextEnvYamlKey is step 1 of a rotation.
func stageNextEnvYamlKey(dir, source string) error {
	return updateEnvYaml(dir, map[string]string{nextEncryptionKeyEntry: source}, func(lines []string) []string {
		lines = withoutEnvYamlEntry(lines, nextEncryptionKeyEntry)
		return append(lines, nextEncryptionKeyEntry+": "+strconv.Quote(source))
	})
}

// saveRotatedEnvYamlKey is step 3, in one replacement of the file.
func saveRotatedEnvYamlKey(dir, source string) error {
	return updateEnvYaml(dir, map[string]string{"ENCRYPTION_KEY": source, nextEncryptionKeyEntry: ""}, func(lines []string) []string {
		return withEnvYamlEntry(withoutEnvYamlEntry(lines, nextEncryptionKeyEntry), "ENCRYPTION_KEY", source)
	})
}

func withoutEnvYamlEntry(lines []string, key string) []string {
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if !strings.HasPrefix(strings.TrimSpace(line), key+":") {
			kept = append(kept, line)
		}
	}
	return kept
}
