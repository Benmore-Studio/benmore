//go:build !cli

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
)

// canonicalAppMCPPath returns the path connector authority is recorded under.
// It refuses an app reached through a link or another spelling: authority is
// keyed by the path, so an alias could act for an app it does not name. The
// app's own directory may be missing, as in the middle of a restore.
func canonicalAppMCPPath(dir string) (string, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || filepath.Dir(dir) == dir {
		return "", errors.New("connector authority requires the original canonical app path")
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(dir))
	if err != nil {
		return "", errors.New("connector application parent directory is unavailable")
	}
	if parent != filepath.Dir(dir) {
		return "", errors.New("connector authority requires the original canonical app path")
	}
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return dir, nil
	}
	if err != nil {
		return "", errors.New("connector application directory cannot be inspected")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("connector authority requires the original canonical app path")
	}
	if !info.IsDir() {
		return "", errors.New("connector application path is not a directory")
	}
	return dir, nil
}

func canonicalConfiguredAppMCPAuthorityPath() (string, error) {
	configured := os.Getenv("BENMORE_MCP_AUTHORITY_DIR")
	if configured == "" || !filepath.IsAbs(configured) || filepath.Clean(configured) != configured {
		return "", errors.New("configured application authority root is unavailable")
	}
	resolved := realPathForContainment(configured)
	resolved, err := filepath.Abs(filepath.Clean(resolved))
	if err != nil || resolved != configured {
		return "", errors.New("configured application authority root is not canonical")
	}
	return resolved, nil
}

// rotationFileIdentity names the file behind info by device and inode, or ""
// where the system reports neither.
func rotationFileIdentity(info os.FileInfo) string {
	if info == nil || info.Sys() == nil {
		return ""
	}
	v := reflect.ValueOf(info.Sys())
	if v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	if !v.IsValid() || v.Kind() != reflect.Struct {
		return ""
	}
	dev, ino := v.FieldByName("Dev"), v.FieldByName("Ino")
	if !dev.IsValid() || !ino.IsValid() {
		return ""
	}
	return fmt.Sprintf("%T:%v:%v", info.Sys(), dev, ino)
}
