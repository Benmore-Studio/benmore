package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

const sourceManifestVersion = 1

// SourceManifest is the deployable-code fingerprint for one app instance.
// It intentionally excludes secrets, data, uploads, git state, runtime state,
// logs, and generated bm.d.ts so it can travel between the hosted platform and
// a local workspace without leaking private data.
type SourceManifest struct {
	Version       int                  `json:"version"`
	App           string               `json:"app,omitempty"`
	Env           string               `json:"env,omitempty"`
	Subdomain     string               `json:"subdomain,omitempty"`
	GeneratedAt   string               `json:"generated_at"`
	ServerGitHead string               `json:"server_git_head,omitempty"`
	EnvKeys       []string             `json:"env_keys,omitempty"`
	Files         []SourceManifestFile `json:"files"`
	// Partial is set when the walk skipped one or more files it could not
	// read (permission/IO). A partial manifest under-reports the file set,
	// so pull pruning must NOT treat missing entries as deleted_remote.
	Partial bool `json:"partial,omitempty"`
	// PartialPaths names what the walk skipped (a directory ends in "/"), at
	// most maxPartialPaths of them.
	PartialPaths []string `json:"partial_paths,omitempty"`
	// PullDenied lists, outside Files, the source files the server holds
	// that `benmore pull` never writes (pullDeniedPath). The server keeps
	// them out of Files so a client never reports them as missing; a client
	// reads this list only to name them (they still count toward an MCP
	// review's execution digest).
	PullDenied []SourceManifestFile `json:"pull_denied,omitempty"`
	// FailedMigrations names, outside Files, the failed generated migrations
	// the instance keeps for inspection (isGeneratedFailedMigration). They are
	// runtime debris, not source: never pulled, never drift. sync-status lists
	// them so a migration that keeps failing is not invisible.
	FailedMigrations []string `json:"failed_migrations,omitempty"`
}

// maxPartialPaths bounds SourceManifest.PartialPaths.
const maxPartialPaths = 20

// markPartial records that the walk could not read path ("" for the root).
func (m *SourceManifest) markPartial(path string) {
	m.Partial = true
	if path != "" && len(m.PartialPaths) < maxPartialPaths {
		m.PartialPaths = append(m.PartialPaths, path)
	}
}

// generatedFailedMigrationSuffix ends the file the Prisma migration generator
// keeps when its migration fails (it renames NNNN_x.sql to NNNN_x.sql.failed).
// The user-migration runner's quarantine is a different file,
// NNNN_x.sql.failed.sql: that one is the author's own SQL, to be fixed and
// renamed back by hand, so it stays app source.
const generatedFailedMigrationSuffix = ".sql.failed"

// isGeneratedFailedMigration reports whether rel (a slash path from the app
// root) is a failed generated migration. The instance removes it once its
// schema migrates (removeResolvedFailedMigrations); until then the source
// manifest, the pull archive and the promote copy leave it out, so it is not
// reported as remote_only drift, pulled into a workspace or promoted.
func isGeneratedFailedMigration(rel string) bool {
	name, ok := strings.CutPrefix(filepath.ToSlash(rel), "migrations/")
	return ok && name != "" && !strings.Contains(name, "/") && strings.HasSuffix(name, generatedFailedMigrationSuffix)
}

type SourceManifestFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type SourceManifestOptions struct {
	App           string
	Env           string
	Subdomain     string
	ServerGitHead string
	EnvKeys       []string
	GeneratedAt   time.Time
}

func BuildSourceManifest(dir string, opts SourceManifestOptions) (SourceManifest, error) {
	if dir == "" {
		return SourceManifest{}, fmt.Errorf("manifest dir is required")
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return SourceManifest{}, err
	}
	when := opts.GeneratedAt
	if when.IsZero() {
		when = time.Now().UTC()
	}
	m := SourceManifest{
		Version:       sourceManifestVersion,
		App:           opts.App,
		Env:           opts.Env,
		Subdomain:     opts.Subdomain,
		GeneratedAt:   when.UTC().Format(time.RFC3339),
		ServerGitHead: opts.ServerGitHead,
		EnvKeys:       sortedStrings(opts.EnvKeys),
	}
	// A root that is missing, unreadable or not a directory has no files
	// (missing and unreadable also mark the manifest partial).
	rootInfo, err := os.Lstat(root)
	if err == nil && rootInfo.IsDir() {
		var top *treeDir
		if top, err = openTreeDir(root); err == nil {
			err = walkSourceManifest(top, root, "", &m)
			top.Close()
		}
	}
	if err != nil {
		if !isTolerableManifestWalkErr(err) {
			return SourceManifest{}, err
		}
		m.markPartial("")
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	sort.Strings(m.FailedMigrations)
	return m, nil
}

// walkSourceManifest adds the files below dir (rel is its slash path under
// the manifest root, "" or ending in "/"). Another process may rewrite the
// tree while it is read, so it is walked by directory handle and every file
// is the one lstat saw (treeDir): a file or a parent directory swapped for a
// symlink is never followed into another app.
func walkSourceManifest(dir *treeDir, absDir, rel string, m *SourceManifest) error {
	names, err := dir.names()
	if err != nil {
		return err
	}
	for _, name := range names {
		path := rel + name
		info, err := dir.lstat(name)
		if err != nil {
			if isTolerableManifestWalkErr(err) {
				m.markPartial(path)
				continue
			}
			return err
		}
		if sourceManifestExcluded(path, info.IsDir()) {
			continue
		}
		if info.IsDir() {
			sub, err := dir.openDir(name)
			if err == nil {
				err = walkSourceManifest(sub, filepath.Join(absDir, name), path+"/", m)
				sub.Close()
			}
			if err != nil {
				if isTolerableManifestWalkErr(err) {
					m.markPartial(path + "/")
					continue
				}
				return err
			}
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if isGeneratedFailedMigration(path) {
			m.FailedMigrations = append(m.FailedMigrations, path)
			continue
		}
		sourceManifestBeforeHash(filepath.Join(absDir, name))
		h, err := hashTreeFileSHA256(dir, name)
		if err != nil {
			if isTolerableManifestWalkErr(err) {
				m.markPartial(path)
				continue
			}
			return err
		}
		m.Files = append(m.Files, SourceManifestFile{Path: path, SHA256: h, Size: info.Size()})
	}
	return nil
}

func hashTreeFileSHA256(dir *treeDir, name string) (string, error) {
	f, _, err := dir.openRegular(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// sourceManifestBeforeHash runs just before a listed file is opened, so tests
// can simulate a file disappearing between the walk's lstat and the hash read
// (e.g. a deploy landing mid-request on a live app dir) without a real race.
var sourceManifestBeforeHash = func(path string) {}

// isTolerableManifestWalkErr reports whether an error encountered while
// walking/hashing a file should degrade the manifest to Partial=true rather
// than aborting the whole build. Permission errors (unreadable file/dir) and
// not-exist errors (file removed between being listed and being read - the
// common case during a live deploy) are both tolerated: the manifest just
// under-reports that one file. So is an entry that stopped being what the
// walk listed (replaced by a link, a directory, or rewritten again and again
// while it was read). Anything else (disk errors, etc.) is fatal.
func isTolerableManifestWalkErr(err error) bool {
	return errors.Is(err, fs.ErrPermission) || errors.Is(err, fs.ErrNotExist) ||
		errors.Is(err, errTreeNotRegular) || errors.Is(err, errTreeNotDir) || errors.Is(err, errTreeChanged)
}

func hashBytesSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// SourceManifestContentHash identifies only the deployable file set. Volatile
// metadata such as generation time and git head is deliberately excluded so a
// CLI proof can be compared with a fresh server-side snapshot.
func SourceManifestContentHash(m SourceManifest) (string, error) {
	files := append([]SourceManifestFile(nil), m.Files...)
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	raw, err := json.Marshal(files)
	if err != nil {
		return "", err
	}
	return hashBytesSHA256(raw), nil
}

// secretFileName reports whether base, a file name already folded with
// fsFoldName, names a secret file or the app's database and its sidecars.
func secretFileName(base string) bool {
	return base == "env.yaml" || base == "secrets.yaml" || base == ".env" || strings.HasPrefix(base, ".env.") ||
		strings.HasPrefix(base, "data.db") || strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".pem")
}

// sourceSecretName reports whether rel (slash-separated; a directory when
// isDir) is runtime state, a database or a secret file by its folded name
// (fsFoldName): on a file system that ignores case, ENV.YAML is the app's
// env.yaml and .BENMORE its state directory, and an exact comparison would
// let a deploy upload them. It covers only names whose content must not leave
// the machine: the state directories .git and .benmore, a restore stage, and
// the files secretFileName lists. Names that are left out for tidiness (uploads,
// logs, node_modules, *.log, screenshots) stay exact, because under another
// spelling they are ordinary source on the host, where names are compared
// exactly: static/Uploads/ is a directory of an app's own images there.
func sourceSecretName(rel string, isDir bool) bool {
	folded := fsFoldName(rel)
	if restoreStagePath(folded) {
		return true
	}
	base := folded[strings.LastIndexByte(folded, '/')+1:]
	if isDir {
		return base == ".git" || base == ".benmore"
	}
	return secretFileName(base)
}

// exportedAssetExts are the image and font types a web export may keep in a
// node_modules directory of its own under static/.
var exportedAssetExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".avif": true, ".svg": true, ".ico": true, ".bmp": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
}

// inStaticModules reports whether the file at rel lies in a node_modules
// directory below static/. Some exporters (Expo, Metro) copy the images and
// fonts of a page's packages there, and the page loads them from that path.
func inStaticModules(rel string) bool {
	segs := strings.Split(rel, "/")
	return segs[0] == "static" && slices.Contains(segs[1:max(1, len(segs)-1)], "node_modules")
}

// exportedAssetPath is the one rule for what of such a directory is app
// source: its images and fonts. Code, data and pages there are a package's own
// files, which an app never holds.
func exportedAssetPath(rel string) bool {
	return inStaticModules(rel) && exportedAssetExts[strings.ToLower(filepath.Ext(rel))]
}

// sourcePathExcluded is sourceManifestExcluded for a path no walk led to: it
// also judges every directory on the way, by its name as a file too.
func sourcePathExcluded(rel string, isDir bool) bool {
	segs := strings.Split(filepath.ToSlash(rel), "/")
	for i, seg := range segs {
		if sourceManifestExcluded(strings.Join(segs[:i+1], "/"), true) || sourceManifestExcluded(seg, false) {
			return true
		}
	}
	return sourceManifestExcluded(rel, isDir)
}

func sourceManifestExcluded(rel string, isDir bool) bool {
	rel = filepath.ToSlash(strings.TrimPrefix(rel, "./"))
	base := filepath.Base(rel)
	if rel == "." || rel == "" {
		return false
	}
	// A restore's copies of a database (restore_stage.go).
	if restoreStagePath(rel) {
		return true
	}
	// State, databases and secrets under any spelling a file system that
	// ignores case resolves to them. Everything below compares exactly.
	if sourceSecretName(rel, isDir) {
		return true
	}
	if isDir {
		switch base {
		case "node_modules": // below static/ it is walked for its exported assets
			return !strings.HasPrefix(rel, "static/")
		case ".git", ".benmore", "uploads", "logs", "Benmore", ".claude", ".codex", ".agents":
			return true
		}
		return strings.HasPrefix(base, "screenshots")
	}
	if inStaticModules(rel) && !exportedAssetPath(rel) {
		return true
	}
	if strings.HasPrefix(base, "data.db") {
		return true
	}
	switch base {
	case "env.yaml", "secrets.yaml", ".env", ".DS_Store":
		return true
	}
	if strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".pem") {
		return true
	}
	if strings.HasSuffix(base, ".log") {
		return true
	}
	if rel == "src/bm.d.ts" || strings.HasSuffix(rel, "/src/bm.d.ts") {
		return true
	}
	return false
}

func manifestFileMap(m SourceManifest) map[string]SourceManifestFile {
	out := make(map[string]SourceManifestFile, len(m.Files))
	for _, f := range m.Files {
		if f.Path == "" {
			continue
		}
		ff := f
		ff.Path = filepath.ToSlash(ff.Path)
		out[ff.Path] = ff
	}
	return out
}

// workspaceSyncBase is a workspace's .benmore/remote.json. The top level is
// the workspace's own baseline, in the SourceManifest shape every CLI version
// reads: the instance it was last pulled from (or first written to).
// OtherInstances holds, by instance subdomain, the baseline of each other
// instance this workspace wrote to, such as prod after a `push --env prod`
// hotfix from a dev workspace. A write to another instance leaves the top
// level alone, so the next push to the workspace's own instance still has
// its baseline and is not refused as a conflict.
// A file without other_instances (every older CLI's) loads unchanged, and an
// older CLI reading this file sees only the top level.
type workspaceSyncBase struct {
	SourceManifest
	OtherInstances map[string]SourceManifest `json:"other_instances,omitempty"`
}

func writeWorkspaceSyncBase(dir string, ws workspaceSyncBase) error {
	if dir == "" {
		return fmt.Errorf("workspace dir is required")
	}
	data, err := json.MarshalIndent(ws, "", "  ")
	if err != nil {
		return err
	}
	meta := filepath.Join(dir, ".benmore")
	if err := os.MkdirAll(meta, 0755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(meta, "remote.json"), append(data, '\n'), 0644)
}

func readWorkspaceSyncBase(dir string) (workspaceSyncBase, bool, error) {
	data, err := os.ReadFile(filepath.Join(dir, ".benmore", "remote.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return workspaceSyncBase{}, false, nil
		}
		return workspaceSyncBase{}, false, err
	}
	var ws workspaceSyncBase
	if err := json.Unmarshal(data, &ws); err != nil {
		return workspaceSyncBase{}, false, err
	}
	return ws, true, nil
}

// writeRemoteManifest replaces .benmore/remote.json with m as the
// workspace's own baseline and no other instance's.
func writeRemoteManifest(dir string, m SourceManifest) error {
	return writeWorkspaceSyncBase(dir, workspaceSyncBase{SourceManifest: m})
}

// readRemoteManifest returns the workspace's own baseline (the top level of
// .benmore/remote.json).
func readRemoteManifest(dir string) (SourceManifest, bool, error) {
	ws, ok, err := readWorkspaceSyncBase(dir)
	return ws.SourceManifest, ok, err
}

type SyncFileStatus string

const (
	SyncStatusSynced        SyncFileStatus = "synced"
	SyncStatusLocalChanged  SyncFileStatus = "local_changed"
	SyncStatusRemoteChanged SyncFileStatus = "remote_changed"
	SyncStatusConflict      SyncFileStatus = "conflict"
	SyncStatusLocalOnly     SyncFileStatus = "local_only"
	SyncStatusRemoteOnly    SyncFileStatus = "remote_only"
	SyncStatusDeletedLocal  SyncFileStatus = "deleted_local"
	SyncStatusDeletedRemote SyncFileStatus = "deleted_remote"
	// SyncStatusInstanceMigration reports a migration generated on the
	// deployed instance while applying the same schema. It is not drift.
	SyncStatusInstanceMigration SyncFileStatus = "instance_migration"
)

type SyncFileDiff struct {
	Path       string         `json:"path"`
	Status     SyncFileStatus `json:"status"`
	BaseSHA    string         `json:"base_sha,omitempty"`
	LocalSHA   string         `json:"local_sha,omitempty"`
	RemoteSHA  string         `json:"remote_sha,omitempty"`
	BaseSize   int64          `json:"base_size,omitempty"`
	LocalSize  int64          `json:"local_size,omitempty"`
	RemoteSize int64          `json:"remote_size,omitempty"`
}

type SyncReport struct {
	App           string                 `json:"app,omitempty"`
	Env           string                 `json:"env,omitempty"`
	HasBase       bool                   `json:"has_base"`
	RemoteGitHead string                 `json:"remote_git_head,omitempty"`
	GeneratedAt   string                 `json:"generated_at,omitempty"`
	Files         []SyncFileDiff         `json:"files"`
	Counts        map[SyncFileStatus]int `json:"counts"`
	HasDrift      bool                   `json:"has_drift"`
	HasConflicts  bool                   `json:"has_conflicts"`
	// UnpulledSources are server files an MCP review digest covers but
	// `benmore pull` never writes, which this workspace lacks or holds with
	// different content. They are not drift; delivering a reviewed mcp.yaml
	// is blocked on them because its digest could not match the server.
	UnpulledSources []string `json:"unpulled_sources,omitempty"`
	// FailedMigrations are the instance's failed generated migrations
	// (SourceManifest.FailedMigrations). Not drift: the instance removes
	// them once its schema migrates.
	FailedMigrations []string `json:"failed_migrations,omitempty"`
	// KeptLocal are workspace files neither deploy nor pull exchanges
	// (workspaceKeptLocal): hidden directories outside static/ and
	// editor/agent auto-run config. Not drift, and not on the server through
	// deploy; listed so nobody reads their absence from Files either way.
	KeptLocal []string `json:"kept_local,omitempty"`
	// ServerKept are the instance's files of the same kind (serverKeptFiles):
	// held by the server, never pulled. Not drift either.
	ServerKept []string `json:"server_kept,omitempty"`
	// UnsentSources are the KeptLocal files an MCP review digest covers that
	// the server lacks or holds with other content (unsentReviewSources).
	// Delivering a reviewed mcp.yaml is blocked on them.
	UnsentSources []string `json:"unsent_sources,omitempty"`
	// RemotePartial says the server could not read every source file it holds
	// (SourceManifest.Partial), so a file reported as missing there may exist;
	// PartialPaths names them.
	RemotePartial bool     `json:"remote_partial,omitempty"`
	PartialPaths  []string `json:"partial_paths,omitempty"`
}

func DiffSourceManifests(base SourceManifest, hasBase bool, local SourceManifest, remote SourceManifest) SyncReport {
	baseMap := manifestFileMap(base)
	localMap := manifestFileMap(local)
	remoteMap := manifestFileMap(remote)
	pathsSet := map[string]bool{}
	for p := range baseMap {
		pathsSet[p] = true
	}
	for p := range localMap {
		pathsSet[p] = true
	}
	for p := range remoteMap {
		pathsSet[p] = true
	}
	paths := make([]string, 0, len(pathsSet))
	for p := range pathsSet {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	report := SyncReport{
		App:           firstNonEmptyString(remote.App, local.App, base.App),
		Env:           firstNonEmptyString(remote.Env, local.Env, base.Env),
		HasBase:       hasBase,
		RemoteGitHead: remote.ServerGitHead,
		GeneratedAt:   remote.GeneratedAt,
		RemotePartial: remote.Partial,
		PartialPaths:  remote.PartialPaths,
		Counts:        map[SyncFileStatus]int{},
	}
	for _, p := range paths {
		b, bOK := baseMap[p]
		l, lOK := localMap[p]
		r, rOK := remoteMap[p]
		if hasBase && bOK && !lOK && !rOK {
			continue
		}
		status := classifySourceFile(b, bOK && hasBase, l, lOK, r, rOK)
		d := SyncFileDiff{
			Path:       p,
			Status:     status,
			BaseSHA:    maybeSHA(b, bOK && hasBase),
			LocalSHA:   maybeSHA(l, lOK),
			RemoteSHA:  maybeSHA(r, rOK),
			BaseSize:   maybeSize(b, bOK && hasBase),
			LocalSize:  maybeSize(l, lOK),
			RemoteSize: maybeSize(r, rOK),
		}
		report.Files = append(report.Files, d)
		report.Counts[status]++
		if status != SyncStatusSynced {
			report.HasDrift = true
		}
		if status == SyncStatusConflict {
			report.HasConflicts = true
		}
	}
	return report
}

func classifySourceFile(base SourceManifestFile, hasBase bool, local SourceManifestFile, hasLocal bool, remote SourceManifestFile, hasRemote bool) SyncFileStatus {
	if !hasBase {
		switch {
		case hasLocal && hasRemote && local.SHA256 == remote.SHA256:
			return SyncStatusSynced
		case hasLocal && hasRemote:
			return SyncStatusConflict
		case hasLocal:
			return SyncStatusLocalOnly
		case hasRemote:
			return SyncStatusRemoteOnly
		default:
			return SyncStatusSynced
		}
	}

	switch {
	case hasLocal && hasRemote:
		localChanged := local.SHA256 != base.SHA256
		remoteChanged := remote.SHA256 != base.SHA256
		if local.SHA256 == remote.SHA256 {
			return SyncStatusSynced
		}
		switch {
		case localChanged && remoteChanged:
			return SyncStatusConflict
		case localChanged:
			return SyncStatusLocalChanged
		case remoteChanged:
			return SyncStatusRemoteChanged
		default:
			return SyncStatusSynced
		}
	case hasLocal && !hasRemote:
		if local.SHA256 == base.SHA256 {
			return SyncStatusDeletedRemote
		}
		return SyncStatusConflict
	case !hasLocal && hasRemote:
		if remote.SHA256 == base.SHA256 {
			return SyncStatusDeletedLocal
		}
		return SyncStatusConflict
	default:
		return SyncStatusSynced
	}
}

func maybeSHA(f SourceManifestFile, ok bool) string {
	if !ok {
		return ""
	}
	return f.SHA256
}

func maybeSize(f SourceManifestFile, ok bool) int64 {
	if !ok {
		return 0
	}
	return f.Size
}

func pruneDeletedRemoteFiles(root string, report SyncReport) error {
	for _, f := range report.Files {
		if f.Status != SyncStatusDeletedRemote {
			continue
		}
		abs, err := safeManifestJoin(root, f.Path)
		if err != nil {
			return err
		}
		if err := os.Remove(abs); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func safeManifestJoin(root, rel string) (string, error) {
	return safeJoinUnderRoot(root, rel, "manifest")
}

// safeJoinUnderRoot joins rel under root, refusing empty paths, parent
// segments, and any result that resolves outside root.
func safeJoinUnderRoot(root, rel, label string) (string, error) {
	rel = strings.TrimPrefix(filepath.ToSlash(rel), "/")
	if rel == "" || hasParentPathSegment(rel) {
		return "", fmt.Errorf("path escapes %s root", label)
	}
	joined := filepath.Join(root, filepath.FromSlash(rel))
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	absJoined, err := filepath.Abs(joined)
	if err != nil {
		return "", err
	}
	if absJoined != absRoot && !strings.HasPrefix(absJoined, absRoot+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes %s root", label)
	}
	return absJoined, nil
}

func hasParentPathSegment(rel string) bool {
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
