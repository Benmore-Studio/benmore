//go:build !cli

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// Ignore files are a convenience, not the staging boundary: deeper ignore files
// can negate a root rule, and tracked files bypass ignores entirely.
func gitProtectedPath(path string) bool {
	parts := strings.Split(filepath.ToSlash(path), "/")
	if len(parts) > 0 && parts[0] == "Benmore" {
		return true
	}
	// A restore's copies of a database, including a stage an older release
	// left at the top of the app directory (restore_stage.go).
	if restoreStagePath(path) {
		return true
	}
	// Database sidecars are files. A source directory such as data.db-tools
	// must remain usable, matching the source manifest's filename rule.
	if len(parts) > 0 && strings.HasPrefix(parts[len(parts)-1], "data.db") {
		return true
	}
	for _, part := range parts {
		switch part {
		case "data.db", "data.db-wal", "data.db-shm", ".benmore", "uploads", "env.yaml", "secrets.yaml", ".env", ".git":
			return true
		}
		if strings.HasSuffix(part, ".pem") {
			return true
		}
		if strings.HasPrefix(part, ".env.") || strings.HasSuffix(part, ".key") || strings.HasSuffix(part, ".log") {
			return true
		}
	}
	return false
}

// gitStagingExcluded is what the history's staging leaves out, and what a
// selected-file copy between instances never takes: every gitProtectedPath,
// and the same state, database and secret names under any spelling a file
// system that ignores case resolves to them (fsFoldName). An instance can
// hold such a file: ENV.YAML is the app's env.yaml where the file system it
// was written on ignores case. The checks that refuse to work on a history
// that already tracks a protected path (gitRejectProtectedPaths) stay with
// the exact names: a history holding Site.PEM keeps working, it is only
// never added to.
func gitStagingExcluded(path string) bool {
	if gitProtectedPath(path) {
		return true
	}
	folded := fsFoldName(filepath.ToSlash(path))
	if restoreStagePath(folded) {
		return true
	}
	parts := strings.Split(folded, "/")
	for i, part := range parts {
		if part == ".git" || part == ".benmore" || part == "data.db" || part == "data.db-wal" || part == "data.db-shm" {
			return true
		}
		// A secret file's name anywhere in the path. A database's name as a
		// prefix counts for the file itself only: data.db-tools/ is a
		// source directory.
		if secretFileName(part) && (i == len(parts)-1 || !strings.HasPrefix(part, "data.db")) {
			return true
		}
	}
	return false
}

// Require a repo owned by this app directory, not a parent repo, worktree file,
// symlink or core.worktree redirect. Callers hold gitDirLock for mutations.
func gitAppRepoExists(dir string) (bool, error) {
	info, err := os.Lstat(filepath.Join(dir, ".git"))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() {
		return false, fmt.Errorf("app git metadata must be a directory")
	}
	want, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false, err
	}
	want, err = filepath.Abs(want)
	if err != nil {
		return false, err
	}
	for _, check := range []struct{ flag, want string }{
		{"--show-toplevel", want}, {"--absolute-git-dir", filepath.Join(want, ".git")},
	} {
		out, err := gitRun(dir, "rev-parse", check.flag)
		if err != nil {
			return false, err
		}
		actual, err := filepath.EvalSymlinks(strings.TrimSpace(out))
		if err != nil || actual != check.want {
			return false, fmt.Errorf("git repository is outside the app directory")
		}
	}
	return true, nil
}

func gitRejectProtectedPaths(paths string) error {
	for _, path := range strings.Split(paths, "\x00") {
		if path != "" && gitProtectedPath(path) {
			// Do not print paths: file names can themselves contain private data.
			return fmt.Errorf("app history already tracks runtime data or secret files; operator cleanup is required before history operations")
		}
	}
	return nil
}

func gitCheckIndex(dir string) error {
	paths, err := gitRun(dir, "ls-files", "-z")
	if err != nil {
		return err
	}
	return gitRejectProtectedPaths(paths)
}

func gitSafeCommit(dir, revision string) (string, error) {
	sha, err := gitRun(dir, "rev-parse", "--verify", "--end-of-options", revision+"^{commit}")
	if err != nil {
		return "", err
	}
	sha = strings.TrimSpace(sha)
	paths, err := gitRun(dir, "ls-tree", "-r", "--name-only", "-z", sha)
	if err != nil {
		return "", err
	}
	return sha, gitRejectProtectedPaths(paths)
}

func gitCheckCurrentTree(dir string) error {
	if err := gitCheckIndex(dir); err != nil {
		return err
	}
	// Reference inspection distinguishes an unborn repo from a broken HEAD. A repo
	// initialized by Benmore always has a symbolic HEAD, including before init's
	// first commit; rev-parse alone would hide corruption as "no commits yet".
	refs, err := gitRun(dir, "rev-parse", "--verify", "--quiet", "HEAD")
	if err != nil {
		ref, refErr := gitRun(dir, "symbolic-ref", "-q", "HEAD")
		if refErr != nil {
			return err
		}
		// An absent loose ref is not sufficient: it may be packed.
		all, listErr := gitRun(dir, "for-each-ref", "--format=%(refname)", strings.TrimSpace(ref))
		if listErr != nil || strings.TrimSpace(all) != "" {
			return fmt.Errorf("cannot read app history HEAD: %w", err)
		}
		return nil
	}
	_, err = gitSafeCommit(dir, strings.TrimSpace(refs))
	return err
}

// protectedGitignore returns a root .gitignore with the mandatory rules as its
// last block, and whether that changed it. The rules go last because a later
// line overrides an earlier one, so an app rule such as `!env.yaml` cannot
// undo them. A block whose rules are the file's last ones, in its order, is
// left byte for byte: only rules count, so a copy with other comments is that
// block too, and rewording a comment here changes no app's file. Every other
// copy is removed, so a file holds the block once.
//
// Both ends apply the same rules so a push leaves the local and remote
// files identical for the next sync check.
func protectedGitignore(data []byte) ([]byte, bool) {
	lines := strings.SplitAfter(string(data), "\n")
	block := gitignorePatternLines(strings.SplitAfter(gitignoreContents, "\n"))
	rules := gitignorePatternLines(lines)
	last := len(lines)
	if at := len(rules) - len(block); at >= 0 && gitignoreRulesAt(rules, at, block) {
		last = gitignoreBlockStart(lines, rules[at].line)
	}
	own, removed := withoutGitignoreBlocks(lines[:last], block)
	if last < len(lines) {
		if !removed {
			return data, false
		}
		return []byte(own + strings.Join(lines[last:], "")), true
	}
	if removed {
		if own = strings.TrimRight(own, "\n"); own != "" {
			own += "\n"
		}
	}
	return []byte(own + "\n" + gitignoreContents), true
}

// formerGitignoreBlocks are the texts releases wrote as this block without its
// first and last line, longest first (one text starts another): how many lines
// each has and the SHA-256 of those lines without the final line end. Most had
// fewer rules, so the rules alone do not identify them.
var formerGitignoreBlocks = []struct {
	lines  int
	sha256 string
}{
	{32, "1c4d591c96843de1804207502646d4f6d6e1e6baa9f880e5e3eb000b3d27ca60"},
	{30, "a1172d7638e41f1453dfbb87e4b99a6ac2a5d562df9707552f5b63ad6e8d3089"},
	{30, "15743e47406035f8f15a1e40b413820ad5985b0f32615b89fe0aa1478e0f9764"},
	{25, "878bd7775c0bb1159fe248ef14d7c80bf1b3560c8624ee976f753dc2967f299d"},
	{20, "3d36874e695e043a22d2979da04e37b38a2090d3c7784fc8b90821d62ff2483a"},
	{20, "102f042ec20e13c067223d79bbae462c2e332d4b428dda428762d66f76a134c4"},
}

// withoutGitignoreBlocks returns lines without the framework's copies of the
// block, and whether it held one: a copy between the block's first and last
// line, the exact text of a former block, or the block's rules in order. A
// line the app's author wrote stays, also inside a marked copy.
func withoutGitignoreBlocks(lines []string, block []gitignorePatternLine) (string, bool) {
	lines = slices.Clone(lines)
	removed := false
	drop := func(from, to int) {
		if to < len(lines) && strings.TrimSpace(lines[to]) == "" {
			to++ // the blank line that set the copy off
		}
		for i := from; i < to; i++ {
			lines[i] = ""
		}
		removed = true
	}
	for i := range lines {
		if !strings.HasPrefix(lines[i], gitignoreBlockOpening) {
			continue
		}
		if n := markedGitignoreBlock(lines[i:]); n > 0 {
			kept := gitignoreAuthorLines(lines[i : i+n])
			drop(i, i+n)
			lines[i] = kept
			continue
		}
		for _, former := range formerGitignoreBlocks {
			if former.lines <= len(lines)-i && hashBytesSHA256([]byte(strings.TrimSuffix(strings.Join(lines[i:i+former.lines], ""), "\n"))) == former.sha256 {
				drop(i, i+former.lines)
				break
			}
		}
	}
	rules := gitignorePatternLines(lines)
	for at := 0; at+len(block) <= len(rules); at++ {
		if gitignoreRulesAt(rules, at, block) {
			drop(gitignoreBlockStart(lines, rules[at].line), rules[at+len(block)-1].line+1)
			at += len(block) - 1
		}
	}
	return strings.Join(lines, ""), removed
}

// markedGitignoreBlock is how many lines the marked copy starting at lines[0]
// has, 0 when lines[0] does not start one or its last line is missing.
func markedGitignoreBlock(lines []string) int {
	for i, line := range lines {
		switch text := strings.TrimSuffix(line, "\n"); {
		case (text == gitignoreBlockOpen) != (i == 0):
			return 0
		case text == gitignoreBlockClose:
			return i + 1
		}
	}
	return 0
}

// gitignoreAuthorLines are the rules in a marked copy that are not the
// framework's, each with the author's comments directly above it.
func gitignoreAuthorLines(copied []string) string {
	framework := map[string]bool{}
	for _, line := range strings.Split(gitignoreContents, "\n") {
		framework[line] = true
	}
	var kept strings.Builder
	comments := ""
	for _, line := range copied {
		switch text := strings.TrimSuffix(line, "\n"); {
		case framework[text] || strings.TrimSpace(text) == "":
			comments = ""
		case strings.HasPrefix(text, "#"):
			comments += line
		default:
			kept.WriteString(comments + line)
			comments = ""
		}
	}
	return kept.String()
}

// gitignoreRulesAt reports whether the rules from at on are block's, in order.
func gitignoreRulesAt(rules []gitignorePatternLine, at int, block []gitignorePatternLine) bool {
	return slices.EqualFunc(rules[at:at+len(block)], block, func(a, b gitignorePatternLine) bool { return a.text == b.text })
}

// gitignorePatternLine is one pattern line of a .gitignore: no comment, not blank.
type gitignorePatternLine struct {
	text string // without the line ending
	line int    // its index among the file's lines
}

func gitignorePatternLines(lines []string) []gitignorePatternLine {
	var rules []gitignorePatternLine
	for i, line := range lines {
		text := strings.TrimSuffix(line, "\n")
		if strings.TrimSpace(text) != "" && !strings.HasPrefix(text, "#") {
			rules = append(rules, gitignorePatternLine{text: text, line: i})
		}
	}
	return rules
}

// gitignoreBlockOpening starts the first line of every copy of the block.
const gitignoreBlockOpening = "# Auto-generated by the framework"

// gitignoreBlockStart is the first line of the copy of the block whose first
// rule is at line first: the block's opening comment when only comments and
// blank lines lie between, else the comment directly above the rule.
func gitignoreBlockStart(lines []string, first int) int {
	start, direct := first, true
	for i := first - 1; i >= 0; i-- {
		comment := strings.HasPrefix(lines[i], "#")
		if strings.HasPrefix(lines[i], gitignoreBlockOpening) {
			return i
		}
		if !comment && strings.TrimSpace(lines[i]) != "" {
			break
		}
		if direct = direct && comment; direct {
			start = i
		}
	}
	return start
}

// Mandatory rules are appended after app rules and restored after source mirrors.
// Replace atomically to reject symlinks. Keep the file readable by the
// process recording the next history commit.
func gitProtectHistory(dir string) error {
	exists, err := gitAppRepoExists(dir)
	if err != nil {
		return err
	}
	if exists {
		if err := gitCheckCurrentTree(dir); err != nil {
			return err
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if info, err := root.Lstat(".gitignore"); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("app gitignore must be a regular file")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	data, err := root.ReadFile(".gitignore")
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	data, changed := protectedGitignore(data)
	if !changed {
		return nil
	}
	name := ".history-ignore-" + generateToken(12)
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, appSourceFileMode)
	if err != nil {
		return err
	}
	defer root.Remove(name)
	_, err = f.Write(data)
	if err = errors.Join(err, f.Chmod(appSourceFileMode), f.Sync(), f.Close()); err != nil {
		return err
	}
	return root.Rename(name, ".gitignore")
}

func gitSourcePaths(dir string, args ...string) (string, error) {
	paths, err := gitRun(dir, append([]string{"ls-files", "-z"}, args...)...)
	if err != nil {
		return "", err
	}
	var source strings.Builder
	for _, path := range strings.Split(paths, "\x00") {
		if path != "" && !gitStagingExcluded(path) {
			// Literal pathspecs prevent wildcard/colon/newline filenames from
			// selecting other files. stdin avoids command-line length limits.
			source.WriteString(":(literal)" + path + "\x00")
		}
	}
	return source.String(), nil
}

func gitStageSource(dir string) error {
	// A tracked file may have become a directory. Passing its old name to
	// `git add` would recursively stage the new contents, bypassing the filter.
	// Remove deleted/type-changed entries from the index before enumerating new
	// files. update-index only changes the index, never the filesystem.
	cached, err := gitRun(dir, "ls-files", "-z", "--cached")
	if err != nil {
		return err
	}
	var removed strings.Builder
	for _, path := range strings.Split(cached, "\x00") {
		if path == "" {
			continue
		}
		info, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(path)))
		if os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) || (err == nil && info.IsDir()) {
			removed.WriteString(path + "\x00")
		} else if err != nil {
			return err
		}
	}
	if removed.Len() > 0 {
		if _, err := gitRunInput(dir, removed.String(), "update-index", "--force-remove", "-z", "--stdin"); err != nil {
			return err
		}
	}
	paths, err := gitSourcePaths(dir, "--cached", "--others", "--exclude-standard")
	if err != nil {
		return err
	}
	if paths != "" {
		if _, err := gitRunInput(dir, paths, "add", "--all", "--pathspec-from-file=-", "--pathspec-file-nul"); err != nil {
			return err
		}
	}
	return gitCheckIndex(dir)
}

// A safe target file can still replace a directory containing ignored runtime
// files. reset --hard removes such obstructions; reject before it touches them.
func gitCheckRestoreObstructions(dir, sha string) error {
	paths, err := gitRun(dir, "ls-tree", "-r", "--name-only", "-z", sha)
	if err != nil {
		return err
	}
	for _, path := range strings.Split(paths, "\x00") {
		if path == "" {
			continue
		}
		full := filepath.Join(dir, filepath.FromSlash(path))
		info, err := os.Lstat(full)
		if os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			continue
		}
		if err := filepath.WalkDir(full, func(p string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			rel, err := filepath.Rel(dir, p)
			if err != nil {
				return err
			}
			if entry.IsDir() {
				rel += "/"
			}
			if gitProtectedPath(rel) {
				return fmt.Errorf("restore would replace a directory containing runtime data or secrets")
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// Audit all reachable history before exporting it, including deleted files and
// every merge parent. Checking only HEAD would allow an older secret to leak.
func gitPublishHead(dir string) (string, error) {
	if exists, err := gitAppRepoExists(dir); err != nil {
		return "", err
	} else if !exists {
		return "", fmt.Errorf("app has no git repository")
	}
	sha, err := gitSafeCommit(dir, "HEAD")
	if err != nil {
		return "", err
	}
	paths, err := gitRun(dir, "log", "--format=", "--name-only", "-z", "--no-renames", "--root", "-m", sha, "--")
	if err != nil {
		return "", err
	}
	return sha, gitRejectProtectedPaths(paths)
}
