//go:build !cli

package main

import (
	"fmt"
	"log"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// sourceCommit says what an entry of an app's source history records. The
// commit always holds the whole source tree, so its text names every file it
// carries and not only the one the write was about.
type sourceCommit struct {
	// Message is the author's own line (sourceCommitMessage); "" for none.
	Message string
	// Action is what changed the source: "write_file: app.yaml".
	Action string
	// Paths are the files Action names. Empty for a change of the whole tree,
	// whose Action already covers every file.
	Paths []string
	// Batch: the commit also records earlier writes of a push that left their
	// commit to it (gitDeferCommit).
	Batch bool
}

const (
	sourceCommitMessageMax = 200 // characters of an author's message
	sourceCommitNamed      = 3   // files a batch names in its subject
	sourceCommitListed     = 20  // files a commit names in its body
)

// text is the commit message for the staged files.
func (c sourceCommit) text(staged []string) string {
	subject, body := c.Action, ""
	switch others := pathsWithout(staged, c.Paths); {
	case c.Batch && len(staged) == 1 && len(others) == 1:
		subject = "write_file: " + listPaths(staged, 1, "")
	case c.Batch && len(staged) > 1:
		subject = fmt.Sprintf("%d files: %s", len(staged), listPaths(staged, sourceCommitNamed, " +%d"))
		body = "Changed: " + listPaths(staged, sourceCommitListed, " (+%d)")
	case len(c.Paths) > 0 && len(others) > 0:
		if c.Message == "" {
			files := "files"
			if len(others) == 1 {
				files = "file"
			}
			subject += fmt.Sprintf(" (+%d other %s)", len(others), files)
		}
		body = "Also changed: " + listPaths(others, sourceCommitListed, " (+%d)")
	}
	if c.Message != "" {
		subject, body = c.Message, strings.TrimSpace(subject+"\n"+body)
	}
	if body == "" {
		return subject
	}
	return subject + "\n\n" + body
}

func pathsWithout(paths, named []string) []string {
	var out []string
	for _, p := range paths {
		if !slices.Contains(named, p) {
			out = append(out, p)
		}
	}
	return out
}

// listPaths names at most limit of paths, then more with the number left out.
// A name holding a control character is quoted: it cannot start a line of its
// own in the message.
func listPaths(paths []string, limit int, more string) string {
	shown := make([]string, 0, limit)
	for _, p := range paths[:min(len(paths), limit)] {
		if strings.ContainsFunc(p, unicode.IsControl) {
			p = strconv.Quote(p)
		}
		shown = append(shown, p)
	}
	out := strings.Join(shown, ", ")
	if left := len(paths) - len(shown); left > 0 {
		out += fmt.Sprintf(more, left)
	}
	return out
}

// sourceCommitMessage reads the `message` argument of a source write: one
// line, control characters removed, cut at sourceCommitMessageMax characters.
// A message is kept in the app's history like the files are, so one holding a
// credential is refused as a file would be.
func sourceCommitMessage(args map[string]any) (message, refusal string) {
	raw, _ := args["message"].(string)
	message = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, raw)), " ")
	if runes := []rune(message); len(runes) > sourceCommitMessageMax {
		message = strings.TrimSpace(string(runes[:sourceCommitMessageMax]))
	}
	if msg := validateNoCommittedSecrets("message", message); msg != "" {
		return "", gateRefusal(gateSecret, msg)
	}
	return message, ""
}

// sourceCommitMessageArg is the schema entry of that argument.
func sourceCommitMessageArg() map[string]any {
	return map[string]any{"type": "string", "description": "What this change is for, as the subject line of its entry in the app's version history: one line, at most 200 characters. Omit for the tool and the file's path."}
}

// ===== Commits a batch leaves to its last write =====

// deferredCommit is owed by writes of a push that named files still to come:
// they are saved, and one commit records the whole push. States: owed (an
// entry in deferredCommits) -> recorded. What records it: the next commit of
// the app, whoever makes it (the batch's last write, another write, a
// snapshot before a promote), since every commit holds the whole tree; or the
// timer, when the batch never reaches its last write. A commit that fails
// leaves the entry for the next one. After a restart of this process the entry
// is gone and the next commit names the files as other files.
type deferredCommit struct {
	message string
	timer   *time.Timer
}

var (
	deferredCommitsMu sync.Mutex
	deferredCommits   = map[string]*deferredCommit{} // by app directory

	// deferredCommitWait is how long after a batch's latest write its files
	// are recorded without the last one. A write takes seconds, so a batch
	// this quiet has ended.
	deferredCommitWait = 2 * time.Minute
)

// gitDeferCommit leaves the commit of a saved write to the later writes of
// its batch.
func gitDeferCommit(dir, message string) {
	dir = filepath.Clean(dir)
	deferredCommitsMu.Lock()
	defer deferredCommitsMu.Unlock()
	if owed := deferredCommits[dir]; owed != nil {
		owed.timer.Stop()
		if message == "" {
			message = owed.message
		}
	}
	owed := &deferredCommit{message: message}
	owed.timer = time.AfterFunc(deferredCommitWait, func() {
		if owedCommit(dir) != owed {
			return
		}
		if _, err := gitCommitSource(dir, sourceCommit{Action: "write_file", Batch: true}); err != nil {
			log.Printf("git: recording an unfinished batch in %s: %v", dir, err)
		}
	})
	deferredCommits[dir] = owed
}

// owedCommit is the commit owed for dir, nil for none.
func owedCommit(dir string) *deferredCommit {
	deferredCommitsMu.Lock()
	defer deferredCommitsMu.Unlock()
	return deferredCommits[filepath.Clean(dir)]
}

// settleOwedCommit drops owed once a commit holds its files. A newer entry
// (a batch write that landed while the commit ran) stays.
func settleOwedCommit(dir string, owed *deferredCommit) {
	deferredCommitsMu.Lock()
	defer deferredCommitsMu.Unlock()
	if dir = filepath.Clean(dir); owed != nil && deferredCommits[dir] == owed {
		owed.timer.Stop()
		delete(deferredCommits, dir)
	}
}
