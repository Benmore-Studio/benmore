//go:build linux && !cli

package main

import (
	"log"
	"syscall"
)

// prSetDumpable is PR_SET_DUMPABLE from <linux/prctl.h>.
const prSetDumpable = 4

// Processes with the same UID can reach each other's files through
// /proc/<pid>/root even across mount namespaces. Disable dumping to
// restrict this access and same-UID ptrace reads of application memory.
//
// Scope: hosted tenant processes only (hostedTenantProcess), so development
// tooling and self-hosted serve are unaffected. The attribute belongs to
// this process image: execve resets it, so it does not carry over to a
// program the app starts.
func init() {
	if !hostedTenantProcess() {
		return
	}
	markProcessNonDumpable()
}

// markProcessNonDumpable is also for a command that runs as an app's own
// user inside that instance's view of the filesystem, where a dumpable
// process would lend that view to another process of the same user for as
// long as it runs.
func markProcessNonDumpable() {
	if err := setProcessNonDumpable(); err != nil {
		log.Printf("SECURITY: could not mark the process non-dumpable: %v", err)
	}
}

// setProcessNonDumpable is markProcessNonDumpable for a caller that must
// not go on dumpable (it gets the error and can exit instead).
func setProcessNonDumpable() error {
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); errno != 0 {
		return errno
	}
	return nil
}
