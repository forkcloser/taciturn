package cli_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/forkcloser/taciturn/internal/cli"
)

// coreChild names, to a copy of this test binary, the arguments of the
// command to run before it reports its core file limit.
const coreChild = "TACITURN_TEST_CORE_CHILD"

// coreLimits is what TestMain found, for TestNoCommandLeavesACoreFileLimit
// to report: a line for each command that left a limit, and whether the
// limit could be anything but zero here at all.
var coreLimits struct {
	failures []string
	shown    bool
}

// TestMain measures the core file limit before any test runs: a hard limit
// of zero cannot be raised again, and every test that calls Run sets it for
// this whole process and for the children it starts after.
func TestMain(m *testing.M) {
	if args, child := os.LookupEnv(coreChild); child {
		os.Exit(reportCoreLimit(args))
	}

	// A copy of this binary that another test started as its helper has
	// nothing to measure: the test of the limit does not run in it.
	helper := slices.ContainsFunc(os.Args, func(arg string) bool {
		return strings.HasPrefix(arg, "-test.run=^TestHelper")
	})
	if !helper {
		measureCoreLimits()
	}

	m.Run()
}

// reportCoreLimit is the child: from a soft limit raised to the hard one,
// so that a command which left the limits alone would show, it runs the
// command and prints the limits before and after.
func reportCoreLimit(args string) int {
	var before, after syscall.Rlimit

	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &before); err != nil {
		return 1
	}

	before.Cur = before.Max
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &before); err != nil {
		return 1
	}

	cli.Run("test", strings.Fields(args), io.Discard, io.Discard)

	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &after); err != nil {
		return 1
	}

	_, _ = fmt.Fprintf(os.Stdout, "CORE %d %d %d %d\n", before.Cur, before.Max, after.Cur, after.Max)

	return 0
}

// measureCoreLimits runs each command in a copy of this test binary and
// keeps what it reports.
func measureCoreLimits() {
	for _, args := range []string{
		"",
		"version",
		"help",
		"frobnicate",
		"key list -store /nonexistent/keys",
		"key delete bot",
		"doctor -bogus",
	} {
		child := exec.CommandContext(context.Background(), os.Args[0])

		child.Env = append(os.Environ(), coreChild+"="+args)

		out, err := child.Output()

		line, _, _ := bytes.Cut(out, []byte("\n"))

		var softBefore, hardBefore, softAfter, hardAfter uint64

		count, _ := fmt.Sscanf(string(line), "CORE %d %d %d %d", &softBefore, &hardBefore, &softAfter, &hardAfter)
		if err != nil || count != 4 {
			coreLimits.failures = append(coreLimits.failures, fmt.Sprintf("the child for %q: %v: %q", args, err, out))

			continue
		}

		if hardBefore != 0 {
			coreLimits.shown = true
		}

		if softAfter != 0 || hardAfter != 0 {
			coreLimits.failures = append(coreLimits.failures, fmt.Sprintf(
				"after %q the core file limit is soft %d, hard %d (it was %d, %d)",
				args, softAfter, hardAfter, softBefore, hardBefore,
			))
		}
	}
}

// Every taciturn process ends with a core file limit of zero, soft and
// hard, whatever the command and whether or not it succeeds
// (docs/design.md, "Signing").
func TestNoCommandLeavesACoreFileLimit(t *testing.T) {
	t.Parallel()

	for _, failure := range coreLimits.failures {
		t.Error(failure)
	}

	if !coreLimits.shown {
		t.Skip("the limit is already zero, soft and hard, in this environment: nothing to show")
	}
}
