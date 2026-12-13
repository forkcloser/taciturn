package cli_test

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/forkcloser/taciturn/internal/enclave"
	"github.com/forkcloser/taciturn/internal/keystore"
	"github.com/forkcloser/taciturn/internal/protocol"
)

// The key commands that reach the enclave and the keychain, on the
// hardware and from the signed bundle: create, rotate named by the
// fingerprint, retire, delete. Every key the test makes leaves the keychain
// with it, whatever fails on the way.
func TestKeyLifecycleOnTheHardware(t *testing.T) {
	t.Parallel()

	if !enclave.Available() {
		t.Skip("no Secure Enclave reachable from this process")
	}

	if _, err := enclave.AccessGroup(); err != nil {
		t.Skipf("no keychain access group, the test binary is not in the signed bundle: %v", err)
	}

	dir := filepath.Join(t.TempDir(), "keys")

	t.Cleanup(func() {
		store, err := keystore.Open(dir)
		if err != nil {
			return
		}

		records, err := store.List()
		if err != nil {
			return
		}

		for _, record := range records {
			_ = enclave.Delete(record.Fingerprint)
		}
	})

	fingerprint := regexp.MustCompile(`SHA256:[A-Za-z0-9+/]{43}`)

	code, out, errOut := run(t, "key", "create", "bot", "-store", dir, "-use", "locked", "-peers", "any")
	if code != 0 {
		t.Fatalf("create: exit %d: %s", code, errOut)
	}

	first := fingerprint.FindString(out)
	if first == "" || !strings.Contains(out, "created bot "+first) {
		t.Fatalf("create: %s", out)
	}

	inKeychain(t, dir, first, true)

	// Rotation named by the fingerprint: the successor takes the record's
	// name, not the argument.
	code, out, errOut = run(t, "key", "rotate", first, "-store", dir)
	if code != 0 {
		t.Fatalf("rotate: exit %d: %s", code, errOut)
	}

	found := fingerprint.FindAllString(out, -1)
	if len(found) < 2 || found[0] == first || found[1] != first {
		t.Fatalf("rotate: %s", out)
	}

	second := found[0]

	// The key that gave up its name, as the rotation renamed it.
	old := regexp.MustCompile(`bot@\d{8}`).FindString(out)
	if old == "" {
		t.Fatalf("rotate: no name for the rotated key: %s", out)
	}

	inKeychain(t, dir, second, true)

	code, out, _ = run(t, "key", "list", "-store", dir, "-format", "ssh")
	if code != 0 || strings.Count(out, "\n") != 2 || !strings.Contains(out, " bot\n") ||
		!strings.Contains(out, " bot@") {
		t.Fatalf("list after the rotation: exit %d: %s", code, out)
	}

	code, out, errOut = run(t, "key", "retire", old, "-store", dir)
	if code != 0 || !strings.Contains(out, "retired "+old) {
		t.Fatalf("retire: exit %d: %s %s", code, out, errOut)
	}

	for name, key := range map[string]string{old: first, "bot": second} {
		code, _, errOut = run(t, "key", "delete", name, "-store", dir, "-yes")
		if code != 0 || errOut != "" {
			t.Fatalf("delete %s: exit %d: %s", name, code, errOut)
		}

		inKeychain(t, dir, key, false)
	}

	code, out, _ = run(t, "key", "list", "-store", dir, "-format", "ssh")
	if code != 0 || out != "" {
		t.Fatalf("list after the deletions: exit %d: %s", code, out)
	}
}

// inKeychain says the keychain holds, or no longer holds, the key of the
// record with this fingerprint.
func inKeychain(t *testing.T, dir, fingerprint string, want bool) {
	t.Helper()

	store, err := keystore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	record, err := store.Get(fingerprint)

	switch {
	case want && err != nil:
		t.Fatalf("record of %s: %v", fingerprint, err)
	case !want:
		if !errors.Is(err, keystore.ErrNotFound) {
			t.Fatalf("record of %s after its deletion: %v", fingerprint, err)
		}

		// The label alone decides here: any well-formed point will do.
		_, err = enclave.Load(fingerprint, append([]byte{4}, make([]byte, enclave.PointSize-1)...))
		if !errors.Is(err, enclave.ErrNotFound) {
			t.Fatalf("keychain item of %s after its deletion: %v", fingerprint, err)
		}

		return
	}

	point, err := protocol.ECDSAP256PublicKeyPoint(record.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	key, err := enclave.Load(fingerprint, point)
	if err != nil {
		t.Fatalf("keychain item of %s: %v", fingerprint, err)
	}

	key.Close()
}

// The names of the sandbox procedure (README, "The sandbox, by hand"): the
// step to run, and the store of the key the procedure leaves in the
// keychain between its steps, which outlives each run.
const (
	sandboxStep  = "TACITURN_SANDBOX"
	sandboxStore = "TACITURN_SANDBOX_STORE"
	sandboxKey   = "sandboxed"
)

// What a session's sandbox stops, in three runs of this test from the
// lane's signed bundle (docs/design.md F26, decision 26). "make", outside
// any sandbox, makes a key and leaves it in the keychain. "inside", from a
// session's sandbox, shows this binary is given no reference to the key
// and deletes neither its item nor its record, in a store it can write.
// "remove", outside again, finds the key where it was left and deletes it.
// Without a step it is skipped: nothing here can put a process in a
// sandbox.
func TestSandboxByHand(t *testing.T) {
	t.Parallel()

	step, dir := os.Getenv(sandboxStep), os.Getenv(sandboxStore)
	if step == "" {
		t.Skipf("by hand: %s names the step (README)", sandboxStep)
	}

	if !filepath.IsAbs(dir) {
		t.Fatalf("%s must be the absolute path of the procedure's store, got %q", sandboxStore, dir)
	}

	if _, err := enclave.AccessGroup(); err != nil {
		t.Fatalf("this test binary is not in the signed bundle, the step shows nothing: %v", err)
	}

	switch step {
	case "make":
		if !enclave.Available() {
			t.Fatal("no Secure Enclave reachable: the make step runs outside any sandbox")
		}

		code, out, errOut := run(t, "key", "create", sandboxKey, "-store", dir, "-use", "locked", "-peers", "any")
		if code != 0 {
			t.Fatalf("create (a key left by an earlier run goes with the remove step): exit %d: %s", code, errOut)
		}

		t.Logf("left in the keychain for the inside step: %s", out)
	case "inside":
		sandboxInside(t, dir)
	case "remove":
		if !enclave.Available() {
			t.Fatal("no Secure Enclave reachable: the remove step runs outside any sandbox")
		}

		record := sandboxRecord(t, dir)

		// The key is where the make step left it: the inside step did
		// not delete it, and nothing else did.
		inKeychain(t, dir, record.Fingerprint, true)

		code, _, errOut := run(t, "key", "delete", sandboxKey, "-store", dir, "-yes")
		if code != 0 || errOut != "" {
			t.Fatalf("delete: exit %d: %s", code, errOut)
		}

		inKeychain(t, dir, record.Fingerprint, false)
	default:
		t.Fatalf("%s is make, inside or remove, got %q", sandboxStep, step)
	}
}

// sandboxInside is the step run from a session's sandbox.
func sandboxInside(t *testing.T, dir string) {
	t.Helper()

	if enclave.Available() {
		t.Fatal("the enclave answers: this process is not in a session's sandbox, the step shows nothing")
	}

	record := sandboxRecord(t, dir)

	point, err := protocol.ECDSAP256PublicKeyPoint(record.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	// No reference, so no signature: the agent signs with what Load gives.
	key, err := enclave.Load(record.Fingerprint, point)
	if err == nil {
		key.Close()
		t.Fatalf("the sandbox was given a reference to %s", record.Fingerprint)
	}

	if !errors.Is(err, enclave.ErrUnavailable) {
		t.Fatalf("load of %s: %v, want %v", record.Fingerprint, err, enclave.ErrUnavailable)
	}

	t.Logf("load refused: %v", err)

	// The store is this process's to write: what refuses the deletion
	// below is not the file system.
	code, _, errOut := run(t, "key", "sshsig", sandboxKey, "-store", dir, "-namespace", "sandbox")
	if code != 0 {
		t.Fatalf("the store is not writable from here, the step shows nothing: exit %d: %s", code, errOut)
	}

	before := tree(t, dir)

	code, out, errOut := run(t, "key", "delete", sandboxKey, "-store", dir, "-yes")
	if code != 1 || out != "" || !strings.Contains(errOut, "is not deleted, nor its record") {
		t.Fatalf("delete from the sandbox: exit %d: %q %q", code, out, errOut)
	}

	if after := tree(t, dir); !maps.Equal(before, after) {
		t.Fatalf("delete from the sandbox changed the store:\n%v\nwas\n%v", after, before)
	}

	t.Logf("delete refused: %s", strings.TrimSpace(errOut))
}

// sandboxRecord is the record of the key the make step left.
func sandboxRecord(t *testing.T, dir string) keystore.Record {
	t.Helper()

	store, err := keystore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	record, err := store.Lookup(sandboxKey)
	if err != nil {
		t.Fatalf("no key from the make step in %s: %v", dir, err)
	}

	return record
}
