package cli_test

import (
	"encoding/base64"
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

const (
	kindEnclave = "enclave-p256"
	kindWrapped = "wrapped-p521"
)

// The key commands that reach the enclave and the keychain, on the
// hardware and from the signed bundle, for a key of each kind and for a
// rotation from each kind to the other: create, doctor's signature with
// every key, rotate named by the fingerprint, retire, delete. Every key the
// test makes leaves the keychain with it, whatever fails on the way.
func TestKeyLifecycleOnTheHardware(t *testing.T) {
	t.Parallel()

	if !enclave.Available() {
		t.Skip("no Secure Enclave reachable from this process")
	}

	if _, err := enclave.AccessGroup(); err != nil {
		t.Skipf("no keychain access group, the test binary is not in the signed bundle: %v", err)
	}

	for name, c := range map[string]struct {
		kind      string
		rotateTo  string
		successor string
	}{
		"an enclave key":                  {kindEnclave, "", kindEnclave},
		"a wrapped key":                   {kindWrapped, "", kindWrapped},
		"an enclave key to a wrapped one": {kindEnclave, kindWrapped, kindWrapped},
		"a wrapped key to an enclave one": {kindWrapped, kindEnclave, kindEnclave},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			lifecycle(t, c.kind, c.rotateTo, c.successor)
		})
	}
}

// algorithmOfKind is the algorithm a key of the kind speaks.
func algorithmOfKind(t *testing.T, kind string) string {
	t.Helper()

	switch kind {
	case kindEnclave:
		return protocol.AlgorithmECDSAP256
	case kindWrapped:
		return protocol.AlgorithmECDSAP521
	default:
		t.Fatalf("no such kind: %s", kind)

		return ""
	}
}

func lifecycle(t *testing.T, kind, rotateTo, successor string) {
	t.Helper()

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

	// A path entry that names a directory is taken, and said to admit
	// nobody: the store's parent is one.
	peers := "any,path=" + filepath.Dir(dir)

	code, out, errOut := run(t, "key", "create", "bot", "-store", dir, "-kind", kind, "-use", "locked", "-peers", peers)
	if code != 0 {
		t.Fatalf("create: exit %d: %s", code, errOut)
	}

	if strings.Count(errOut, "names a directory and admits nobody") != 1 {
		t.Fatalf("create with a directory as a peer: %s", errOut)
	}

	first := fingerprint.FindString(out)
	if first == "" || !strings.Contains(out, "created bot "+first+" (after-first-unlock)\n") {
		t.Fatalf("create: %s", out)
	}

	served(t, dir, "bot", first, kind)

	// Rotation named by the fingerprint: the successor takes the record's
	// name, not the argument, and the current key's kind unless told.
	rotate := []string{"key", "rotate", first, "-store", dir}
	if rotateTo != "" {
		rotate = append(rotate, "-kind", rotateTo)
	}

	code, out, errOut = run(t, rotate...)
	if code != 0 {
		t.Fatalf("rotate: exit %d: %s", code, errOut)
	}

	found := fingerprint.FindAllString(out, -1)
	if len(found) < 2 || found[0] == first || found[1] != first {
		t.Fatalf("rotate: %s", out)
	}

	second := found[0]

	if !strings.Contains(out, "bot is now "+second+" after-first-unlock;") ||
		!strings.Contains(out, "\n"+algorithmOfKind(t, successor)+" ") {
		t.Fatalf("rotate does not show the successor's class and its key as %s: %s", successor, out)
	}

	// Two algorithms served at once are the client's to accept, and the
	// command says so; one algorithm needs no such word.
	if said := strings.Contains(out, "PubkeyAcceptedAlgorithms"); said != (kind != successor) {
		t.Fatalf("rotate from %s to %s: %s", kind, successor, out)
	}

	// The key that gave up its name, as the rotation renamed it.
	old := regexp.MustCompile(`bot@\d{8}`).FindString(out)
	if old == "" {
		t.Fatalf("rotate: no name for the rotated key: %s", out)
	}

	served(t, dir, old, first, kind)
	served(t, dir, "bot", second, successor)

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

		gone(t, dir, key)
	}

	code, out, _ = run(t, "key", "list", "-store", dir, "-format", "ssh")
	if code != 0 || out != "" {
		t.Fatalf("list after the deletions: exit %d: %s", code, out)
	}
}

// served says the key under this name is of the kind in every place a
// command shows it, that its record holds what the kind holds, and that
// doctor signs with it: for either kind that is its enclave key found in
// the keychain under the fingerprint, and doing its part.
func served(t *testing.T, dir, name, fingerprint, kind string) {
	t.Helper()

	store, err := keystore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	record, err := store.Get(fingerprint)
	if err != nil {
		t.Fatalf("record of %s: %v", fingerprint, err)
	}

	algorithm := algorithmOfKind(t, kind)
	if record.Name != name || record.Algorithm() != algorithm ||
		(len(record.EncryptedKey) != 0) != (kind == kindWrapped) {
		t.Fatalf(
			"the record of %s is %s, %s, with %d bytes of encrypted key: not %s as %s",
			fingerprint, record.Name, record.Algorithm(), len(record.EncryptedKey), name, kind,
		)
	}

	code, out, errOut := run(t, "key", "show", fingerprint, "-store", dir)
	line := algorithm + " " + base64.StdEncoding.EncodeToString(record.PublicKey) + " " + name

	if code != 0 || !strings.Contains(out, kind) || !strings.Contains(out, line) {
		t.Fatalf("show %s: exit %d: %s %s", fingerprint, code, out, errOut)
	}

	// The agent is not this test's, so doctor exits 1; the key's line is
	// what is asked of it.
	_, out, _ = run(t, "doctor", "-store", dir, "-socket", filepath.Join(dir, "absent"))
	if !strings.Contains(out, "ok   key "+name+" "+fingerprint+"\n") {
		t.Fatalf("doctor does not sign with %s %s:\n%s", name, fingerprint, out)
	}
}

// gone says the record with this fingerprint is deleted and the keychain
// holds no key under it.
func gone(t *testing.T, dir, fingerprint string) {
	t.Helper()

	store, err := keystore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	if _, err = store.Get(fingerprint); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("record of %s after its deletion: %v", fingerprint, err)
	}

	// The label alone decides here: any well-formed point will do.
	_, err = enclave.Load(fingerprint, append([]byte{4}, make([]byte, enclave.PointSize-1)...))
	if !errors.Is(err, enclave.ErrNotFound) {
		t.Fatalf("keychain item of %s after its deletion: %v", fingerprint, err)
	}
}

// The names of the sandbox procedure (README, "The sandbox, by hand"): the
// step to run, and the store of the keys the procedure leaves in the
// keychain between its steps, which outlives each run.
const (
	sandboxStep  = "TACITURN_SANDBOX"
	sandboxStore = "TACITURN_SANDBOX_STORE"
)

// sandboxKeys are the keys the procedure leaves, one of each kind: the
// name of each and its kind.
func sandboxKeys() map[string]string {
	return map[string]string{"sandboxed": kindEnclave, "sandboxed-wrapped": kindWrapped}
}

// What a session's sandbox stops, in three runs of this test from the
// lane's signed bundle (docs/design.md F26, decision 26). "make", outside
// any sandbox, makes a key of each kind and leaves them in the keychain.
// "inside", from a session's sandbox, shows this binary signs with neither
// and deletes neither's item nor record, in a store it can write. "remove",
// outside again, finds each key where it was left, signs with it and
// deletes it. Without a step it is skipped: nothing here can put a process
// in a sandbox.
func TestSandboxByHand(t *testing.T) { //nolint:tparallel // the remove step's keys share a store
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

		for name, kind := range sandboxKeys() {
			code, out, errOut := run(
				t,
				"key",
				"create",
				name,
				"-store",
				dir,
				"-kind",
				kind,
				"-use",
				"locked",
				"-peers",
				"any",
			)
			if code != 0 {
				t.Fatalf("create (a key left by an earlier run goes with the remove step): exit %d: %s", code, errOut)
			}

			t.Logf("left in the keychain for the inside step: %s", out)
		}
	case "inside":
		sandboxInside(t, dir)
	case "remove":
		if !enclave.Available() {
			t.Fatal("no Secure Enclave reachable: the remove step runs outside any sandbox")
		}

		// Each key in a test of its own: one that is missing, or that fails,
		// does not keep the other from being removed. One after the other:
		// they share the store, and doctor signs with every key in it.
		for name, kind := range sandboxKeys() {
			t.Run(name, func(t *testing.T) {
				record := sandboxRecord(t, dir, name)

				// The key is where the make step left it, and signs: the
				// inside step did not delete it, and nothing else did.
				served(t, dir, name, record.Fingerprint, kind)

				code, _, errOut := run(t, "key", "delete", name, "-store", dir, "-yes")
				if code != 0 || errOut != "" {
					t.Fatalf("delete %s: exit %d: %s", name, code, errOut)
				}

				gone(t, dir, record.Fingerprint)
			})
		}
	default:
		t.Fatalf("%s is make, inside or remove, got %q", sandboxStep, step)
	}
}

// sandboxInside is the step run from a session's sandbox, for each key.
func sandboxInside(t *testing.T, dir string) {
	t.Helper()

	if enclave.Available() {
		t.Fatal("the enclave answers: this process is not in a session's sandbox, the step shows nothing")
	}

	for name, kind := range sandboxKeys() {
		record := sandboxRecord(t, dir, name)

		err := sandboxSign(t, record, kind)
		if err == nil {
			t.Fatalf("the sandbox signed with %s %s", name, record.Fingerprint)
		}

		if !errors.Is(err, enclave.ErrUnavailable) {
			t.Fatalf("signing with %s %s: %v, want %v", name, record.Fingerprint, err, enclave.ErrUnavailable)
		}

		t.Logf("%s: no signature: %v", name, err)

		// The store is this process's to write: what refuses the deletion
		// below is not the file system.
		code, _, errOut := run(t, "key", "sshsig", name, "-store", dir, "-namespace", "sandbox")
		if code != 0 {
			t.Fatalf("the store is not writable from here, the step shows nothing: exit %d: %s", code, errOut)
		}

		before := tree(t, dir)

		code, out, errOut := run(t, "key", "delete", name, "-store", dir, "-yes")
		if code != 1 || out != "" || !strings.Contains(errOut, "is not deleted, nor its record") {
			t.Fatalf("delete of %s from the sandbox: exit %d: %q %q", name, code, out, errOut)
		}

		if after := tree(t, dir); !maps.Equal(before, after) {
			t.Fatalf("delete of %s from the sandbox changed the store:\n%v\nwas\n%v", name, after, before)
		}

		t.Logf("%s: delete refused: %s", name, strings.TrimSpace(errOut))
	}
}

// sandboxSign asks for what the agent asks for to sign with a key of the
// kind, and returns the error: for an enclave key the reference Load
// gives, with no signature asked once it is given; for a wrapped key the
// signature itself, whose first step is the reference to its enclave key.
func sandboxSign(t *testing.T, record keystore.Record, kind string) error {
	t.Helper()

	algorithm, point, err := protocol.ECDSAPublicKeyPoint(record.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	if algorithm != algorithmOfKind(t, kind) {
		t.Fatalf("%s is a %s key, the make step makes it %s", record.Name, algorithm, kind)
	}

	if kind == kindWrapped {
		_, _, err = enclave.SignWrapped(record.Fingerprint, point, record.EncryptedKey, []byte("from the sandbox"))

		return err
	}

	key, err := enclave.Load(record.Fingerprint, point)
	if err == nil {
		key.Close()
	}

	return err
}

// sandboxRecord is the record of a key the make step left.
func sandboxRecord(t *testing.T, dir, name string) keystore.Record {
	t.Helper()

	store, err := keystore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	record, err := store.Lookup(name)
	if err != nil {
		t.Fatalf("no key %s from the make step in %s: %v", name, dir, err)
	}

	return record
}
