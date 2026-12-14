//go:build darwin && cgo

package enclave_test

import (
	"encoding/base64"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/forkcloser/taciturn/internal/enclave"
)

// The wrapped kind with its enclave key, on the hardware and from the
// signed bundle, as contract_test.go holds the enclave kind: these tests
// skip, saying so, where no enclave answers or the process carries no
// keychain access group.

// wrapped makes a wrapped key of the class and keeps its enclave key in
// the keychain under a label that leaves with the test.
func wrapped(t *testing.T, class enclave.Class) (name string, public, encrypted []byte) {
	t.Helper()

	name = label(t)

	key, err := enclave.GenerateWrapped(class)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}

	defer key.Close()

	if err = key.Store(name); err != nil {
		t.Fatalf("store: %v", err)
	}

	return name, key.Public(), key.Encrypted()
}

// A wrapped key is made, its enclave key kept under a label, and from then
// on the label, the public key and the encrypted key sign; without the
// enclave key, before it is stored or after it is deleted, nothing does.
func TestWrappedMakeStoreSignDelete(t *testing.T) {
	t.Parallel()
	requireKeychain(t)

	for _, class := range []enclave.Class{enclave.ClassAfterFirstUnlock, enclave.ClassWhenUnlocked} {
		name := label(t)

		key, err := enclave.GenerateWrapped(class)
		if err != nil {
			t.Fatalf("generate: %v", err)
		}

		public, encrypted := key.Public(), key.Encrypted()
		if len(public) != enclave.P521PointSize || len(encrypted) != enclave.WrappedSize {
			t.Fatalf("a public key of %d bytes and an encrypted key of %d", len(public), len(encrypted))
		}

		message := []byte("signed by a key the enclave key opened")

		if _, _, err = enclave.SignWrapped(name, public, encrypted, message); !errors.Is(err, enclave.ErrNotFound) {
			t.Fatalf("sign before the enclave key is stored: %v", err)
		}

		if err = key.Store(name); err != nil {
			t.Fatalf("store: %v", err)
		}

		key.Close()

		for range 2 {
			r, s, signErr := enclave.SignWrapped(name, public, encrypted, message)
			if signErr != nil {
				t.Fatalf("sign: %v", signErr)
			}

			if !verifies521(t, public, message, r, s) {
				t.Fatal("the signature does not verify")
			}
		}

		if err = enclave.Delete(name); err != nil {
			t.Fatalf("delete: %v", err)
		}

		if _, _, err = enclave.SignWrapped(name, public, encrypted, message); !errors.Is(err, enclave.ErrNotFound) {
			t.Fatalf("sign after the enclave key is deleted: %v", err)
		}
	}
}

// One wrapped key's parts do not open another's: an encrypted key under
// the label of another enclave key is not decrypted, and a key asked for
// under another's public half signs nothing.
func TestWrappedKeysDoNotMix(t *testing.T) {
	t.Parallel()
	requireKeychain(t)

	first, firstPublic, firstEncrypted := wrapped(t, enclave.ClassAfterFirstUnlock)
	second, secondPublic, secondEncrypted := wrapped(t, enclave.ClassAfterFirstUnlock)
	message := []byte("nothing signs this")

	if _, _, err := enclave.SignWrapped(first, firstPublic, secondEncrypted, message); err == nil ||
		errors.Is(err, enclave.ErrNotFound) {
		t.Fatalf("the second key's encrypted form under the first's label: %v", err)
	}

	_, _, err := enclave.SignWrapped(second, firstPublic, secondEncrypted, message)
	if !errors.Is(err, enclave.ErrMismatch) {
		t.Fatalf("the second key under the first's public half: %v", err)
	}

	_, _, err = enclave.SignWrapped(first, secondPublic, firstEncrypted, message)
	if !errors.Is(err, enclave.ErrMismatch) {
		t.Fatalf("the first key under the second's public half: %v", err)
	}

	r, s, err := enclave.SignWrapped(first, firstPublic, firstEncrypted, message)
	if err != nil || !verifies521(t, firstPublic, message, r, s) {
		t.Fatalf("the first key after the refusals: %v", err)
	}
}

// What the command line makes, the agent signs with: the enclave key is
// found, and the encrypted key opened, from another process entitled to
// the group.
func TestWrappedSignInAnotherProcess(t *testing.T) {
	t.Parallel()
	requireKeychain(t)

	name, public, encrypted := wrapped(t, enclave.ClassAfterFirstUnlock)
	message := []byte("across processes")

	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHelperSignWrappedInChild$")

	cmd.Env = append(os.Environ(),
		"TACITURN_HELPER_WRAPPED_LABEL="+name,
		"TACITURN_HELPER_PUBLIC="+base64.StdEncoding.EncodeToString(public),
		"TACITURN_HELPER_ENCRYPTED="+base64.StdEncoding.EncodeToString(encrypted),
		"TACITURN_HELPER_MESSAGE="+base64.StdEncoding.EncodeToString(message),
	)

	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("child: %v: %s", err, out)
	}

	line := strings.TrimSpace(strings.TrimPrefix(strings.SplitN(string(out), "\n", 2)[0], "SIG "))

	parts := strings.Split(line, " ")
	if len(parts) != 2 {
		t.Fatalf("child output %q", out)
	}

	rBytes, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}

	sBytes, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}

	if !verifies521(t, public, message, new(big.Int).SetBytes(rBytes), new(big.Int).SetBytes(sBytes)) {
		t.Fatal("the child's signature does not verify with the parent's public key")
	}
}

// TestHelperSignWrappedInChild is the child of
// TestWrappedSignInAnotherProcess: it signs with the wrapped key the
// environment gives, and prints r and s.
func TestHelperSignWrappedInChild(t *testing.T) {
	t.Parallel()

	name := os.Getenv("TACITURN_HELPER_WRAPPED_LABEL")
	if name == "" {
		t.Skip("not the child process")
	}

	var parts [3][]byte

	for i, variable := range []string{
		"TACITURN_HELPER_PUBLIC",
		"TACITURN_HELPER_ENCRYPTED",
		"TACITURN_HELPER_MESSAGE",
	} {
		value, err := base64.StdEncoding.DecodeString(os.Getenv(variable))
		if err != nil {
			t.Fatal(err)
		}

		parts[i] = value
	}

	r, s, err := enclave.SignWrapped(name, parts[0], parts[1], parts[2])
	if err != nil {
		t.Fatal(err)
	}

	// Printed first on standard output; the test runner's own lines follow.
	encode := base64.StdEncoding.EncodeToString

	_, _ = os.Stdout.WriteString("SIG " + encode(r.Bytes()) + " " + encode(s.Bytes()) + "\n")
}

// Without the enclave or the entitlement nothing of a wrapped key is made
// or signed with, and the package says which is missing.
func TestWrappedWithoutTheEnclave(t *testing.T) {
	t.Parallel()

	if _, err := enclave.AccessGroup(); err == nil && enclave.Available() {
		t.Skip("this process is entitled and the enclave answers")
	}

	point, private := p521Bytes(t)
	wrapping := standIn(t)
	encrypted := encryptTo(t, wrapping.Public(), private)

	_, _, err := enclave.SignWrapped("any", point, encrypted, []byte("m"))
	if !errors.Is(err, enclave.ErrUnavailable) {
		t.Fatalf("sign: %v", err)
	}

	if !enclave.Available() {
		if _, err := enclave.GenerateWrapped(enclave.ClassAfterFirstUnlock); !errors.Is(err, enclave.ErrUnavailable) {
			t.Fatalf("generate: %v", err)
		}
	}

	if _, err := enclave.GenerateWrapped(0); !errors.Is(err, enclave.ErrInvalid) {
		t.Fatalf("generate with no class: %v", err)
	}
}
