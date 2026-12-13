package agent_test

import (
	"bytes"
	"testing"

	"github.com/forkcloser/taciturn/internal/agent"
	"github.com/forkcloser/taciturn/internal/enclave"
	"github.com/forkcloser/taciturn/internal/policy"
	"github.com/forkcloser/taciturn/internal/protocol"
)

// The allowed path, end to end, on the hardware and from the signed
// bundle, for a key of each kind: made, its enclave key stored in the
// keychain under the fingerprint of the key the agent serves, its record
// written, served, bound, signed for, and the signature verified by
// x/crypto against the public key the agent listed.
func TestSignEndToEnd(t *testing.T) {
	t.Parallel()
	requireHardware(t)

	made, err := enclave.Generate(enclave.ClassAfterFirstUnlock)
	if err != nil {
		t.Fatal(err)
	}

	defer made.Close()

	public, err := protocol.ECDSAP256PublicKey(made.Public())
	if err != nil {
		t.Fatal(err)
	}

	signEndToEnd(t, public, nil, made.Store)
}

func TestSignEndToEndWithAWrappedKey(t *testing.T) {
	t.Parallel()
	requireHardware(t)

	made, err := enclave.GenerateWrapped(enclave.ClassAfterFirstUnlock)
	if err != nil {
		t.Fatal(err)
	}

	defer made.Close()

	public, err := protocol.ECDSAPublicKey(protocol.AlgorithmECDSAP521, made.Public())
	if err != nil {
		t.Fatal(err)
	}

	signEndToEnd(t, public, made.Encrypted(), made.Store)
}

func requireHardware(t *testing.T) {
	t.Helper()

	if !enclave.Available() {
		t.Skip("no Secure Enclave reachable from this process")
	}

	if _, err := enclave.AccessGroup(); err != nil {
		t.Skipf("no keychain access group, the test binary is not in the signed bundle: %v", err)
	}
}

// signEndToEnd serves the key whose public blob and, for a wrapped key,
// encrypted key are given, once keep has put its enclave key in the
// keychain under the label it is handed.
func signEndToEnd(t *testing.T, public, encrypted []byte, keep func(label string) error) {
	t.Helper()

	r, log := logged(t, agent.Config{})
	h := newHost(t)

	record := botKey(t, "bot", github(h))
	record.PublicKey = public
	record.Fingerprint = protocol.Fingerprint(public)
	record.EncryptedKey = encrypted

	err := keep(record.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = enclave.Delete(record.Fingerprint) })

	if err = r.store.Create(record); err != nil {
		t.Fatal(err)
	}

	client := r.client(t)

	keys, err := client.List()
	if err != nil || len(keys) != 1 || !bytes.Equal(keys[0].Marshal(), public) {
		t.Fatalf("list: %v %v", keys, err)
	}

	if keys[0].Type() != record.Algorithm() {
		t.Fatalf("the key is listed as %s, and its record says %s", keys[0].Type(), record.Algorithm())
	}

	if _, err = client.Extension(protocol.ExtensionSessionBind, h.bind(t, sessionID(), false)); err != nil {
		t.Fatal(err)
	}

	data := userauth(sessionID(), "git", public)

	signature, err := client.Sign(keys[0], data)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	if signature.Format != record.Algorithm() {
		t.Fatalf("a signature in the form %s from a key that speaks %s", signature.Format, record.Algorithm())
	}

	if err = keys[0].Verify(data, signature); err != nil {
		t.Fatalf("the agent's signature does not verify: %v", err)
	}

	// The listing, the binding and the signature: the third record is the
	// allowed one, with no error on it.
	allowed := log.last(t, 3)
	expect(t, allowed, map[string]any{
		"outcome": "allow", "request": "sign", "rule": policy.RuleAllowedAuth,
		"key": record.Fingerprint, "name": "bot", "data": "userauth", "user": "git",
	})

	if _, failed := allowed["error"]; failed {
		t.Fatalf("an allowed signature with an error on record: %v", allowed)
	}

	if _, err = client.Sign(keys[0], userauth(sessionID(), "root", public)); err == nil {
		t.Fatal("signed for another user")
	}

	// sshsig, on a fresh, unbound connection.
	fresh := r.client(t)

	sig, err := fresh.Sign(keys[0], sshsig("git"))
	if err != nil {
		t.Fatalf("sshsig: %v", err)
	}

	if err = keys[0].Verify(sshsig("git"), sig); err != nil {
		t.Fatalf("the sshsig signature does not verify: %v", err)
	}

	if _, err = fresh.Sign(keys[0], sshsig("file")); err == nil {
		t.Fatal("signed in another namespace")
	}
}
