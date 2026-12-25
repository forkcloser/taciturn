// The contract of package cli, through Run alone: the exit codes (0 done,
// 1 refused or failed, 2 usage), the key commands over a store of the
// test's making, the allowed-signers line, the known_hosts reading, the
// audit log rendering. What needs the enclave and the keychain (create,
// rotate, delete of a real key) is hardware_test.go, on the hardware lane;
// here, in the sandbox, those commands fail at the enclave, which the tests
// assert. What needs launchd (install, status) is exercised on the machine.
package cli_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/forkcloser/taciturn/internal/cli"
	"github.com/forkcloser/taciturn/internal/enclave"
	"github.com/forkcloser/taciturn/internal/keystore"
	"github.com/forkcloser/taciturn/internal/policy"
	"github.com/forkcloser/taciturn/internal/protocol"
)

func run(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()

	var out, errOut bytes.Buffer

	code = cli.Run("test", args, &out, &errOut)

	return code, out.String(), errOut.String()
}

// seed puts a key in a fresh store without the enclave: a real P-256
// public key and a blob that is not the enclave's.
func seed(t *testing.T, name string) (string, keystore.Record) {
	t.Helper()

	dir := filepath.Join(t.TempDir(), "keys")

	store, err := keystore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	point, err := private.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	public, err := protocol.ECDSAP256PublicKey(point)
	if err != nil {
		t.Fatal(err)
	}

	record := keystore.Record{
		Fingerprint: protocol.Fingerprint(public),
		Name:        name,
		PublicKey:   public,
		Class:       keystore.ClassAfterFirstUnlock,
		Created:     time.Date(2026, time.October, 12, 16, 30, 0, 0, time.UTC),
		Policy:      policy.Policy{Peers: []string{policy.PeerAny}},
	}

	if err := store.Create(record); err != nil {
		t.Fatal(err)
	}

	return dir, record
}

// deleteSeeded runs key delete on a key seed made, which has no keychain
// item, and checks what the process is owed (docs/design.md decision 26).
// One the keychain serves, the hardware lane's, is told there was no item
// and loses the record; any other is refused the question and deletes
// nothing. It says whether the record went.
func deleteSeeded(t *testing.T, store, name, key string) bool {
	t.Helper()

	code, out, errOut := run(t, "key", "delete", key, "-store", store, "-yes")

	if _, err := enclave.AccessGroup(); err == nil {
		if code != 0 || !strings.Contains(out, "deleted "+name+" ") ||
			!strings.Contains(errOut, "was not in the keychain") {
			t.Fatalf("delete of a key with no keychain item: exit %d: %q %q", code, out, errOut)
		}

		if code, _, _ = run(t, "key", "show", key, "-store", store); code != 1 {
			t.Fatalf("show after delete: exit %d", code)
		}

		return true
	}

	if code != 1 || out != "" || !strings.Contains(errOut, "is not deleted, nor its record") {
		t.Fatalf("delete without the keychain: exit %d: %q %q", code, out, errOut)
	}

	if code, _, errOut = run(t, "key", "show", key, "-store", store); code != 0 {
		t.Fatalf("the record after a refused delete: exit %d: %s", code, errOut)
	}

	return false
}

// seedWrapped puts a wrapped key in a fresh store without the enclave: a
// real P-521 public key, and for its encrypted key bytes no enclave key
// decrypts.
func seedWrapped(t *testing.T, name string) (string, keystore.Record) {
	t.Helper()

	dir := filepath.Join(t.TempDir(), "keys")

	store, err := keystore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	private, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	point, err := private.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	public, err := protocol.ECDSAPublicKey(protocol.AlgorithmECDSAP521, point)
	if err != nil {
		t.Fatal(err)
	}

	record := keystore.Record{
		Fingerprint:  protocol.Fingerprint(public),
		Name:         name,
		PublicKey:    public,
		EncryptedKey: bytes.Repeat([]byte{0xA5}, 280),
		Class:        keystore.ClassAfterFirstUnlock,
		Created:      time.Date(2026, time.December, 13, 9, 0, 0, 0, time.UTC),
		Policy:       policy.Policy{Peers: []string{policy.PeerAny}},
	}

	if err := store.Create(record); err != nil {
		t.Fatal(err)
	}

	return dir, record
}

func TestExitCodes(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		args []string
		code int
	}{
		"no arguments":        {nil, 2},
		"unknown command":     {[]string{"frobnicate"}, 2},
		"help":                {[]string{"help"}, 0},
		"version":             {[]string{"version"}, 0},
		"key without command": {[]string{"key"}, 2},
		"key unknown":         {[]string{"key", "frobnicate"}, 2},
		"key create no name":  {[]string{"key", "create"}, 1},
		"key create bad flag": {[]string{"key", "create", "bot", "-bogus"}, 2},
		"key delete no yes":   {[]string{"key", "delete", "bot", "-store", t.TempDir()}, 1},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if code, _, _ := run(t, c.args...); code != c.code {
				t.Fatalf("%v: exit %d, want %d", c.args, code, c.code)
			}
		})
	}
}

// TestWithoutAHomeDirectory: a command that needs the default locations
// fails, saying there is no home directory, and writes nothing. It sets the
// process's environment, so it is not parallel.
func TestWithoutAHomeDirectory(t *testing.T) {
	t.Setenv("HOME", "")

	code, stdout, stderr := run(t, "key", "list")
	if code != 1 || stdout != "" || !strings.Contains(stderr, "no home directory") {
		t.Errorf("key list without a home directory: exit %d, stdout %q, stderr %q; want 1, nothing, and the reason",
			code, stdout, stderr)
	}
}

func TestVersion(t *testing.T) {
	t.Parallel()

	_, out, _ := run(t, "version")
	if out != "taciturn test\n" {
		t.Fatalf("%q", out)
	}
}

func TestListAndShow(t *testing.T) {
	t.Parallel()

	store, record := seed(t, "bot")

	code, out, _ := run(t, "key", "list", "-store", store, "-format", "ssh")
	if code != 0 ||
		out != protocol.AlgorithmECDSAP256+" "+base64.StdEncoding.EncodeToString(record.PublicKey)+" bot\n" {
		t.Fatalf("exit %d: %q", code, out)
	}

	code, out, _ = run(t, "key", "list", "-store", store, "-format", "json")
	if code != 0 || !strings.Contains(out, record.Fingerprint) || !strings.Contains(out, "after-first-unlock") {
		t.Fatalf("exit %d: %s", code, out)
	}

	code, out, _ = run(t, "key", "show", "bot", "-store", store)
	if code != 0 || !strings.Contains(out, record.Fingerprint) || !strings.Contains(out, "enclave-p256") {
		t.Fatalf("exit %d: %s", code, out)
	}

	code, _, errOut := run(t, "key", "show", "nobody", "-store", store)
	if code != 1 || !strings.Contains(errOut, "not found") {
		t.Fatalf("exit %d: %s", code, errOut)
	}

	code, out, _ = run(t, "key", "list", "-store", filepath.Join(t.TempDir(), "empty"), "-format", "ssh")
	if code != 0 || out != "" {
		t.Fatalf("empty store: exit %d: %q", code, out)
	}
}

func TestPolicyEdits(t *testing.T) {
	t.Parallel()

	store, _ := seed(t, "bot")

	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	hostLine := "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"
	otherLine := "[other.example]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"

	if err := os.WriteFile(knownHosts, []byte("# comment\n"+hostLine+otherLine), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := run(
		t,
		"key",
		"allow",
		"bot",
		"-store",
		store,
		"-user",
		"git",
		"-host",
		"github.com",
		"-known-hosts",
		knownHosts,
	)
	if code != 0 || !strings.Contains(out, "github.com as git (1 host keys)") {
		t.Fatalf("allow: exit %d: %s %s", code, out, errOut)
	}

	code, _, errOut = run(
		t,
		"key",
		"allow",
		"bot",
		"-store",
		store,
		"-user",
		"git",
		"-host",
		"nowhere.example",
		"-known-hosts",
		knownHosts,
	)
	if code != 1 || !strings.Contains(errOut, "no host keys") {
		t.Fatalf("allow unknown host: exit %d: %s", code, errOut)
	}

	code, _, errOut = run(t, "key", "allow", "bot", "-store", store, "-user", "git")
	if code != 1 || !strings.Contains(errOut, "missing argument") {
		t.Fatalf("allow without host: exit %d: %s", code, errOut)
	}

	code, out, _ = run(t, "key", "sshsig", "bot", "-store", store, "-namespace", "git")
	if code != 0 || !strings.Contains(out, "signs in: git") {
		t.Fatalf("sshsig: exit %d: %s", code, out)
	}

	code, out, _ = run(t, "key", "show", "bot", "-store", store, "-format", "json")
	if code != 0 || !strings.Contains(out, "git@github.com (1 host keys)") || !strings.Contains(out, `"git"`) {
		t.Fatalf("show after edits: %s", out)
	}

	code, out, _ = run(t, "key", "sshsig", "bot", "-store", store, "-namespace", "git", "-remove")
	if code != 0 || strings.Contains(out, "git") {
		t.Fatalf("sshsig remove: exit %d: %s", code, out)
	}

	code, out, _ = run(t, "key", "disallow", "bot", "-store", store, "-host", "github.com")
	if code != 0 || !strings.Contains(out, "no longer") {
		t.Fatalf("disallow: exit %d: %s", code, out)
	}

	code, out, _ = run(t, "key", "show", "bot", "-store", store, "-format", "json")
	if code != 0 || strings.Contains(out, "github.com") {
		t.Fatalf("show after disallow: %s", out)
	}
}

// key allow reads a known_hosts file line by line: the host's plain,
// hashed and bracketed entries are its keys; a marker line is not; a line
// that cannot be read hides none after it, and is reported when it is the
// host's own. A hash beside other entries names nobody, as for ssh, whether
// it comes first or after, and the line is reported. So is a certificate
// authority's line that covers the host.
func TestKnownHostsReading(t *testing.T) {
	t.Parallel()

	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

	// Another key, under names that only begin as plain.example does or
	// that it begins with: neither is plain.example's.
	other, _ := hostKey(t)

	store, _ := seed(t, "bot")
	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	lines := []string{
		"broken.example ssh-ed25519 not-base64",
		"plain.example " + key,
		"plain.example.other " + other,
		"plain.exampl " + other,
		knownhosts.HashHostname("hashed.example") + " " + key,
		"[ported.example]:2222 " + key,
		"@cert-authority marked.example " + key,
		"mixed.example ssh-unknown AAAA",
		"mixed.example,other.example " + key,
		"unreadable.example ssh-unknown AAAA",
		"@revoked mixed.example ssh-unknown AAAA",
		knownhosts.HashHostname("first.example") + ",beside.example " + key,
		"before.example," + knownhosts.HashHostname("after.example") + " " + key,
		"@cert-authority *.both.example " + key,
		"host.both.example " + key,
		"back.example,!back.example " + key,
		"!*.wide.example,host.wide.example " + key,
		"[some.example]:22,[some.example]:2222,![some.example]:22 " + key,
		"kept.example,!else.example " + key,
	}

	if err := os.WriteFile(knownHosts, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	allow := func(host string) (int, string, string) {
		return run(t, "key", "allow", "bot", "-store", store, "-user", "git", "-host", host, "-known-hosts", knownHosts)
	}

	for _, host := range []string{
		"plain.example", "hashed.example", "ported.example", "[ported.example]:2222", "other.example",
		"before.example", "[some.example]:2222", "kept.example",
	} {
		code, out, errOut := allow(host)
		if code != 0 || !strings.Contains(out, host+" as git (1 host keys)") || errOut != "" {
			t.Fatalf("allow %s: exit %d: %s %s", host, code, out, errOut)
		}
	}

	// Its unreadable key is reported, once; its unreadable marker line,
	// which was never a host key, is not.
	code, out, errOut := allow("mixed.example")
	if code != 0 || !strings.Contains(out, "(1 host keys)") || !strings.Contains(errOut, "line 8") ||
		strings.Count(errOut, "left out") != 1 {
		t.Fatalf("a host with one readable and one unreadable key: exit %d: %s %s", code, out, errOut)
	}

	// A host with a key of its own and an authority over it: the key is
	// taken, and the authority's line is told.
	code, out, errOut = allow("host.both.example")
	if code != 0 || !strings.Contains(out, "(1 host keys)") ||
		!strings.Contains(errOut, "line 14 is a certificate authority's") {
		t.Fatalf("a host with a key and an authority: exit %d: %s %s", code, out, errOut)
	}

	for host, reason := range map[string]string{
		"marked.example":     "line 7 is a certificate authority's, and host certificates are not supported",
		"broken.example":     "line 1",
		"unreadable.example": "line 10",
		"hashed":             "no host keys",
		"absent.example":     "no host keys",
		// ssh reads line 12 as one hashed name, which no host has, and the
		// hash on line 13 as a pattern, which no name matches.
		"first.example":  "line 12 names the host by a hash beside other entries",
		"beside.example": "no host keys",
		"after.example":  "line 13 names the host by a hash beside other entries",
		// A '!' pattern that matches the name decides, wherever it stands.
		"back.example":      "line 16 names the host and holds it under a '!' too",
		"host.wide.example": "line 17 names the host and holds it under a '!' too",
		"[some.example]:22": "line 18 names the host and holds it under a '!' too",
	} {
		code, _, errOut = allow(host)
		if code != 1 || !strings.Contains(errOut, "no host keys") || !strings.Contains(errOut, reason) {
			t.Fatalf("allow %s: exit %d: %s", host, code, errOut)
		}
	}
}

// hashedUnder is a host name hashed as known_hosts writes one, under a salt
// of any length: "|1|", the salt and the HMAC-SHA1 of the name under it.
func hashedUnder(salt []byte, host string) (encodedSalt, encodedHash string) {
	mac := hmac.New(sha1.New, salt)
	mac.Write([]byte(host))

	return base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// spareBit is twenty bytes of base64 with a bit set that carries nothing:
// the same bytes to a decoder, and not what an encoder writes.
func spareBit(t *testing.T, encoded string) string {
	t.Helper()

	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

	last := strings.Index(encoded, "=") - 1
	if last < 0 {
		t.Fatalf("%q has no padding, so no spare bit", encoded)
	}

	other := encoded[:last] + string(alphabet[strings.IndexByte(alphabet, encoded[last])|1]) + encoded[last+1:]

	before, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}

	after, err := base64.StdEncoding.DecodeString(other)
	if err != nil || !bytes.Equal(before, after) || other == encoded {
		t.Fatalf("%q is not %q with a spare bit set: %v", other, encoded, err)
	}

	return other
}

// A host field ssh does not read as the host's gives `key allow` no key,
// each of these checked against `ssh-keygen -l -F host.example -f FILE` of
// OpenSSH 10.3p1 and 10.6p2: a hash or a salt that decodes to the right
// bytes and is not written as ssh writes it, a salt that is not twenty
// bytes, and a field with a pattern of 1023 bytes or more, the '!' not
// counted. The four beneath are read by ssh, and here: they stand one byte
// short of each bound.
func TestKnownHostsLinesSSHDoesNotRead(t *testing.T) {
	t.Parallel()

	const (
		key  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
		host = "host.example"
	)

	salted := func(length int) string {
		salt, hash := hashedUnder(bytes.Repeat([]byte{7}, length), host)

		return "|1|" + salt + "|" + hash
	}
	salt, hash := hashedUnder(bytes.Repeat([]byte{7}, sha1.Size), host)
	long, short := strings.Repeat("x", 1023), strings.Repeat("x", 1022)

	const tooLong = "line 1 names the host beside a pattern too long for ssh"

	for name, test := range map[string]struct {
		field, reason string
		taken         bool
	}{
		"a hash with a spare bit":             {field: "|1|" + salt + "|" + spareBit(t, hash)},
		"a salt with a spare bit":             {field: "|1|" + spareBit(t, salt) + "|" + hash},
		"no salt":                             {field: salted(0)},
		"a salt of eight bytes":               {field: salted(8)},
		"a salt of thirty-two bytes":          {field: salted(32)},
		"a long pattern after the host":       {field: host + "," + long, reason: tooLong},
		"a long pattern before the host":      {field: long + "," + host, reason: tooLong},
		"a long pattern under a ! after":      {field: host + ",!" + long, reason: tooLong},
		"a long pattern under a ! before":     {field: "!" + long + "," + host, reason: tooLong},
		"the hash as ssh writes it":           {field: salted(sha1.Size), taken: true},
		"a pattern one byte short":            {field: host + "," + short, taken: true},
		"a pattern one byte short under a !":  {field: host + ",!" + short, taken: true},
		"a pattern one byte short, before it": {field: "!" + short + "," + host, taken: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			store, _ := seed(t, "bot")
			knownHosts := filepath.Join(t.TempDir(), "known_hosts")

			if err := os.WriteFile(knownHosts, []byte(test.field+" "+key+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			code, out, errOut := run(
				t,
				"key",
				"allow",
				"bot",
				"-store",
				store,
				"-user",
				"git",
				"-host",
				host,
				"-known-hosts",
				knownHosts,
			)

			switch {
			case test.taken:
				if code != 0 || !strings.Contains(out, host+" as git (1 host keys)") || errOut != "" {
					t.Fatalf("exit %d: %s %s", code, out, errOut)
				}
			case code != 1 || !strings.Contains(errOut, "no host keys") || !strings.Contains(errOut, test.reason):
				t.Fatalf("exit %d: %s %s", code, out, errOut)
			}
		})
	}
}

func TestSignersRetireDelete(t *testing.T) {
	t.Parallel()

	store, record := seed(t, "bot")

	code, out, _ := run(t, "key", "signers", "bot", "-store", store, "-principal", "bot@example.com")
	want := `bot@example.com namespaces="git",valid-after="20261012163000Z" ` + protocol.AlgorithmECDSAP256 + " " + base64.StdEncoding.EncodeToString(
		record.PublicKey,
	) + "\n"

	if code != 0 || out != want {
		t.Fatalf("signers: exit %d:\n%s\nwant\n%s", code, out, want)
	}

	code, _, _ = run(t, "key", "retire", "bot", "-store", store)
	if code != 0 {
		t.Fatalf("retire: exit %d", code)
	}

	code, out, _ = run(t, "key", "signers", "bot", "-store", store, "-principal", "bot@example.com")
	if code != 0 || !strings.Contains(out, `",valid-before="`) {
		t.Fatalf("signers after retire: %s", out)
	}

	code, _, errOut := run(t, "key", "retire", "bot", "-store", store)
	if code != 1 || !strings.Contains(errOut, "retired") {
		t.Fatalf("retire twice: exit %d: %s", code, errOut)
	}

	code, out, _ = run(t, "key", "list", "-store", store, "-format", "ssh")
	if code != 0 || out != "" {
		t.Fatalf("a retired key is not listed for ssh: %q", out)
	}

	code, _, errOut = run(t, "key", "rotate", "bot", "-store", store)
	if code != 1 || !strings.Contains(errOut, "retired") {
		t.Fatalf("rotate a retired key: exit %d: %s", code, errOut)
	}

	deleteSeeded(t, store, "bot", "bot")
}

// A process that is not given a reference to a key deletes nothing of it:
// the store holds after the command what it held before, byte for byte
// (docs/design.md decision 26). The hardware lane's process is given one,
// and its side is TestKeyLifecycleOnTheHardware.
func TestDeleteWithoutTheKeychainDeletesNothing(t *testing.T) {
	t.Parallel()

	if _, err := enclave.AccessGroup(); err == nil {
		t.Skip("this process is entitled: the keychain answers it")
	}

	store, record := seed(t, "bot")

	before := tree(t, store)
	if len(before) == 0 {
		t.Fatal("the seeded store holds no file")
	}

	for _, key := range []string{"bot", record.Fingerprint} {
		code, out, errOut := run(t, "key", "delete", key, "-store", store, "-yes")
		if code != 1 || out != "" {
			t.Fatalf("delete %s: exit %d: %q %q", key, code, out, errOut)
		}

		for _, want := range []string{"bot " + record.Fingerprint + " is not deleted, nor its record", "unavailable"} {
			if !strings.Contains(errOut, want) {
				t.Fatalf("delete %s does not say %q: %q", key, want, errOut)
			}
		}

		if after := tree(t, store); !maps.Equal(before, after) {
			t.Fatalf("delete %s changed the store:\n%v\nwas\n%v", key, after, before)
		}
	}
}

// tree is every regular file under dir, by its path from there, with its
// contents.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()

	files := map[string]string{}

	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}

		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		relative, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}

		files[relative] = string(content)

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	return files
}

// What `key show` and `key list` print, to the byte, in both formats: one
// entry a key, its fields in the order of their names, a rule between two
// keys on the console, one array in JSON.
func TestShowAndListPrintExactly(t *testing.T) {
	t.Parallel()

	dir, first := seed(t, "bot")
	_, second := seedWrapped(t, "deploy")
	second.Policy.Namespaces = []string{"git", "file"}
	second.Policy.Peers = []string{"path=/opt/ssh/bin/ssh", "any"}

	store, err := keystore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	if err = store.Create(second); err != nil {
		t.Fatal(err)
	}

	console := func(record keystore.Record, kind, namespaces, peers string) string {
		return "Path: " + record.Name + "\n\n" +
			"class: after-first-unlock\n" +
			"created: " + record.Created.Format(time.RFC3339) + "\n" +
			"destinations: []\n" +
			"fingerprint: " + record.Fingerprint + "\n" +
			"kind: " + kind + "\n" +
			"namespaces: " + namespaces + "\n" +
			"peers: " + peers + "\n" +
			"public: " + record.Algorithm() + " " + base64.StdEncoding.EncodeToString(record.PublicKey) + " " + record.Name + "\n"
	}

	inJSON := func(record keystore.Record, kind, namespaces, peers string) string {
		return "  {\n" +
			"    \"object\": \"" + record.Name + "\",\n" +
			"    \"meta\": {\n" +
			"      \"class\": \"after-first-unlock\",\n" +
			"      \"created\": \"" + record.Created.Format(time.RFC3339) + "\",\n" +
			"      \"destinations\": [],\n" +
			"      \"fingerprint\": \"" + record.Fingerprint + "\",\n" +
			"      \"kind\": \"" + kind + "\",\n" +
			"      \"namespaces\": " + namespaces + ",\n" +
			"      \"peers\": " + peers + ",\n" +
			"      \"public\": \"" + record.Algorithm() + " " + base64.StdEncoding.EncodeToString(record.PublicKey) + " " + record.Name + "\"\n" +
			"    }\n" +
			"  }"
	}

	firstConsole := console(first, "enclave-p256", "[]", "[any]")
	secondConsole := console(second, "wrapped-p521", "[git file]", "[path=/opt/ssh/bin/ssh any]")
	firstJSON := inJSON(first, "enclave-p256", "null", "[\n        \"any\"\n      ]")
	secondJSON := inJSON(
		second,
		"wrapped-p521",
		"[\n        \"git\",\n        \"file\"\n      ]",
		"[\n        \"path=/opt/ssh/bin/ssh\",\n        \"any\"\n      ]",
	)
	rule := "\n" + strings.Repeat("─", 80) + "\n\n"

	empty := filepath.Join(t.TempDir(), "none")

	for name, c := range map[string]struct {
		store string
		args  []string
		want  string
	}{
		"show":                  {dir, []string{"key", "show", "bot"}, firstConsole},
		"show, said":            {dir, []string{"key", "show", "bot", "-format", "console"}, firstConsole},
		"show as JSON":          {dir, []string{"key", "show", "deploy", "-format", "json"}, "[\n" + secondJSON + "\n]\n"},
		"list":                  {dir, []string{"key", "list"}, firstConsole + rule + secondConsole},
		"list as JSON":          {dir, []string{"key", "list", "-format", "json"}, "[\n" + firstJSON + ",\n" + secondJSON + "\n]\n"},
		"an empty list":         {empty, []string{"key", "list"}, ""},
		"an empty list in JSON": {empty, []string{"key", "list", "-format", "json"}, "[]\n"},
	} {
		code, out, errOut := run(t, append(c.args, "-store", c.store)...)
		if code != 0 || out != c.want || errOut != "" {
			t.Fatalf("%s: exit %d, stderr %q:\n%s\nwant\n%s", name, code, errOut, out, c.want)
		}
	}

	// A format that is none is refused, by its name, and nothing is printed.
	for _, command := range [][]string{{"key", "show", "bot"}, {"key", "list"}} {
		code, out, errOut := run(t, append(command, "-store", dir, "-format", "yaml")...)
		if code != 1 || out != "" || errOut != "taciturn: format: invalid argument: yaml\n" {
			t.Fatalf("%v as yaml: exit %d: %q %q", command, code, out, errOut)
		}
	}
}

// A wrapped key is listed, shown and written to an allowed-signers file in
// its own algorithm, and named by its kind; its encrypted key is the
// record's and is printed nowhere.
func TestAWrappedKeyIsShownAsItsKind(t *testing.T) {
	t.Parallel()

	store, record := seedWrapped(t, "bot")
	public := base64.StdEncoding.EncodeToString(record.PublicKey)
	encrypted := base64.StdEncoding.EncodeToString(record.EncryptedKey)

	code, out, _ := run(t, "key", "list", "-store", store, "-format", "ssh")
	if code != 0 || out != protocol.AlgorithmECDSAP521+" "+public+" bot\n" {
		t.Fatalf("list: exit %d: %q", code, out)
	}

	code, out, _ = run(t, "key", "signers", "bot", "-store", store, "-principal", "bot@example.com")
	want := `bot@example.com namespaces="git",valid-after="20261213090000Z" ` + protocol.AlgorithmECDSAP521 + " " + public + "\n"

	if code != 0 || out != want {
		t.Fatalf("signers: exit %d:\n%s\nwant\n%s", code, out, want)
	}

	for _, format := range []string{"console", "json"} {
		for _, command := range [][]string{{"key", "show", "bot"}, {"key", "list"}} {
			code, out, _ = run(t, append(command, "-store", store, "-format", format)...)
			if code != 0 || !strings.Contains(out, "wrapped-p521") ||
				!strings.Contains(out, protocol.AlgorithmECDSAP521+" ") {
				t.Fatalf("%v as %s: exit %d: %s", command, format, code, out)
			}

			if strings.Contains(out, encrypted) || strings.Contains(out, "encrypted") {
				t.Fatalf("%v as %s prints the encrypted key: %s", command, format, out)
			}
		}
	}
}

// Creating a key needs the enclave; where it cannot be reached the command
// says so and refuses, leaving the store untouched.
func TestCreateWithoutTheEnclave(t *testing.T) {
	t.Parallel()

	store := filepath.Join(t.TempDir(), "keys")
	answered := false

	for _, kind := range []string{"enclave-p256", "wrapped-p521"} {
		code, _, errOut := run(
			t,
			"key",
			"create",
			"bot",
			"-store",
			store,
			"-kind",
			kind,
			"-use",
			"locked",
			"-peers",
			"any",
		)
		if code == 0 {
			// On the hardware lane the key is real: it leaves the keychain
			// before the test steps aside.
			if code, _, errOut = run(t, "key", "delete", "bot", "-store", store, "-yes"); code != 0 {
				t.Fatalf("deleting the %s key the enclave made: exit %d: %s", kind, code, errOut)
			}

			answered = true

			continue
		}

		// The enclave's own refusal, which the refusal of a kind does not
		// say.
		if !strings.Contains(errOut, enclave.ErrUnavailable.Error()) {
			t.Fatalf("%s: exit %d: %s", kind, code, errOut)
		}
	}

	if answered {
		t.Skip("the enclave answered: this process is outside the sandbox")
	}

	code, out, _ := run(t, "key", "list", "-store", store, "-format", "ssh")
	if code != 0 || out != "" {
		t.Fatalf("store after a refused create: %q", out)
	}

	// There is no default kind: without -kind the command refuses before
	// it touches the enclave or the store, whatever else it was given.
	code, _, errOut := run(t, "key", "create", "bot", "-store", store, "-use", "locked", "-peers", "any")
	if code != 1 || !strings.Contains(errOut, "-kind must be enclave-p256 or wrapped-p521") {
		t.Fatalf("create without -kind: exit %d: %s", code, errOut)
	}

	code, _, errOut = run(t, "key", "create", "bot", "-store", store, "-kind", "wrapped-p521")
	if code != 1 || !strings.Contains(errOut, "-use") {
		t.Fatalf("create without -use: exit %d: %s", code, errOut)
	}

	// Nothing is assumed about who may ask: without -peers the command
	// refuses before it touches the enclave or the store.
	code, _, errOut = run(t, "key", "create", "bot", "-store", store, "-kind", "wrapped-p521", "-use", "locked")
	if code != 1 || !strings.Contains(errOut, "-peers is required") {
		t.Fatalf("create without -peers: exit %d: %s", code, errOut)
	}

	code, out, _ = run(t, "key", "list", "-store", store, "-format", "ssh")
	if code != 0 || out != "" {
		t.Fatalf("store after a create without -peers: %q", out)
	}
}

func TestLogRendering(t *testing.T) {
	t.Parallel()

	audit := filepath.Join(t.TempDir(), "audit.log")
	lines := `{"time":"2026-10-12T16:00:00Z","level":"INFO","msg":"agent started","socket":"/s"}
{"time":"2026-10-12T16:00:01Z","level":"INFO","msg":"request","outcome":"allow","request":"sign","name":"bot","rule":"SSHSIG within an allowed namespace","data":"sshsig","peer_path":"/usr/bin/ssh-keygen"}
{"time":"2026-10-12T16:00:02Z","level":"INFO","msg":"request","outcome":"refuse","request":"sign","name":"other","rule":"peer not allowed","data":"userauth","user":"git","peer_path":"/tmp/x"}
not json at all
`

	if err := os.WriteFile(audit, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, _ := run(t, "log", "-audit", audit)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}

	for _, want := range []string{
		"2026-10-12T16:00:00Z agent started",
		"2026-10-12T16:00:01Z allow sign bot sshsig /usr/bin/ssh-keygen - SSHSIG within an allowed namespace",
		"2026-10-12T16:00:02Z refuse sign other userauth git /tmp/x - peer not allowed",
		"not json at all",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("log lacks %q:\n%s", want, out)
		}
	}

	code, out, _ = run(t, "log", "-audit", audit, "-key", "bot", "-json")
	if code != 0 || strings.Count(out, "\n") != 1 || !strings.Contains(out, `"name":"bot"`) {
		t.Fatalf("filtered json: exit %d:\n%s", code, out)
	}

	code, _, errOut := run(t, "log", "-audit", filepath.Join(t.TempDir(), "none"))
	if code != 1 || !strings.Contains(errOut, "audit log") {
		t.Fatalf("missing log: exit %d: %s", code, errOut)
	}
}

// The console view prints one line per record whatever the record holds: a
// field with a newline, an escape sequence, a bidirectional override or
// bytes that are not UTF-8 is quoted with those escaped, in a record and in
// a line that is not one; -json passes every line through as written.
func TestLogConsoleCannotBeForged(t *testing.T) {
	t.Parallel()

	audit := filepath.Join(t.TempDir(), "audit.log")
	forged := `git\n2026-10-12T16:00:09Z allow sign bot`
	lines := `{"time":"2026-10-12T16:00:01Z","msg":"request","outcome":"refuse","request":"sign","name":"bot","user":"` + forged + `","peer_path":"/tmp/\u001b[2Jx","rule":"peer not allowed"}
{"time":"2026-10-12T16:00:02Z","msg":"request","outcome":"refuse","request":"sign","user":"a\u202eb"}
{"time":"2026-10-12T16:00:03Z","msg":"agent\tstarted"}
raw ` + "\x1b[31m" + ` line
raw ` + "\x9b31m" + ` line
`

	if err := os.WriteFile(audit, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, _ := run(t, "log", "-audit", audit)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}

	if strings.Count(out, "\n") != 5 {
		t.Fatalf("five lines in are five lines out:\n%q", out)
	}

	if strings.ContainsAny(out, "\x1b\u202e\t") || strings.Contains(out, "\x9b") {
		t.Fatalf("a control character reached the console:\n%q", out)
	}

	for _, want := range []string{
		`2026-10-12T16:00:01Z refuse sign bot "git\n2026-10-12T16:00:09Z allow sign bot" "/tmp/\x1b[2Jx" - peer not allowed`,
		`2026-10-12T16:00:02Z refuse sign "a\u202eb"`,
		`2026-10-12T16:00:03Z "agent\tstarted"`,
		`"raw \x1b[31m line"`,
		`"raw \x9b31m line"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("log lacks %q:\n%s", want, out)
		}
	}

	code, out, _ = run(t, "log", "-audit", audit, "-json")
	if code != 0 || out != lines {
		t.Fatalf("-json is every line as written: exit %d:\n%q", code, out)
	}

	code, out, _ = run(t, "log", "-audit", audit, "-json", "-key", "bot")
	if code != 0 || out != strings.SplitAfter(lines, "\n")[0] {
		t.Fatalf("-json -key is that key's lines as written: exit %d:\n%q", code, out)
	}
}

// A field's place on the line is its own: one that holds a space, a quote
// or a backslash is quoted, so a client cannot spread its user or its path
// over the places of fields its record does not have. Each pair below would
// otherwise print one and the same line.
func TestLogFieldsKeepTheirPlace(t *testing.T) {
	t.Parallel()

	record := func(fields string) string {
		return `{"time":"2026-10-12T16:00:01Z","msg":"request","outcome":"allow","request":"sign","name":"bot","data":"userauth",` + fields + "}\n"
	}

	for name, pair := range map[string][2]string{
		"a user holding the host": {
			record(`"user":"git","host":"github.com","peer_path":"/usr/bin/ssh","rule":"peer allowed"`),
			record(`"user":"git github.com","peer_path":"/usr/bin/ssh","rule":"peer allowed"`),
		},
		"a path holding the rule": {
			record(`"user":"git","peer_path":"/usr/bin/ssh","rule":"peer allowed"`),
			record(`"user":"git","peer_path":"/usr/bin/ssh - peer allowed"`),
		},
		"a user that looks quoted": {
			record(`"user":"git github.com","peer_path":"/usr/bin/ssh"`),
			record(`"user":"\"git github.com\"","peer_path":"/usr/bin/ssh"`),
		},
		"a user that looks escaped": {
			record(`"user":"a\nb","peer_path":"/usr/bin/ssh"`),
			record(`"user":"\"a\\nb\"","peer_path":"/usr/bin/ssh"`),
		},
	} {
		var printed [2]string

		for i, line := range pair {
			audit := filepath.Join(t.TempDir(), "audit.log")
			if err := os.WriteFile(audit, []byte(line), 0o600); err != nil {
				t.Fatal(err)
			}

			code, out, _ := run(t, "log", "-audit", audit)
			if code != 0 || strings.Count(out, "\n") != 1 {
				t.Fatalf("%s: exit %d:\n%q", name, code, out)
			}

			printed[i] = out
		}

		if printed[0] == printed[1] {
			t.Fatalf("%s: two records print one line: %q", name, printed[0])
		}
	}

	audit := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(
		audit,
		[]byte(record(`"user":"git github.com","peer_path":"/Library/Application Support/ssh","rule":"peer allowed"`)),
		0o600,
	); err != nil {
		t.Fatal(err)
	}

	_, out, _ := run(t, "log", "-audit", audit)
	if out != `2026-10-12T16:00:01Z allow sign bot userauth "git github.com" "/Library/Application Support/ssh" - peer allowed`+"\n" {
		t.Fatalf("the quoted fields: %q", out)
	}
}

// A request that failed says what failed, after the rule: the enclave's
// refusal of a signature the policy allowed, the store's of a listing.
func TestLogShowsWhatFailed(t *testing.T) {
	t.Parallel()

	audit := filepath.Join(t.TempDir(), "audit.log")
	lines := `{"time":"2026-10-12T16:00:01Z","msg":"request","outcome":"refuse","request":"sign","name":"bot","data":"sshsig","peer_path":"/usr/bin/ssh-keygen","rule":"SSHSIG within an allowed namespace","error":"enclave: signing: OSStatus -25308: secure enclave refused"}
{"time":"2026-10-12T16:00:02Z","msg":"request","outcome":"refuse","request":"identities","error":"key store unreadable"}
`

	if err := os.WriteFile(audit, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, _ := run(t, "log", "-audit", audit)
	if code != 0 ||
		out != "2026-10-12T16:00:01Z refuse sign bot sshsig /usr/bin/ssh-keygen - SSHSIG within an allowed namespace: "+
			"enclave: signing: OSStatus -25308: secure enclave refused\n"+
			"2026-10-12T16:00:02Z refuse identities - key store unreadable\n" {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// A log whose last line has no newline yet is read to its end: the line is
// printed once, whole.
func TestLogWithoutAFinalNewline(t *testing.T) {
	t.Parallel()

	audit := filepath.Join(t.TempDir(), "audit.log")
	lines := `{"time":"2026-10-12T16:00:00Z","msg":"agent started"}
{"time":"2026-10-12T16:00:01Z","msg":"agent stopped"}`

	if err := os.WriteFile(audit, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, _ := run(t, "log", "-audit", audit)
	if code != 0 || out != "2026-10-12T16:00:00Z agent started\n2026-10-12T16:00:01Z agent stopped\n" {
		t.Fatalf("exit %d:\n%q", code, out)
	}
}

// TestHelperFollow is the child process of TestLogFollow: `taciturn log
// -follow` over the file the environment names, until it is signalled; the
// command's exit code is the test's verdict, and so the child's.
func TestHelperFollow(t *testing.T) { //nolint:paralleltest // the one test of its process
	audit := os.Getenv(followEnv)
	if audit == "" {
		t.Skip("not the child process")
	}

	if code := cli.Run("test", []string{"log", "-audit", audit, "-follow"}, os.Stdout, os.Stderr); code != 0 {
		t.Fatalf("exit %d", code)
	}
}

const followEnv = "TACITURN_TEST_FOLLOW"

// -follow prints what the agent appends, a record only once its line is
// complete, and ends with exit 0 at an interrupt.
func TestLogFollow(t *testing.T) {
	t.Parallel()

	audit := filepath.Join(t.TempDir(), "audit.log")
	first := `{"time":"2026-10-12T16:00:00Z","msg":"agent started"}` + "\n"
	second := `{"time":"2026-10-12T16:00:01Z","msg":"request","outcome":"allow","request":"identities"}` + "\n"

	if err := os.WriteFile(audit, []byte(first+second[:40]), 0o600); err != nil {
		t.Fatal(err)
	}

	// The child is given a minute: one that hangs is killed, its pipe
	// closes, and the test fails here instead of holding the run.
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHelperFollow$")

	child.Env = append(os.Environ(), followEnv+"="+audit)
	child.WaitDelay = 5 * time.Second

	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err = child.Start(); err != nil {
		t.Fatal(err)
	}

	lines := bufio.NewReader(stdout)

	line, err := lines.ReadString('\n')
	if err != nil || line != "2026-10-12T16:00:00Z agent started\n" {
		t.Fatalf("the record already in the log: %q, %v", line, err)
	}

	file, err := os.OpenFile(audit, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	if _, err = file.WriteString(second[40:]); err != nil {
		t.Fatal(err)
	}

	if err = file.Close(); err != nil {
		t.Fatal(err)
	}

	line, err = lines.ReadString('\n')
	if err != nil || line != "2026-10-12T16:00:01Z allow identities\n" {
		t.Fatalf("the record completed while following: %q, %v", line, err)
	}

	if err = child.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}

	if err = child.Wait(); err != nil {
		t.Fatalf("follow after an interrupt: %v", err)
	}
}

// The peers of a key are edited one entry at a time, each checked as the
// agent will read it: a relative or malformed path glob and a requirement
// the framework does not parse are refused before anything is stored.
func TestPeers(t *testing.T) {
	t.Parallel()

	store, _ := seed(t, "deploy")
	requirement := `anchor apple and identifier "com.apple.ssh"`

	code, out, errOut := run(t, "key", "peers", "deploy", "-store", store, "-add", requirement)
	if code != 0 && strings.Contains(errOut, "unavailable") {
		t.Skip("built without the framework: requirements cannot be checked here")
	}

	if code != 0 || !strings.Contains(out, "2 peers") || !strings.Contains(out, requirement) {
		t.Fatalf("add requirement: exit %d: %s %s", code, out, errOut)
	}

	code, out, _ = run(t, "key", "peers", "deploy", "-store", store, "-add", "path=/opt/ssh/*/bin/ssh")
	if code != 0 || !strings.Contains(out, "3 peers") {
		t.Fatalf("add path: exit %d: %s", code, out)
	}

	code, out, _ = run(t, "key", "peers", "deploy", "-store", store, "-add", "path=/opt/ssh/*/bin/ssh")
	if code != 0 || !strings.Contains(out, "3 peers") {
		t.Fatalf("add path twice: exit %d: %s", code, out)
	}

	for _, bad := range []string{"path=relative/ssh", "path=/opt/[", `anchor apple and identifier`, "anchor \xff apple"} {
		code, _, errOut = run(t, "key", "peers", "deploy", "-store", store, "-add", bad)
		if code != 1 || !strings.Contains(errOut, "invalid peer entry") {
			t.Fatalf("add %q: exit %d: %s", bad, code, errOut)
		}
	}

	code, _, errOut = run(t, "key", "peers", "deploy", "-store", store, "-add", "any", "-remove", "any")
	if code != 1 || !strings.Contains(errOut, "exclusive") {
		t.Fatalf("add and remove: exit %d: %s", code, errOut)
	}

	code, out, _ = run(t, "key", "peers", "deploy", "-store", store, "-remove", "any")
	if code != 0 || !strings.Contains(out, "2 peers") || strings.Contains(out, "  any\n") {
		t.Fatalf("remove: exit %d: %s", code, out)
	}

	code, out, _ = run(t, "key", "show", "deploy", "-store", store, "-format", "json")
	if code != 0 || !strings.Contains(out, "/opt/ssh/*/bin/ssh") || !strings.Contains(out, "com.apple.ssh") {
		t.Fatalf("show after peers: %s", out)
	}

	code, out, errOut = run(t, "key", "peers", "deploy", "-store", store)
	if code != 0 || !strings.Contains(out, "2 peers") || errOut != "" {
		t.Fatalf("peers alone lists: exit %d: %s %s", code, out, errOut)
	}

	// A path entry that names a directory, an app's bundle say, is stored
	// as any other, and said to admit nobody each time the list is shown.
	// One with a glob's characters is not looked for on the file system.
	bundle := filepath.Join(t.TempDir(), "Some.app")
	if err := os.Mkdir(bundle, 0o700); err != nil {
		t.Fatal(err)
	}

	word := "path=" + bundle + " names a directory and admits nobody"

	code, out, errOut = run(t, "key", "peers", "deploy", "-store", store, "-add", "path="+bundle)
	if code != 0 || !strings.Contains(out, "3 peers") || strings.Count(errOut, word) != 1 {
		t.Fatalf("add a directory: exit %d: %s %s", code, out, errOut)
	}

	code, _, errOut = run(t, "key", "peers", "deploy", "-store", store)
	if code != 0 || strings.Count(errOut, word) != 1 || strings.Count(errOut, "admits nobody") != 1 {
		t.Fatalf("list with a directory: exit %d: %s", code, errOut)
	}

	// A directory named as a glob is written: the matcher reads "[a]" as
	// the letter, so the entry is not that directory's.
	class := filepath.Join(filepath.Dir(bundle), "[a]")
	if err := os.Mkdir(class, 0o700); err != nil {
		t.Fatal(err)
	}

	code, out, errOut = run(t, "key", "peers", "deploy", "-store", store, "-add", "path="+class)
	if code != 0 || !strings.Contains(out, "4 peers") || strings.Count(errOut, "admits nobody") != 1 {
		t.Fatalf("add a glob: exit %d: %s %s", code, out, errOut)
	}

	code, out, errOut = run(t, "key", "peers", "deploy", "-store", store, "-remove", "path="+bundle)
	if code != 0 || !strings.Contains(out, "3 peers") || errOut != "" {
		t.Fatalf("remove the directory: exit %d: %s %s", code, out, errOut)
	}

	code, _, errOut = run(
		t,
		"key",
		"create",
		"bot2",
		"-store",
		store,
		"-kind",
		"enclave-p256",
		"-use",
		"locked",
		"-peers",
		"any,",
	)
	if code != 1 || !strings.Contains(errOut, "invalid peer entry") {
		t.Fatalf("create with a bad peer: exit %d: %s", code, errOut)
	}
}
