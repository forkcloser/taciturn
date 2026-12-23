package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/forkcloser/taciturn/internal/enclave"
	"github.com/forkcloser/taciturn/internal/keystore"
	"github.com/forkcloser/taciturn/internal/peer"
	"github.com/forkcloser/taciturn/internal/policy"
	"github.com/forkcloser/taciturn/internal/protocol"
)

var (
	errName           = errors.New("a key name is required")
	errKind           = errors.New("-kind must be enclave-p256 or wrapped-p521")
	errClass          = errors.New("-use must be locked or unlocked")
	errConfirm        = errors.New("deletion needs -yes")
	errRetired        = errors.New("key is retired")
	errRotated        = errors.New("key already has a successor")
	errArgument       = errors.New("missing argument")
	errPeerFlags      = errors.New("-add and -remove are exclusive")
	errPeerEntry      = errors.New("invalid peer entry")
	errPeers          = errors.New("-peers is required: who may ask this key to sign, and nothing is assumed")
	errSignatureCheck = errors.New("the key's signature does not verify against its public key")
	errNoKind         = errors.New("a key of no kind this taciturn signs with")
)

// The kinds of key as the command line names them (docs/design.md, "Keys").
const (
	kindEnclaveP256 = "enclave-p256"
	kindWrappedP521 = "wrapped-p521"
)

// The access classes as the command line names them.
const (
	useLocked   = "locked"
	useUnlocked = "unlocked"
)

const (
	dateLayout     = "20060102"
	rotatedNameSep = "@"
	formatSSH      = "ssh"
)

func runKey(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		usage(stderr)

		return errUsage
	}

	loc, err := resolve()
	if err != nil {
		return err
	}

	switch args[0] {
	case "create":
		return keyCreate(loc, args[1:], stdout, stderr)
	case "list":
		return keyList(loc, args[1:], stdout, stderr)
	case "show":
		return keyShow(loc, args[1:], stdout, stderr)
	case "allow":
		return keyAllow(loc, args[1:], stdout, stderr)
	case "disallow":
		return keyDisallow(loc, args[1:], stdout, stderr)
	case "peers":
		return keyPeers(loc, args[1:], stdout, stderr)
	case "sshsig":
		return keySSHSig(loc, args[1:], stdout, stderr)
	case "delete":
		return keyDelete(loc, args[1:], stdout, stderr)
	case "import":
		return keyImport(loc, args[1:], stdout, stderr)
	case "rotate":
		return keyRotate(loc, args[1:], stdout, stderr)
	case "retire":
		return keyRetire(loc, args[1:], stdout, stderr)
	case "signers":
		return keySigners(loc, args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "taciturn: unknown key command %q\n\n", args[0])
		usage(stderr)

		return errUsage
	}
}

// nameAndFlags splits "NAME -flag ..." into the name and the flags.
func nameAndFlags(args []string) (name string, flags []string, err error) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", nil, errName
	}

	return args[0], args[1:], nil
}

// storeError wraps what the key store said, at the command boundary.
func storeError(err error) error {
	return fmt.Errorf("key store: %w", err)
}

func keyCreate(loc locations, args []string, stdout, stderr io.Writer) error {
	name, rest, err := nameAndFlags(args)
	if err != nil {
		return err
	}

	set := flagSet("key create", stderr)
	storePath := storeFlag(set, loc)
	kind := set.String(
		"kind",
		"",
		"enclave-p256: the enclave holds and signs; wrapped-p521: a P-521 key encrypted to an enclave key; required",
	)
	use := set.String(
		"use",
		"",
		"locked: signs while the screen is locked, until reboot; unlocked: only while the session is unlocked",
	)
	peers := set.String(
		"peers",
		"",
		"who may ask, comma-separated: any, path=GLOB, or a code requirement; required, nothing is assumed",
	)

	if err = parse(set, rest); err != nil {
		return err
	}

	// The kind is the creator's statement, as the class and the peers are:
	// there is no default for a release to change (docs/design.md, decision 24).
	if err = validKind(*kind); err != nil {
		return err
	}

	class, err := classOf(*use)
	if err != nil {
		return err
	}

	if err = keystore.ValidateName(name); err != nil {
		return storeError(err)
	}

	// Who may ask is the creator's statement, never taciturn's guess: the
	// installer that set the client up names it (docs/design.md, decision 3).
	if *peers == "" {
		return errPeers
	}

	allowed := strings.Split(*peers, ",")
	for _, entry := range allowed {
		if err = validPeer(entry); err != nil {
			return err
		}
	}

	store, err := openStore(*storePath)
	if err != nil {
		return err
	}

	record, err := createKey(store, name, *kind, class, policy.Policy{Peers: allowed})
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(
		stdout,
		"created %s %s (%s)\n%s\n",
		record.Name,
		record.Fingerprint,
		class,
		authorizedKey(record),
	)

	return nil
}

// createKey makes a key of the kind, stores its enclave key in the keychain
// under the fingerprint of the key the agent will serve, and writes its
// record; a record the store refuses takes the keychain item down with it,
// so nothing half exists.
func createKey(
	store *keystore.Store,
	name, kind string,
	class keystore.Class,
	pol policy.Policy,
) (keystore.Record, error) {
	record, key, err := generate(name, kind, class, pol)
	if err != nil {
		return keystore.Record{}, err
	}

	defer key.Close()

	if err = key.Store(record.Fingerprint); err != nil {
		return keystore.Record{}, fmt.Errorf("keychain: %w", err)
	}

	if err = store.Create(record); err != nil {
		if undo := enclave.Delete(record.Fingerprint); undo != nil {
			return keystore.Record{}, fmt.Errorf(
				"%w; and the key stays in the keychain as %s: %w",
				storeError(err),
				record.Fingerprint,
				undo,
			)
		}

		return keystore.Record{}, storeError(err)
	}

	return record, nil
}

func validKind(kind string) error {
	if kind != kindEnclaveP256 && kind != kindWrappedP521 {
		return errKind
	}

	return nil
}

// kindOf is the kind of a key the store holds, read from its record as the
// store reads it: nothing in the record names it (docs/design.md, decision
// 20).
func kindOf(record keystore.Record) string {
	switch record.Algorithm() {
	case protocol.AlgorithmECDSAP256:
		return kindEnclaveP256
	case protocol.AlgorithmECDSAP521:
		return kindWrappedP521
	default:
		return ""
	}
}

func classOf(use string) (keystore.Class, error) {
	switch use {
	case useLocked:
		return keystore.ClassAfterFirstUnlock, nil
	case useUnlocked:
		return keystore.ClassWhenUnlocked, nil
	default:
		return "", errClass
	}
}

func enclaveClassOf(class keystore.Class) enclave.Class {
	if class == keystore.ClassWhenUnlocked {
		return enclave.ClassWhenUnlocked
	}

	return enclave.ClassAfterFirstUnlock
}

// enclaveKey is the enclave key of a key just made, of either kind: the
// key itself, or the one a wrapped key is encrypted to. It is in this
// process alone until it is stored.
type enclaveKey interface {
	Store(label string) error
	Close()
}

// generate makes a key of the kind and the record for it; the enclave key
// comes back open, the caller's to store and close.
func generate(
	name, kind string,
	class keystore.Class,
	pol policy.Policy,
) (keystore.Record, enclaveKey, error) {
	var (
		key              enclaveKey
		algorithm        string
		point, encrypted []byte
	)

	switch kind {
	case kindEnclaveP256:
		made, err := enclave.Generate(enclaveClassOf(class))
		if err != nil {
			return keystore.Record{}, nil, fmt.Errorf("enclave: %w", err)
		}

		key, algorithm, point = made, protocol.AlgorithmECDSAP256, made.Public()
	case kindWrappedP521:
		made, err := enclave.GenerateWrapped(enclaveClassOf(class))
		if err != nil {
			return keystore.Record{}, nil, fmt.Errorf("enclave: %w", err)
		}

		key, algorithm, point, encrypted = made, protocol.AlgorithmECDSAP521, made.Public(), made.Encrypted()
	default:
		return keystore.Record{}, nil, errKind
	}

	public, err := protocol.ECDSAPublicKey(algorithm, point)
	if err != nil {
		key.Close()

		return keystore.Record{}, nil, fmt.Errorf("public key: %w", err)
	}

	record := keystore.Record{
		Fingerprint:  protocol.Fingerprint(public),
		Name:         name,
		PublicKey:    public,
		EncryptedKey: encrypted,
		Class:        class,
		Created:      time.Now().UTC(),
		Policy:       pol,
	}

	return record, key, nil
}

// checkKey signs with a key as its kind signs, the way the agent does, and
// proves the signature: an enclave key is loaded from the keychain and
// checked against its public key; a wrapped key is decrypted by its
// enclave key for this one signature (docs/design.md, "Signing").
func checkKey(record keystore.Record) error {
	algorithm, point, err := protocol.ECDSAPublicKeyPoint(record.PublicKey)
	if err != nil {
		return fmt.Errorf("stored public key: %w", err)
	}

	switch algorithm {
	case protocol.AlgorithmECDSAP256:
		key, err := enclave.Load(record.Fingerprint, point)
		if err != nil {
			return fmt.Errorf("keychain: %w", err)
		}

		defer key.Close()

		return proveKey(record, key.Sign)
	case protocol.AlgorithmECDSAP521:
		return proveKey(record, func(message []byte) (*big.Int, *big.Int, error) {
			return enclave.SignWrapped(record.Fingerprint, point, record.EncryptedKey, message)
		})
	default:
		return fmt.Errorf("%w: %s", errNoKind, algorithm)
	}
}

// proveKey has a test message signed and verifies the signature against
// the public key the record carries, in the record's algorithm: the check
// `key import` runs before it lets a blob go, and doctor runs on every key.
func proveKey(record keystore.Record, sign func(message []byte) (sigR, sigS *big.Int, err error)) error {
	message := []byte("taciturn key check " + record.Fingerprint)

	sigR, sigS, err := sign(message)
	if err != nil {
		return fmt.Errorf("signing: %w", err)
	}

	algorithm, point, err := protocol.ECDSAPublicKeyPoint(record.PublicKey)
	if err != nil {
		return fmt.Errorf("stored public key: %w", err)
	}

	var (
		curve  elliptic.Curve
		digest []byte
	)

	switch algorithm {
	case protocol.AlgorithmECDSAP256:
		sum := sha256.Sum256(message)
		curve, digest = elliptic.P256(), sum[:]
	case protocol.AlgorithmECDSAP521:
		sum := sha512.Sum512(message)
		curve, digest = elliptic.P521(), sum[:]
	default:
		return fmt.Errorf("%w: %s", errNoKind, algorithm)
	}

	public, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		return fmt.Errorf("stored public key: %w", err)
	}

	if !ecdsa.Verify(public, digest, sigR, sigS) {
		return errSignatureCheck
	}

	return nil
}

// keyImport moves every v0.1 key whose blob is still in the store into the
// keychain, proves each by a signature, and deletes the blob only then
// (docs/design.md, decision 15).
func keyImport(loc locations, args []string, stdout, stderr io.Writer) error {
	set := flagSet("key import", stderr)
	storePath := storeFlag(set, loc)

	if err := parse(set, args); err != nil {
		return err
	}

	store, err := openStore(*storePath)
	if err != nil {
		return err
	}

	pending, err := store.LegacyBlobs()
	if err != nil {
		return storeError(err)
	}

	if len(pending) == 0 {
		_, _ = fmt.Fprintln(stdout, "nothing to import: every key is in the keychain")

		return nil
	}

	for _, fingerprint := range pending {
		if err := importKey(store, fingerprint); err != nil {
			return fmt.Errorf("%s: %w", fingerprint, err)
		}

		_, _ = fmt.Fprintf(stdout, "imported %s into the keychain; its blob file is gone\n", fingerprint)
	}

	return nil
}

func importKey(store *keystore.Store, fingerprint string) error {
	record, err := store.Get(fingerprint)
	if err != nil {
		return storeError(err)
	}

	blob, err := store.LegacyBlob(fingerprint)
	if err != nil {
		return storeError(err)
	}

	point, err := protocol.ECDSAP256PublicKeyPoint(record.PublicKey)
	if err != nil {
		return fmt.Errorf("stored public key: %w", err)
	}

	key, err := enclave.Import(blob, point, fingerprint)
	if errors.Is(err, enclave.ErrExists) {
		// An earlier import stored it and did not get to remove the blob:
		// the keychain's copy is checked like a fresh one.
		key, err = enclave.Load(fingerprint, point)
	}

	if err != nil {
		return fmt.Errorf("keychain: %w", err)
	}

	defer key.Close()

	if err = proveKey(record, key.Sign); err != nil {
		return fmt.Errorf("the keychain key does not sign, the blob stays: %w", err)
	}

	if err = store.RemoveLegacyBlob(fingerprint); err != nil {
		return storeError(err)
	}

	return nil
}

// authorizedKey is the public key as GitHub and authorized_keys take it.
func authorizedKey(record keystore.Record) string {
	return record.Algorithm() + " " + base64.StdEncoding.EncodeToString(record.PublicKey) + " " + record.Name
}

func keyList(loc locations, args []string, stdout, stderr io.Writer) error {
	set := flagSet("key list", stderr)
	storePath := storeFlag(set, loc)
	kind := set.String("format", formatConsole, "console, json or ssh")

	if err := parse(set, args); err != nil {
		return err
	}

	store, err := openStore(*storePath)
	if err != nil {
		return err
	}

	records, err := store.List()
	if err != nil {
		return storeError(err)
	}

	if *kind == formatSSH {
		for _, record := range records {
			if record.Retired == nil {
				_, _ = fmt.Fprintln(stdout, authorizedKey(record))
			}
		}

		return nil
	}

	entries := make([]entry, 0, len(records))
	for _, record := range records {
		entries = append(entries, describeRecord(record))
	}

	return printEntries(*kind, entries, stdout)
}

func describeRecord(record keystore.Record) entry {
	meta := map[string]any{
		"fingerprint": record.Fingerprint,
		"kind":        kindOf(record),
		"class":       string(record.Class),
		"created":     record.Created.Format(time.RFC3339),
		"public":      authorizedKey(record),
		"namespaces":  record.Policy.Namespaces,
		"peers":       record.Policy.Peers,
	}

	destinations := make([]string, 0, len(record.Policy.Destinations))
	for _, destination := range record.Policy.Destinations {
		destinations = append(
			destinations,
			fmt.Sprintf("%s@%s (%d host keys)", destination.User, destination.Host, len(destination.HostKeys)),
		)
	}

	meta["destinations"] = destinations

	if record.Retired != nil {
		meta["retired"] = record.Retired.Format(time.RFC3339)
	}

	if record.Predecessor != "" {
		meta["predecessor"] = record.Predecessor
	}

	if record.Successor != "" {
		meta["successor"] = record.Successor
	}

	return entry{Object: record.Name, Meta: meta}
}

func keyShow(loc locations, args []string, stdout, stderr io.Writer) error {
	name, rest, err := nameAndFlags(args)
	if err != nil {
		return err
	}

	set := flagSet("key show", stderr)
	storePath := storeFlag(set, loc)
	kind := set.String("format", formatConsole, "console or json")

	if err = parse(set, rest); err != nil {
		return err
	}

	store, err := openStore(*storePath)
	if err != nil {
		return err
	}

	record, err := store.Lookup(name)
	if err != nil {
		return storeError(err)
	}

	return printEntries(*kind, []entry{describeRecord(record)}, stdout)
}

// update applies a change to a key's record, in the store's own edit. An
// error of the change comes back as the change made it; one of the store is
// wrapped as the store's.
func update(store *keystore.Store, name string, change func(*keystore.Record) error) (keystore.Record, error) {
	var refused error

	record, err := store.Edit(name, func(record *keystore.Record) error {
		refused = change(record)

		return refused
	})

	if refused != nil {
		return keystore.Record{}, refused
	}

	if err != nil {
		return keystore.Record{}, storeError(err)
	}

	return record, nil
}

func keyAllow(loc locations, args []string, stdout, stderr io.Writer) error {
	name, rest, err := nameAndFlags(args)
	if err != nil {
		return err
	}

	set := flagSet("key allow", stderr)
	storePath := storeFlag(set, loc)
	user := set.String("user", "", "the user to authenticate as")
	host := set.String("host", "", "the host, as known_hosts names it")
	knownHosts := set.String("known-hosts", "", "the known_hosts file holding the host's keys")

	if err = parse(set, rest); err != nil {
		return err
	}

	if *user == "" || *host == "" || *knownHosts == "" {
		return fmt.Errorf("%w: -user, -host and -known-hosts", errArgument)
	}

	hostKeys, leftOut, err := hostKeysFrom(*knownHosts, *host)
	if err != nil {
		return err
	}

	for _, line := range leftOut {
		_, _ = fmt.Fprintf(stderr, "taciturn: %s: a key of %s is left out: %s\n", *knownHosts, *host, line)
	}

	store, err := openStore(*storePath)
	if err != nil {
		return err
	}

	record, err := update(store, name, func(record *keystore.Record) error {
		record.Policy.Destinations = append(
			withoutDestination(record.Policy.Destinations, *host, *user),
			policy.Destination{
				User:     *user,
				Host:     *host,
				HostKeys: hostKeys,
			},
		)

		return nil
	})
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(
		stdout,
		"%s may authenticate to %s as %s (%d host keys)\n",
		record.Name,
		*host,
		*user,
		len(hostKeys),
	)

	return nil
}

func withoutDestination(destinations []policy.Destination, host, user string) []policy.Destination {
	return slices.DeleteFunc(slices.Clone(destinations), func(destination policy.Destination) bool {
		return destination.Host == host && (user == "" || destination.User == user)
	})
}

func keyDisallow(loc locations, args []string, stdout, stderr io.Writer) error {
	name, rest, err := nameAndFlags(args)
	if err != nil {
		return err
	}

	set := flagSet("key disallow", stderr)
	storePath := storeFlag(set, loc)
	host := set.String("host", "", "the host to remove every destination of")

	if err = parse(set, rest); err != nil {
		return err
	}

	if *host == "" {
		return fmt.Errorf("%w: -host", errArgument)
	}

	store, err := openStore(*storePath)
	if err != nil {
		return err
	}

	record, err := update(store, name, func(record *keystore.Record) error {
		record.Policy.Destinations = withoutDestination(record.Policy.Destinations, *host, "")

		return nil
	})
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(stdout, "%s no longer authenticates to %s\n", record.Name, *host)

	return nil
}

// validPeer checks a peer entry the way the agent will read it: "any", a
// path glob the matcher accepts, or a code requirement the framework
// parses. The agent treats what it cannot read as unsatisfied, so an entry
// refused here would have refused every request instead.
func validPeer(entry string) error {
	switch {
	case entry == policy.PeerAny:
		return nil
	case strings.HasPrefix(entry, policy.PeerPathPrefix):
		pattern := strings.TrimPrefix(entry, policy.PeerPathPrefix)
		if !filepath.IsAbs(pattern) {
			return fmt.Errorf("%w: %q: the path is not absolute", errPeerEntry, entry)
		}

		if _, err := filepath.Match(pattern, ""); err != nil {
			return fmt.Errorf("%w: %q: %w", errPeerEntry, entry, err)
		}

		return nil
	case entry == "":
		return fmt.Errorf("%w: empty", errPeerEntry)
	default:
		if err := peer.ValidRequirement(entry); err != nil {
			return fmt.Errorf("%w: %w", errPeerEntry, err)
		}

		return nil
	}
}

// keyPeers edits who may ask a key to sign: one entry added or removed per
// call, the list printed after.
func keyPeers(loc locations, args []string, stdout, stderr io.Writer) error {
	name, rest, err := nameAndFlags(args)
	if err != nil {
		return err
	}

	set := flagSet("key peers", stderr)
	storePath := storeFlag(set, loc)
	add := set.String("add", "", "an entry to allow: any, path=GLOB, or a code requirement")
	remove := set.String("remove", "", "an entry to take away, as show prints it")

	if err = parse(set, rest); err != nil {
		return err
	}

	if *add != "" && *remove != "" {
		return errPeerFlags
	}

	if *add != "" {
		if err = validPeer(*add); err != nil {
			return err
		}
	}

	store, err := openStore(*storePath)
	if err != nil {
		return err
	}

	record, err := update(store, name, func(record *keystore.Record) error {
		if *remove != "" {
			record.Policy.Peers = slices.DeleteFunc(
				slices.Clone(record.Policy.Peers),
				func(entry string) bool { return entry == *remove },
			)
		}

		if *add != "" && !slices.Contains(record.Policy.Peers, *add) {
			record.Policy.Peers = append(slices.Clone(record.Policy.Peers), *add)
		}

		return nil
	})
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(stdout, "%s may be asked by %d peers:\n", record.Name, len(record.Policy.Peers))

	for _, entry := range record.Policy.Peers {
		_, _ = fmt.Fprintf(stdout, "  %s\n", entry)
	}

	return nil
}

func keySSHSig(loc locations, args []string, stdout, stderr io.Writer) error {
	name, rest, err := nameAndFlags(args)
	if err != nil {
		return err
	}

	set := flagSet("key sshsig", stderr)
	storePath := storeFlag(set, loc)
	namespace := set.String("namespace", "", "the SSHSIG namespace (git for commits and tags)")
	remove := set.Bool("remove", false, "take the namespace away instead")

	if err = parse(set, rest); err != nil {
		return err
	}

	if *namespace == "" {
		return fmt.Errorf("%w: -namespace", errArgument)
	}

	store, err := openStore(*storePath)
	if err != nil {
		return err
	}

	record, err := update(store, name, func(record *keystore.Record) error {
		namespaces := slices.DeleteFunc(
			slices.Clone(record.Policy.Namespaces),
			func(entry string) bool { return entry == *namespace },
		)
		if !*remove {
			namespaces = append(namespaces, *namespace)
		}

		record.Policy.Namespaces = namespaces

		return nil
	})
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(stdout, "%s signs in: %s\n", record.Name, strings.Join(record.Policy.Namespaces, " "))

	return nil
}

func keyDelete(loc locations, args []string, stdout, stderr io.Writer) error {
	name, rest, err := nameAndFlags(args)
	if err != nil {
		return err
	}

	set := flagSet("key delete", stderr)
	storePath := storeFlag(set, loc)
	yes := set.Bool("yes", false, "confirm: the key is gone for good")

	if err = parse(set, rest); err != nil {
		return err
	}

	if !*yes {
		return errConfirm
	}

	store, err := openStore(*storePath)
	if err != nil {
		return err
	}

	record, err := store.Lookup(name)
	if err != nil {
		return storeError(err)
	}

	// The keychain item goes first: a record without its item is a key
	// doctor reports, an item without its record is a key nothing names.
	// The record goes only once the keychain has answered for the item,
	// gone or never there: a process the enclave does not serve, a sandboxed
	// one or a build outside the signed bundle, deletes nothing
	// (docs/design.md decision 26).
	switch err = enclave.Delete(record.Fingerprint); {
	case err == nil:
	case errors.Is(err, enclave.ErrNotFound):
		_, _ = fmt.Fprintf(stderr, "taciturn: %s was not in the keychain\n", record.Fingerprint)
	default:
		return fmt.Errorf("%s %s is not deleted, nor its record: %w", record.Name, record.Fingerprint, err)
	}

	if err = store.Delete(record.Fingerprint); err != nil {
		return storeError(err)
	}

	_, _ = fmt.Fprintf(
		stdout,
		"deleted %s %s; remove it from GitHub too, as an authentication key and as a signing key\n",
		record.Name,
		record.Fingerprint,
	)

	return nil
}

// rotatedAlready is the refusal of a key whose successor is still in the
// store: that one is rotated, unless it is retired, and then neither is. A
// successor deleted since is none, and the key is rotated again.
func rotatedAlready(store *keystore.Store, current keystore.Record) error {
	if current.Successor == "" {
		return nil
	}

	next, err := store.Get(current.Successor)

	switch {
	case errors.Is(err, keystore.ErrNotFound):
		return nil
	case err != nil:
		return storeError(err)
	case next.Retired != nil:
		return fmt.Errorf("%s: %w, %s %s, which is retired", current.Name, errRotated, next.Name, next.Fingerprint)
	default:
		return fmt.Errorf(
			"%s: %w, %s %s, which is the one to rotate", current.Name, errRotated, next.Name, next.Fingerprint,
		)
	}
}

// keyRotate makes NAME's successor with the same class and policy, and the
// same kind unless -kind names another, renames the current key
// NAME@<date>, links the two, and serves both until the old one is retired.
func keyRotate(loc locations, args []string, stdout, stderr io.Writer) error {
	name, rest, err := nameAndFlags(args)
	if err != nil {
		return err
	}

	set := flagSet("key rotate", stderr)
	storePath := storeFlag(set, loc)
	kind := set.String(
		"kind",
		"",
		"the successor's kind, enclave-p256 or wrapped-p521; the current key's when not given",
	)

	if err = parse(set, rest); err != nil {
		return err
	}

	store, err := openStore(*storePath)
	if err != nil {
		return err
	}

	current, err := store.Lookup(name)
	if err != nil {
		return storeError(err)
	}

	// The argument may be the fingerprint; the name is the record's.
	name = current.Name

	if current.Retired != nil {
		return fmt.Errorf("%s: %w", name, errRetired)
	}

	// Refused here, before a key is made for it; the store refuses it too.
	if err = rotatedAlready(store, current); err != nil {
		return err
	}

	// A kind that is none is refused where the key would be made.
	if *kind == "" {
		*kind = kindOf(current)
	}

	successor, key, err := generate(name, *kind, current.Class, current.Policy)
	if err != nil {
		return err
	}

	defer key.Close()

	if err = key.Store(successor.Fingerprint); err != nil {
		return fmt.Errorf("keychain: %w", err)
	}

	// The successor takes the name and the current key gives it up in one
	// step of the store's, under its lock: the successor gets the policy
	// the key holds by then, and a key rotated or retired since the lookup
	// above is refused. A rotation the store refuses leaves nothing
	// renamed, and its successor leaves the keychain.
	renamed := name + rotatedNameSep + successor.Created.Format(dateLayout)

	rotated, written, err := store.Rotate(current, renamed, successor)
	if err != nil {
		_ = enclave.Delete(successor.Fingerprint)

		return storeError(err)
	}

	current, successor = rotated, written

	_, _ = fmt.Fprintf(stdout, "rotated: %s is now %s %s; %s is %s, still served\n%s\n",
		name, successor.Fingerprint, successor.Class, current.Name, current.Fingerprint, authorizedKey(successor))

	// Another kind is another algorithm, and the client has to accept both
	// for as long as both keys are served (docs/design.md, "Key rotation").
	if successor.Algorithm() != current.Algorithm() {
		_, _ = fmt.Fprintf(
			stdout,
			"the new key speaks %s and the old one %s: the client's PubkeyAcceptedAlgorithms has to name both\n",
			successor.Algorithm(),
			current.Algorithm(),
		)
	}

	_, _ = fmt.Fprintf(
		stdout,
		"register the new key on GitHub (authentication and signing), then: taciturn key signers %s -principal EMAIL\n",
		name,
	)

	return nil
}

func keyRetire(loc locations, args []string, stdout, stderr io.Writer) error {
	name, rest, err := nameAndFlags(args)
	if err != nil {
		return err
	}

	set := flagSet("key retire", stderr)
	storePath := storeFlag(set, loc)

	if err = parse(set, rest); err != nil {
		return err
	}

	store, err := openStore(*storePath)
	if err != nil {
		return err
	}

	record, err := update(store, name, func(record *keystore.Record) error {
		if record.Retired != nil {
			return fmt.Errorf("%s: %w", record.Name, errRetired)
		}

		now := time.Now().UTC()
		record.Retired = &now

		return nil
	})
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(
		stdout,
		"retired %s %s: no longer served; the files stay until deleted; remove it from GitHub\n",
		record.Name,
		record.Fingerprint,
	)

	return nil
}

func keySigners(loc locations, args []string, stdout, stderr io.Writer) error {
	name, rest, err := nameAndFlags(args)
	if err != nil {
		return err
	}

	set := flagSet("key signers", stderr)
	storePath := storeFlag(set, loc)
	principal := set.String("principal", "", "the principal the signatures are verified for (the committer's email)")

	if err = parse(set, rest); err != nil {
		return err
	}

	if *principal == "" {
		return fmt.Errorf("%w: -principal", errArgument)
	}

	store, err := openStore(*storePath)
	if err != nil {
		return err
	}

	record, err := store.Lookup(name)
	if err != nil {
		return storeError(err)
	}

	_, _ = fmt.Fprintln(stdout, allowedSigner(*principal, record))

	return nil
}
