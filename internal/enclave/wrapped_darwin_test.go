//go:build darwin && cgo

package enclave_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/forkcloser/taciturn/internal/enclave"
)

// The wrapped kind, held to everything of it that needs no enclave: a
// P-256 key made in software stands where the enclave key would be, and
// the making, the signing thread, the checks of the key against its public
// half and every refusal are the package's own code. What the enclave adds
// (the key the lookup finds, its class, the keychain) is the hardware
// lane's, in contract_test.go's way.

func standIn(t *testing.T) *enclave.StandIn {
	t.Helper()

	key, err := enclave.NewStandIn()
	if err != nil {
		t.Fatalf("stand-in: %v", err)
	}

	t.Cleanup(key.Close)

	return key
}

// verifies521 says whether (r, s) is a signature over SHA-512 of message
// by the key whose uncompressed point is public, checked with Go's own
// ECDSA.
func verifies521(t *testing.T, public, message []byte, r, s *big.Int) bool {
	t.Helper()

	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P521(), public)
	if err != nil {
		t.Fatalf("public key is not a P-521 point: %v", err)
	}

	digest := sha512.Sum512(message)

	return ecdsa.Verify(key, digest[:], r, s)
}

// encryptTo is the encryption of docs/design.md F27 by other hands than
// the framework's: a one-time P-256 key, the X9.63 derivation with SHA-256
// over the shared secret and the one-time public point, sixteen bytes of
// AES-128 key and sixteen of nonce, AES-GCM, and the result as the point,
// the ciphertext and the tag.
func encryptTo(t *testing.T, wrappingPoint, plain []byte) []byte {
	t.Helper()

	recipient, err := ecdh.P256().NewPublicKey(wrappingPoint)
	if err != nil {
		t.Fatal(err)
	}

	oneTime, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	shared, err := oneTime.ECDH(recipient)
	if err != nil {
		t.Fatal(err)
	}

	point := oneTime.PublicKey().Bytes()
	gcm, nonce := sealOf(t, shared, point)

	return gcm.Seal(point, nonce, plain, nil)
}

// decryptWith is the other way: what was encrypted to the public half of
// the P-256 key, by the framework or by encryptTo.
func decryptWith(t *testing.T, wrapping *ecdh.PrivateKey, encrypted []byte) []byte {
	t.Helper()

	if len(encrypted) <= enclave.PointSize {
		t.Fatalf("an encrypted key of %d bytes", len(encrypted))
	}

	point := encrypted[:enclave.PointSize]

	oneTime, err := ecdh.P256().NewPublicKey(point)
	if err != nil {
		t.Fatal(err)
	}

	shared, err := wrapping.ECDH(oneTime)
	if err != nil {
		t.Fatal(err)
	}

	gcm, nonce := sealOf(t, shared, point)

	plain, err := gcm.Open(nil, nonce, encrypted[enclave.PointSize:], nil)
	if err != nil {
		t.Fatalf("the encrypted key does not open: %v", err)
	}

	return plain
}

// sealOf is the cipher and the nonce of one encrypted key: the X9.63
// derivation with SHA-256 over the shared secret and the one-time public
// point gives sixteen bytes of AES-128 key and sixteen of nonce.
func sealOf(t *testing.T, shared, point []byte) (gcm cipher.AEAD, nonce []byte) {
	t.Helper()

	derivation := sha256.New()
	derivation.Write(shared)
	derivation.Write([]byte{0, 0, 0, 1})
	derivation.Write(point)
	derived := derivation.Sum(nil)

	block, err := aes.NewCipher(derived[:16])
	if err != nil {
		t.Fatal(err)
	}

	gcm, err = cipher.NewGCMWithNonceSize(block, 16)
	if err != nil {
		t.Fatal(err)
	}

	return gcm, derived[16:]
}

// p521Bytes is a P-521 key made by Go, as the framework takes one: 0x04,
// X, Y and K, each of 66 bytes.
func p521Bytes(t *testing.T) (point, private []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	point, err = key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	scalar, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	return point, slices.Concat(point, scalar)
}

// A key the package makes is a P-521 key encrypted in 280 bytes, signs any
// message over SHA-512, and is a new key every time.
func TestWrappedMakeAndSign(t *testing.T) {
	t.Parallel()

	wrapping := standIn(t)

	public, encrypted, err := enclave.MakeWrappedTo(wrapping)
	if err != nil {
		t.Fatalf("make: %v", err)
	}

	if len(public) != enclave.P521PointSize || len(encrypted) != enclave.WrappedSize {
		t.Fatalf("a public key of %d bytes and an encrypted key of %d", len(public), len(encrypted))
	}

	for _, message := range [][]byte{
		nil,
		[]byte("a"),
		[]byte("the data a client asks the agent to sign"),
		bytes.Repeat([]byte{0xA5}, 1<<16),
	} {
		r, s, signErr := enclave.SignWrappedWith(wrapping, public, encrypted, message)
		if signErr != nil {
			t.Fatalf("sign %d bytes: %v", len(message), signErr)
		}

		if !verifies521(t, public, message, r, s) {
			t.Fatalf("the signature over %d bytes does not verify", len(message))
		}

		if verifies521(t, public, append([]byte("not "), message...), r, s) {
			t.Fatal("the signature verifies over another message")
		}
	}

	other, otherEncrypted, err := enclave.MakeWrappedTo(wrapping)
	if err != nil {
		t.Fatalf("second make: %v", err)
	}

	if bytes.Equal(other, public) || bytes.Equal(otherEncrypted, encrypted) {
		t.Fatal("two makings gave one key")
	}
}

// The encrypted form is the one docs/design.md F27 describes: a key made
// by Go and encrypted by Go's own primitives to the wrapping key's public
// half is decrypted, built and signed with by the package.
func TestWrappedFormIsTheDocumentedOne(t *testing.T) {
	t.Parallel()

	wrapping := standIn(t)
	point, private := p521Bytes(t)

	encrypted := encryptTo(t, wrapping.Public(), private)
	if len(encrypted) != enclave.WrappedSize {
		t.Fatalf("the documented form of 199 bytes is %d bytes, not %d", len(encrypted), enclave.WrappedSize)
	}

	message := []byte("signed by a key Go made")

	r, s, err := enclave.SignWrappedWith(wrapping, point, encrypted, message)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	if !verifies521(t, point, message, r, s) {
		t.Fatal("the signature does not verify")
	}
}

// An encrypted key that is not the record's key signs nothing: whoever has
// the wrapping key's public half can write one (docs/design.md F27), so
// the key that comes out is held to the public point given, and so is the
// signature.
func TestWrappedKeyThatIsNotTheRecordsSignsNothing(t *testing.T) {
	t.Parallel()

	wrapping := standIn(t)
	point, private := p521Bytes(t)
	otherPoint, otherPrivate := p521Bytes(t)
	message := []byte("nothing signs this")

	// Another key whole, under the record's public point: refused at the
	// comparison of the public halves, before anything is signed.
	_, _, err := enclave.SignWrappedWith(wrapping, point, encryptTo(t, wrapping.Public(), otherPrivate), message)
	if !errors.Is(err, enclave.ErrMismatch) || !strings.Contains(err.Error(), "is not the record's") {
		t.Fatalf("another key: %v, want it refused as not the record's", err)
	}

	// The record's public point with another key's scalar behind it: what
	// a comparison of the decrypted bytes' first 133 would let through.
	grafted := slices.Concat(point, otherPrivate[enclave.P521PointSize:])

	r, s, err := enclave.SignWrappedWith(wrapping, point, encryptTo(t, wrapping.Public(), grafted), message)
	if err == nil {
		t.Fatalf("a grafted scalar signed (verifies with the record's key: %v)", verifies521(t, point, message, r, s))
	}

	// The comparison lets it through, since the framework answers with the
	// point it was given: the verification is what refuses it.
	if !errors.Is(err, enclave.ErrMismatch) || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("a grafted scalar: %v, want it refused as a signature that does not verify", err)
	}

	// The right key, asked for under another's public point.
	rightKey := encryptTo(t, wrapping.Public(), private)

	_, _, err = enclave.SignWrappedWith(wrapping, otherPoint, rightKey, message)
	if !errors.Is(err, enclave.ErrMismatch) || !strings.Contains(err.Error(), "is not the record's") {
		t.Fatalf("the key under another public point: %v, want it refused as not the record's", err)
	}
}

// What is decrypted has to be a P-521 private key, and what is given has
// to decrypt: everything else is refused, and nothing is signed.
func TestWrappedRefusals(t *testing.T) {
	t.Parallel()

	wrapping := standIn(t)
	point, private := p521Bytes(t)
	good := encryptTo(t, wrapping.Public(), private)
	message := []byte("nothing signs this")

	if _, _, err := enclave.SignWrappedWith(wrapping, point, good, message); err != nil {
		t.Fatalf("the good key: %v", err)
	}

	// Shapes the package refuses before any thread is made.
	for name, c := range map[string]struct{ public, encrypted []byte }{
		"no public key":         {nil, good},
		"a P-256 public key":    {wrapping.Public(), good},
		"a compressed point":    {append([]byte{2}, point[1:]...), good},
		"a long public key":     {append(append([]byte{}, point...), 0), good},
		"no encrypted key":      {point, nil},
		"a short encrypted key": {point, good[:len(good)-1]},
		"a long encrypted key":  {point, append(append([]byte{}, good...), 0)},
	} {
		_, _, err := enclave.SignWrappedWith(wrapping, c.public, c.encrypted, message)
		if !errors.Is(err, enclave.ErrInvalid) {
			t.Fatalf("%s: %v", name, err)
		}

		_, _, err = enclave.SignWrapped("label", c.public, c.encrypted, message)
		if !errors.Is(err, enclave.ErrInvalid) {
			t.Fatalf("%s, by label: %v", name, err)
		}
	}

	if _, _, err := enclave.SignWrapped("", point, good, message); !errors.Is(err, enclave.ErrInvalid) {
		t.Fatalf("no label: %v", err)
	}

	// 280 bytes that are not the key encrypted to this wrapping key.
	flipped := func(at int) []byte {
		out := append([]byte{}, good...)
		out[at] ^= 1

		return out
	}

	other := standIn(t)

	// A plaintext of the right length that is not a key: 280 bytes need 199.
	notAKey := append([]byte{}, private...)
	notAKey[0] = 0x02

	zeroScalar := append(append([]byte{}, point...), make([]byte, 66)...)

	for name, encrypted := range map[string][]byte{
		"a flipped bit in the one-time point": flipped(10),
		"a flipped bit in the ciphertext":     flipped(100),
		"a flipped bit in the tag":            flipped(len(good) - 1),
		"encrypted to another key":            encryptTo(t, other.Public(), private),
		"random bytes":                        randomBytes(t, enclave.WrappedSize),
		"a first byte that is not 0x04":       encryptTo(t, wrapping.Public(), notAKey),
		"a scalar of zero":                    encryptTo(t, wrapping.Public(), zeroScalar),
	} {
		r, s, err := enclave.SignWrappedWith(wrapping, point, encrypted, message)
		if err == nil {
			t.Fatalf("%s signed (verifies: %v)", name, verifies521(t, point, message, r, s))
		}

		if !errors.Is(err, enclave.ErrInvalid) && !errors.Is(err, enclave.ErrMismatch) &&
			!errors.Is(err, enclave.ErrInternal) && !errors.Is(err, enclave.ErrRefused) {
			t.Fatalf("%s: an error of no kind: %v", name, err)
		}

		t.Logf("%s: %v", name, err)
	}

	// What decrypts and does not begin as a key does is refused as that, by
	// the package, before the framework is given it. (Its length cannot be
	// wrong here: the encrypted key's size, checked first, fixes it.)
	_, _, err := enclave.SignWrappedWith(wrapping, point, encryptTo(t, wrapping.Public(), notAKey), message)
	if !errors.Is(err, enclave.ErrInvalid) || !strings.Contains(err.Error(), "not a P-521 private key") {
		t.Fatalf("a first byte that is not 0x04: %v, want it refused as not a P-521 private key", err)
	}
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()

	out := make([]byte, n)
	if _, err := rand.Read(out); err != nil {
		t.Fatal(err)
	}

	return out
}

// Signatures asked for at once each get a thread and a stack of their own,
// and each is the right key's over the right message.
func TestWrappedSignsConcurrently(t *testing.T) {
	t.Parallel()

	wrapping := standIn(t)

	public, encrypted, err := enclave.MakeWrappedTo(wrapping)
	if err != nil {
		t.Fatalf("make: %v", err)
	}

	const signers = 16

	failures := make(chan string, signers)

	var group sync.WaitGroup

	for i := range signers {
		group.Go(func() {
			message := []byte{byte(i), 'm'}

			r, s, err := enclave.SignWrappedWith(wrapping, public, encrypted, message)
			if err != nil {
				failures <- err.Error()

				return
			}

			if !verifies521(t, public, message, r, s) {
				failures <- "a signature does not verify"
			}
		})
	}

	group.Wait()
	close(failures)

	for failure := range failures {
		t.Fatal(failure)
	}
}

// noLockChild names, to a copy of this test binary, the test to run with
// no memory it may lock.
const noLockChild = "TACITURN_TEST_NO_LOCK"

// No stack, no signature: in a process that may lock no memory, the stack
// a wrapped key is handled on cannot be had, and the package neither makes
// a key nor signs. The limit is the process's, so it is a copy of the test
// binary that lowers it and tries.
func TestWrappedNeedsItsLockedStack(t *testing.T) {
	t.Parallel()

	if os.Getenv(noLockChild) == "" {
		child := exec.CommandContext(t.Context(), os.Args[0], "-test.run", "^"+t.Name()+"$", "-test.v")

		child.Env = append(os.Environ(), noLockChild+"=1")

		out, err := child.CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("refused without a locked stack")) {
			t.Fatalf("the child: %v\n%s", err, out)
		}

		return
	}

	wrapping := standIn(t)

	// A key made while memory can still be locked, to sign with after.
	public, encrypted, err := enclave.MakeWrappedTo(wrapping)
	if err != nil {
		t.Fatalf("make: %v", err)
	}

	if err = unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		t.Fatalf("lowering the limit on locked memory: %v", err)
	}

	if _, _, err = enclave.MakeWrappedTo(wrapping); !errors.Is(err, enclave.ErrInternal) ||
		!strings.Contains(err.Error(), "locked in memory") {
		t.Fatalf("make with no memory to lock: %v", err)
	}

	r, s, err := enclave.SignWrappedWith(wrapping, public, encrypted, []byte("nothing signs this"))
	if !errors.Is(err, enclave.ErrInternal) || !strings.Contains(err.Error(), "locked in memory") ||
		r != nil || s != nil {
		t.Fatalf("sign with no memory to lock: %v %v %v", r, s, err)
	}

	t.Log("refused without a locked stack: ", err)
}
