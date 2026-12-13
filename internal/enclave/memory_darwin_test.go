//go:build darwin && cgo

package enclave_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"os"
	"os/exec"
	"slices"
	"testing"

	"github.com/forkcloser/taciturn/internal/enclave"
	"github.com/forkcloser/taciturn/internal/memscan"
)

// What a wrapped key leaves in the memory of the process that uses it
// (docs/design.md F27, "Tests"). The process under measurement is this
// one, and it is never given the key: a second process makes it, or opens
// it, and says of it only the hashes memscan looks for. Once a scan has
// found nothing, the second process gives the values themselves, in two
// halves, and the scan is shown to find each where it is then put: a scan
// that finds nothing is worth what the same scan finds when the value is
// there.
//
// With a P-256 key made in software where the enclave key would be, this
// runs anywhere. With an enclave key, it is the hardware lane's, and gates
// a release.

const knowsEnv = "TACITURN_TEST_ENCLAVE_KNOWS"

// The values the second process knows, by the number it gives each.
const (
	valueKey = iota + 1
	valueNonce
	valueInverse
)

func valueName(value int) string {
	switch value {
	case valueKey:
		return "the key"
	case valueNonce:
		return "the last signature's nonce"
	case valueInverse:
		return "the inverse of the last signature's nonce"
	default:
		return fmt.Sprintf("value %d", value)
	}
}

// How many signatures a wrapped key makes before its process is read.
const signatures = 100

// question is what the process under measurement asks of the second one.
type question struct {
	// Ask is "key": make a P-521 key and encrypt it to Point. "wrapping":
	// make a P-256 key for a wrapped key to be encrypted to. "opened":
	// decrypt Encrypted with that key, and take what comes out as the key.
	// "nonce": compute, from the signature (R, S) of the key over Message,
	// the nonce and its inverse. "halves": give every value known, in two
	// halves.
	Ask       string `json:"ask"`
	Point     []byte `json:"point,omitempty"`
	Encrypted []byte `json:"encrypted,omitempty"`
	R         []byte `json:"r,omitempty"`
	S         []byte `json:"s,omitempty"`
	Message   []byte `json:"message,omitempty"`
}

// halves is a value as mask and masked: their XOR is the value.
type halves struct {
	Value  int    `json:"value"`
	Mask   []byte `json:"mask"`
	Masked []byte `json:"masked"`
}

type answer struct {
	Refused   string           `json:"refused,omitempty"`
	Salt      memscan.Salt     `json:"salt"`
	Public    []byte           `json:"public,omitempty"`
	Encrypted []byte           `json:"encrypted,omitempty"`
	Targets   []memscan.Target `json:"targets,omitempty"`
	Halves    []halves         `json:"halves,omitempty"`
}

// knowing is the second process's state: everything the first is not to
// hold.
type knowing struct {
	salt     memscan.Salt
	wrapping *ecdh.PrivateKey
	values   map[int][]byte
}

// TestHelperKnowsTheKeys is the second process: it answers questions on
// its fourth descriptor, read from its third, until the third closes.
func TestHelperKnowsTheKeys(t *testing.T) { //nolint:paralleltest // the one test of its process
	if os.Getenv(knowsEnv) == "" {
		t.Skip("a helper: it runs as the child of the memory tests")
	}

	questions := json.NewDecoder(os.NewFile(3, "questions"))
	answers := json.NewEncoder(os.NewFile(4, "answers"))

	known := &knowing{values: map[int][]byte{}}
	_, _ = rand.Read(known.salt[:])

	for {
		var asked question

		err := questions.Decode(&asked)
		if err != nil {
			return
		}

		reply := known.answer(t, asked)
		reply.Salt = known.salt

		err = answers.Encode(reply)
		if err != nil {
			t.Fatal(err)
		}
	}
}

func (k *knowing) answer(t *testing.T, asked question) answer {
	t.Helper()

	switch asked.Ask {
	case "key":
		point, private := p521Bytes(t)
		k.values[valueKey] = private[enclave.P521PointSize:]

		return answer{
			Public:    point,
			Encrypted: encryptTo(t, asked.Point, private),
			Targets:   k.targets(t, valueKey),
		}
	case "wrapping":
		key, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		k.wrapping = key

		return answer{Public: key.PublicKey().Bytes()}
	case "opened":
		private := decryptWith(t, k.wrapping, asked.Encrypted)
		if len(private) != enclave.P521PointSize+scalarSize || private[0] != 0x04 {
			return answer{Refused: fmt.Sprintf("what opened is %d bytes, not a P-521 private key", len(private))}
		}

		point, scalar := private[:enclave.P521PointSize], private[enclave.P521PointSize:]

		// The scalar is the one the point is of, by Go's arithmetic.
		own, err := ecdh.P521().NewPrivateKey(scalar)
		if err != nil || !bytes.Equal(own.PublicKey().Bytes(), point) {
			return answer{Refused: fmt.Sprintf("the scalar that opened is not its point's: %v", err)}
		}

		k.values[valueKey] = scalar

		return answer{Public: point, Targets: k.targets(t, valueKey)}
	case "nonce":
		nonce, inverse, err := nonceOf(k.values[valueKey], asked.R, asked.S, asked.Message)
		if err != nil {
			return answer{Refused: err.Error()}
		}

		k.values[valueNonce], k.values[valueInverse] = nonce, inverse

		return answer{Targets: append(k.targets(t, valueNonce), k.targets(t, valueInverse)...)}
	case "halves":
		var reply answer

		for _, number := range slices.Sorted(maps.Keys(k.values)) {
			value := k.values[number]
			mask := make([]byte, len(value))
			masked := make([]byte, len(value))

			_, _ = rand.Read(mask)

			for i := range value {
				masked[i] = value[i] ^ mask[i]
			}

			reply.Halves = append(reply.Halves, halves{Value: number, Mask: mask, Masked: masked})
		}

		return reply
	default:
		return answer{Refused: "no such question: " + asked.Ask}
	}
}

func (k *knowing) targets(t *testing.T, number int) []memscan.Target {
	t.Helper()

	targets, err := memscan.Targets(k.salt, number, k.values[number])
	if err != nil {
		t.Fatal(err)
	}

	return targets
}

// A P-521 scalar, and each of the values looked for: 66 bytes.
const scalarSize = 66

// nonceOf computes, from a signature of the key over the message, the
// nonce that made it and that nonce's inverse: k = (z + r·d)/s mod n, each
// most significant byte first. The nonce is checked against the
// signature's r before it is given.
func nonceOf(scalar, sigR, sigS, message []byte) (nonce, inverse []byte, err error) {
	if len(scalar) != scalarSize {
		return nil, nil, fmt.Errorf("no key to compute a nonce with: %d bytes", len(scalar))
	}

	order := elliptic.P521().Params().N
	digest := sha512.Sum512(message)

	// A SHA-512 digest is shorter than the order: it is the integer whole.
	hashed := new(big.Int).SetBytes(digest[:])
	private := new(big.Int).SetBytes(scalar)
	r, s := new(big.Int).SetBytes(sigR), new(big.Int).SetBytes(sigS)

	inverseS := new(big.Int).ModInverse(s, order)
	if inverseS == nil {
		return nil, nil, errors.New("the signature's s has no inverse")
	}

	k := new(big.Int).Mul(r, private)
	k.Add(k, hashed)
	k.Mul(k, inverseS)
	k.Mod(k, order)

	nonce = k.FillBytes(make([]byte, scalarSize))

	// The check: r is the x of nonce·G, reduced.
	asKey, err := ecdh.P521().NewPrivateKey(nonce)
	if err != nil {
		return nil, nil, fmt.Errorf("the nonce computed: %w", err)
	}

	abscissa := new(big.Int).SetBytes(asKey.PublicKey().Bytes()[1 : 1+scalarSize])
	if abscissa.Mod(abscissa, order).Cmp(r) != 0 {
		return nil, nil, errors.New("the nonce computed does not give the signature's r")
	}

	inverseK := new(big.Int).ModInverse(k, order)

	return nonce, inverseK.FillBytes(make([]byte, scalarSize)), nil
}

// second is the second process, as the first one holds it.
type second struct {
	questions *json.Encoder
	answers   *json.Decoder
	said      *bytes.Buffer
}

// theSecondProcess starts it; it ends with the test.
func theSecondProcess(t *testing.T) *second {
	t.Helper()

	questionsIn, questionsOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}

	answersIn, answersOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}

	said := &bytes.Buffer{}

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperKnowsTheKeys$", "-test.v")

	cmd.Env = append(os.Environ(), knowsEnv+"=1")
	cmd.ExtraFiles = []*os.File{questionsIn, answersOut}
	cmd.Stdout = said
	cmd.Stderr = said

	err = cmd.Start()
	if err != nil {
		t.Fatal(err)
	}

	_ = questionsIn.Close()
	_ = answersOut.Close()

	t.Cleanup(func() {
		_ = questionsOut.Close()
		_ = cmd.Wait()
		_ = answersIn.Close()
	})

	return &second{questions: json.NewEncoder(questionsOut), answers: json.NewDecoder(answersIn), said: said}
}

func (s *second) ask(t *testing.T, asked question) answer {
	t.Helper()

	err := s.questions.Encode(asked)
	if err != nil {
		t.Fatalf("asking the second process %q: %v", asked.Ask, err)
	}

	var reply answer

	err = s.answers.Decode(&reply)
	if err != nil {
		t.Fatalf("the second process gave no answer to %q: %v\n%s", asked.Ask, err, s.said)
	}

	if reply.Refused != "" {
		t.Fatalf("the second process, asked %q: %s", asked.Ask, reply.Refused)
	}

	return reply
}

// read scans this process for the targets, and fails the test on a scan
// that did not read everything.
func read(t *testing.T, salt memscan.Salt, targets []memscan.Target) memscan.Result {
	t.Helper()

	result, err := memscan.Scan(salt, targets)
	if err != nil {
		t.Fatal(err)
	}

	if result.Regions == 0 || result.Bytes == 0 {
		t.Fatalf("the scan read %d regions and %d bytes: it read nothing", result.Regions, result.Bytes)
	}

	if result.Unread != 0 {
		t.Fatalf("the scan was refused %d pieces of this process's writable memory: it says nothing", result.Unread)
	}

	return result
}

// nothingIsLeft fails the test for every place a value stands in this
// process, and gives what the scan read.
func nothingIsLeft(t *testing.T, salt memscan.Salt, targets []memscan.Target, after string) {
	t.Helper()

	result := read(t, salt, targets)

	t.Logf("%s: %d regions and %d bytes read, %d places", after, result.Regions, result.Bytes, len(result.Places))

	for _, place := range result.Places {
		t.Errorf("%s, %s is in this process's memory: %s", after, valueName(place.Value), place)
	}

	if result.Dropped != 0 {
		t.Errorf("%s: and %d more windows, in places beyond those", after, result.Dropped)
	}
}

// How many more times a key is used to show that its stack does not stay.
const more = 64

// What the package's C says of the stack it maps for one use of a wrapped
// key: its tag (TACITURN_STACK_TAG, VM_MEMORY_APPLICATION_SPECIFIC_1) and
// its size (TACITURN_STACK). Were either another, no stack would be seen
// below, and noStackStays says so.
const (
	stackTag  = 240
	stackSize = 1 << 20
)

// noStackStays uses a key `more` times more, and fails the test unless the
// stack of a use is seen mapped while the uses run and, once they are done,
// nothing is mapped under the stacks' tag that was not before them. The
// process's memory as a whole says nothing here: the Go runtime starts
// threads of its own while a use waits, each with a stack of megabytes.
func noStackStays(t *testing.T, use func(i int) error) {
	t.Helper()

	before, _ := memscan.Mapped(stackTag)

	// Another goroutine looks, again and again, for as long as the uses
	// run, and keeps the most it saw.
	done := make(chan struct{})
	seen := make(chan uint64)

	go func() {
		var most uint64

		for {
			select {
			case <-done:
				seen <- most

				return
			default:
			}

			if mapped, _ := memscan.Mapped(stackTag); mapped > most {
				most = mapped
			}
		}
	}()

	var err error

	for i := range more {
		if err = use(i); err != nil {
			break
		}
	}

	close(done)

	most := <-seen

	if err != nil {
		t.Fatal(err)
	}

	if most < before+stackSize {
		t.Fatalf("while %d more uses ran, at most %d bytes were mapped under tag %d, and %d before them: "+
			"no stack of a use was seen, this test does not know the package's stacks", more, most, stackTag, before)
	}

	if after, regions := memscan.Mapped(stackTag); after != before {
		t.Fatalf("after %d more uses, %d bytes in %d regions are mapped under the stacks' tag, and %d before them: "+
			"a stack stays mapped", more, after, regions, before)
	}
}

// theScanFinds shows the scan on the very values it found nothing of: each
// is put in this process, found there whole, found with a byte written
// over, and not found once cleared.
func theScanFinds(t *testing.T, salt memscan.Salt, targets []memscan.Target, values []halves, want ...int) {
	t.Helper()

	whole := scalarSize - memscan.Window + 1

	shown := []int{}

	for _, value := range values {
		shown = append(shown, value.Value)

		planted, err := memscan.Plant(value.Mask, value.Masked)
		if err != nil {
			t.Fatal(err)
		}

		t.Cleanup(planted.Clear)

		found := func(windows int) {
			t.Helper()

			result := read(t, salt, targets)

			if len(result.Places) != 1 || result.Places[0].Value != value.Value ||
				result.Places[0].Address != planted.Address() || result.Places[0].Reversed ||
				result.Places[0].Windows != windows {
				t.Fatalf("%s was put at 0x%x and the scan found %v, want it there with %d windows",
					valueName(value.Value), planted.Address(), result.Places, windows)
			}
		}

		found(whole)

		// A byte written over in the middle takes away the windows it is in.
		planted.Damage()
		found(whole - memscan.Window)

		planted.Clear()

		if result := read(t, salt, targets); len(result.Places) != 0 {
			t.Fatalf("%s was cleared and the scan found %v", valueName(value.Value), result.Places)
		}
	}

	if !slices.Equal(shown, want) {
		t.Fatalf("the scan was shown on the values %v, want %v", shown, want)
	}
}

// signingLeavesNothing has the second process make a key and encrypt it to
// the point, signs with it by the package's own path, and reads this
// process for the key and for what the last signature's nonce gives away.
func signingLeavesNothing(
	t *testing.T,
	wrappingPoint []byte,
	sign func(public, encrypted, message []byte) (*big.Int, *big.Int, error),
) {
	t.Helper()

	other := theSecondProcess(t)
	key := other.ask(t, question{Ask: "key", Point: wrappingPoint})

	var (
		message []byte
		r, s    *big.Int
		err     error
	)

	for i := range signatures {
		message = fmt.Appendf(nil, "signature %d of a key this process never held", i)

		r, s, err = sign(key.Public, key.Encrypted, message)
		if err != nil {
			t.Fatalf("signature %d: %v", i, err)
		}
	}

	if !verifies521(t, key.Public, message, r, s) {
		t.Fatal("the last signature does not verify")
	}

	nonce := other.ask(t, question{Ask: "nonce", R: r.Bytes(), S: s.Bytes(), Message: message})
	targets := slices.Concat(key.Targets, nonce.Targets)

	nothingIsLeft(t, key.Salt, targets, fmt.Sprintf("after %d signatures", signatures))

	noStackStays(t, func(i int) error {
		_, _, err := sign(key.Public, key.Encrypted, message)
		if err != nil {
			return fmt.Errorf("signature %d more: %w", i, err)
		}

		return nil
	})

	theScanFinds(t, key.Salt, targets, other.ask(t, question{Ask: "halves"}).Halves, valueKey, valueNonce, valueInverse)
}

// refusingLeavesNothing has the second process make a key and encrypt it
// to the point, then asks for signatures by a record that gives another
// key's public half. The package builds the key, finds it is not the
// record's and refuses (F27): the way out a record whose public key was
// replaced takes, and one on which the key has been built and has not
// signed. This process is then read for the key.
func refusingLeavesNothing(
	t *testing.T,
	wrappingPoint []byte,
	sign func(public, encrypted, message []byte) (*big.Int, *big.Int, error),
) {
	t.Helper()

	other := theSecondProcess(t)
	key := other.ask(t, question{Ask: "key", Point: wrappingPoint})

	// Another key's public half. Its private half is no value looked for.
	another, _ := p521Bytes(t)

	for i := range signatures {
		_, _, err := sign(another, key.Encrypted, fmt.Appendf(nil, "refusal %d of a key this process never held", i))
		if !errors.Is(err, enclave.ErrMismatch) {
			t.Fatalf("refusal %d: %v, want ErrMismatch", i, err)
		}
	}

	nothingIsLeft(t, key.Salt, key.Targets, fmt.Sprintf("after %d refusals", signatures))

	theScanFinds(t, key.Salt, key.Targets, other.ask(t, question{Ask: "halves"}).Halves, valueKey)
}

// withTheStandIn signs with a wrapped key by a P-256 key made in software
// where the enclave key would be.
func withTheStandIn(
	t *testing.T,
) (point []byte, sign func(public, encrypted, message []byte) (*big.Int, *big.Int, error)) {
	t.Helper()

	wrapping := standIn(t)

	return wrapping.Public(), func(public, encrypted, message []byte) (*big.Int, *big.Int, error) {
		return enclave.SignWrappedWith(wrapping, public, encrypted, message)
	}
}

// withTheEnclave signs with a wrapped key by the path the agent takes: the
// enclave key is in the keychain, looked up by its label for every
// signature.
func withTheEnclave(
	t *testing.T,
) (point []byte, sign func(public, encrypted, message []byte) (*big.Int, *big.Int, error)) {
	t.Helper()

	requireKeychain(t)

	name := label(t)

	wrapping, err := enclave.Generate(enclave.ClassAfterFirstUnlock)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}

	t.Cleanup(wrapping.Close)

	if err = wrapping.Store(name); err != nil {
		t.Fatalf("store: %v", err)
	}

	return wrapping.Public(), func(public, encrypted, message []byte) (*big.Int, *big.Int, error) {
		return enclave.SignWrapped(name, public, encrypted, message)
	}
}

// A wrapped key that signs leaves nothing of itself, nor of its last
// signature's nonce, in the process that signed.
func TestWrappedSigningLeavesNothing(t *testing.T) { //nolint:paralleltest // it reads the process's whole memory
	point, sign := withTheStandIn(t)
	signingLeavesNothing(t, point, sign)
}

// The same, with the enclave key.
func TestWrappedSigningLeavesNothingWithTheEnclave(t *testing.T) { //nolint:paralleltest // as above
	point, sign := withTheEnclave(t)
	signingLeavesNothing(t, point, sign)
}

// A wrapped key that is built and then refused, since its record gives
// another key's public half, leaves nothing of itself in the process that
// refused.
func TestWrappedRefusalLeavesNothing(t *testing.T) { //nolint:paralleltest // it reads the process's whole memory
	point, sign := withTheStandIn(t)
	refusingLeavesNothing(t, point, sign)
}

// The same, with the enclave key.
func TestWrappedRefusalLeavesNothingWithTheEnclave(t *testing.T) { //nolint:paralleltest // as above
	point, sign := withTheEnclave(t)
	refusingLeavesNothing(t, point, sign)
}

// A wrapped key that the package makes leaves nothing of itself in the
// process that made it. Nobody chose its bytes: it is encrypted to a key
// whose private half the second process alone has, which opens it there.
func TestWrappedMakingLeavesNothing(t *testing.T) { //nolint:paralleltest // it reads the process's whole memory
	other := theSecondProcess(t)

	wrapping, err := enclave.NewStandInFor(other.ask(t, question{Ask: "wrapping"}).Public)
	if err != nil {
		t.Fatalf("stand-in: %v", err)
	}

	defer wrapping.Close()

	public, encrypted, err := enclave.MakeWrappedTo(wrapping)
	if err != nil {
		t.Fatalf("make: %v", err)
	}

	opened := other.ask(t, question{Ask: "opened", Encrypted: encrypted})
	if !bytes.Equal(opened.Public, public) {
		t.Fatal("the key that opened in the second process is not the one made here")
	}

	nothingIsLeft(t, opened.Salt, opened.Targets, "after a key was made")

	noStackStays(t, func(i int) error {
		_, _, err := enclave.MakeWrappedTo(wrapping)
		if err != nil {
			return fmt.Errorf("key %d more: %w", i, err)
		}

		return nil
	})

	theScanFinds(t, opened.Salt, opened.Targets, other.ask(t, question{Ask: "halves"}).Halves, valueKey)
}
