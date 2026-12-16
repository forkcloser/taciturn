//go:build darwin && cgo

package enclave

/*
#define __STDC_WANT_LIB_EXT1__ 1
#include "enclave.h"
#include <errno.h>
#include <mach/vm_statistics.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

// How a wrapped key is encrypted to its enclave key (docs/design.md F27):
// a one-time P-256 point in the clear, then AES-128-GCM under a key the
// X9.63 derivation with SHA-256 gives, then the 16-byte tag.
#define TACITURN_WRAP kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM

// A P-521 key as the framework gives and takes it: 0x04, X, Y and, for a
// private key, K, each of 66 bytes.
#define TACITURN_P521_POINT 133
#define TACITURN_P521_PRIVATE 199

// The stack a wrapped key is handled on: a megabyte, over a guard page.
#define TACITURN_STACK ((size_t)1 << 20)

// The tag its mapping carries, the first of those the system keeps for an
// application's own use: what tells such a stack from every other mapping
// of the process, to a tool that lists them and to the package's tests.
#define TACITURN_STACK_TAG VM_MEMORY_APPLICATION_SPECIFIC_1

// Where a piece of work on the signing thread stopped. 0 is done.
enum {
	TACITURN_DONE = 0,
	TACITURN_NO_STACK,   // the stack could not be mapped
	TACITURN_NO_LOCK,    // the stack could not be locked in memory
	TACITURN_NO_THREAD,  // the thread could not be made
	TACITURN_AT_LOOKUP,  // the keychain did not give the enclave key
	TACITURN_AT_DECRYPT, // the enclave key did not decrypt the encrypted key
	TACITURN_AT_SHAPE,   // what was decrypted, or made, is not a P-521 private key
	TACITURN_AT_BUILD,   // the framework did not build a key from the bytes
	TACITURN_AT_PUBLIC,  // the key built is not the one whose public half was given
	TACITURN_AT_SIGN,    // the key did not sign
	TACITURN_AT_VERIFY,  // the signature does not verify with the public half given
	TACITURN_AT_MAKE,    // the framework did not make a P-521 key
	TACITURN_AT_EXPORT,  // the framework did not give the new key's bytes
	TACITURN_AT_ENCRYPT, // the bytes were not encrypted to the enclave key
};

// taciturn_outcome is what a piece of work on the signing thread gives
// back: where it stopped and why, and what it made. Nothing in it is a
// private key, its bytes, or a reference to one.
typedef struct {
	int stage;
	taciturn_error error;
	// Made: the new key's public point and its encrypted form.
	unsigned char made_point[TACITURN_P521_POINT];
	CFDataRef made_cipher;
	// Signed: the signature, DER.
	CFDataRef signature;
} taciturn_outcome;

// taciturn_work is one piece of work for the signing thread: what the
// thread that asks gives it, and where the outcome goes. It lives on that
// thread's C stack for the time of the call.
typedef struct {
	// label names the enclave key in the keychain. wrapping, when it is
	// not NULL, is that key given instead of looked up: the key to encrypt
	// to when a key is made, and the tests' stand-in when one signs.
	const char *label;
	SecKeyRef wrapping;
	// To sign: the encrypted key, the public point of the key it has to
	// be, and the message.
	const unsigned char *cipher;
	size_t cipher_size;
	const unsigned char *point;
	const void *message;
	size_t message_size;

	taciturn_outcome *out;
} taciturn_work;

// taciturn_wipe clears the bytes of a CFData and releases it.
static void taciturn_wipe(CFDataRef data) {
	if (data != NULL) {
		memset_s((void *)CFDataGetBytePtr(data), CFDataGetLength(data), 0, CFDataGetLength(data));
		CFRelease(data);
	}
}

static void taciturn_stop(taciturn_work *work, int stage, CFErrorRef err) {
	work->out->stage = stage;
	taciturn_capture(err, &work->out->error);
}

// taciturn_p521 is the attributes of a P-521 key of the class given
// (kSecAttrKeyClassPrivate or kSecAttrKeyClassPublic), to build one from
// its bytes.
static CFMutableDictionaryRef taciturn_p521(CFStringRef class) {
	int bits = 521;
	CFNumberRef size = CFNumberCreate(NULL, kCFNumberIntType, &bits);
	CFMutableDictionaryRef attributes = taciturn_dictionary();
	CFDictionarySetValue(attributes, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
	CFDictionarySetValue(attributes, kSecAttrKeyClass, class);
	CFDictionarySetValue(attributes, kSecAttrKeySizeInBits, size);
	CFRelease(size);
	return attributes;
}

// taciturn_make_run has the framework make a P-521 key, takes its bytes,
// encrypts them to the public half of work->wrapping and clears them. This
// is the one place a private key's bytes are asked of the framework
// (docs/design.md, "Signing").
static void *taciturn_make_run(void *arg) {
	taciturn_work *work = arg;
	CFErrorRef err = NULL;

	SecKeyRef wrapping_public = SecKeyCopyPublicKey(work->wrapping);
	if (wrapping_public == NULL) {
		taciturn_stop(work, TACITURN_AT_ENCRYPT, NULL);
		return NULL;
	}

	int bits = 521;
	CFNumberRef size = CFNumberCreate(NULL, kCFNumberIntType, &bits);
	CFMutableDictionaryRef private_attributes = taciturn_dictionary();
	CFDictionarySetValue(private_attributes, kSecAttrIsPermanent, kCFBooleanFalse);
	CFMutableDictionaryRef attributes = taciturn_dictionary();
	CFDictionarySetValue(attributes, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
	CFDictionarySetValue(attributes, kSecAttrKeySizeInBits, size);
	CFDictionarySetValue(attributes, kSecPrivateKeyAttrs, private_attributes);
	SecKeyRef key = SecKeyCreateRandomKey(attributes, &err);
	CFRelease(attributes);
	CFRelease(private_attributes);
	CFRelease(size);
	if (key == NULL) {
		CFRelease(wrapping_public);
		taciturn_stop(work, TACITURN_AT_MAKE, err);
		return NULL;
	}

	CFDataRef plain = SecKeyCopyExternalRepresentation(key, &err);
	CFRelease(key);
	if (plain == NULL) {
		CFRelease(wrapping_public);
		taciturn_stop(work, TACITURN_AT_EXPORT, err);
		return NULL;
	}
	if (CFDataGetLength(plain) != TACITURN_P521_PRIVATE || CFDataGetBytePtr(plain)[0] != 0x04) {
		taciturn_wipe(plain);
		CFRelease(wrapping_public);
		taciturn_stop(work, TACITURN_AT_SHAPE, NULL);
		return NULL;
	}
	memcpy(work->out->made_point, CFDataGetBytePtr(plain), TACITURN_P521_POINT);

	work->out->made_cipher = SecKeyCreateEncryptedData(wrapping_public, TACITURN_WRAP, plain, &err);
	taciturn_wipe(plain);
	CFRelease(wrapping_public);
	if (work->out->made_cipher == NULL) {
		taciturn_stop(work, TACITURN_AT_ENCRYPT, err);
		return NULL;
	}

	work->out->stage = TACITURN_DONE;
	return NULL;
}

// taciturn_sign_run finds the enclave key, has it decrypt the encrypted
// key, builds the P-521 key and clears the bytes, checks the key against
// the public point given, signs SHA-512 of the message, and checks the
// signature with that point. The key is released on every way out.
static void *taciturn_sign_run(void *arg) {
	taciturn_work *work = arg;
	CFErrorRef err = NULL;

	SecKeyRef wrapping = work->wrapping;
	if (wrapping != NULL) {
		CFRetain(wrapping);
	} else {
		wrapping = taciturn_lookup(work->label, &work->out->error);
		if (wrapping == NULL) {
			work->out->stage = TACITURN_AT_LOOKUP;
			return NULL;
		}
	}

	CFDataRef cipher = CFDataCreate(NULL, work->cipher, work->cipher_size);
	CFDataRef plain = SecKeyCreateDecryptedData(wrapping, TACITURN_WRAP, cipher, &err);
	CFRelease(cipher);
	CFRelease(wrapping);
	if (plain == NULL) {
		taciturn_stop(work, TACITURN_AT_DECRYPT, err);
		return NULL;
	}
	if (CFDataGetLength(plain) != TACITURN_P521_PRIVATE || CFDataGetBytePtr(plain)[0] != 0x04) {
		taciturn_wipe(plain);
		taciturn_stop(work, TACITURN_AT_SHAPE, NULL);
		return NULL;
	}

	CFMutableDictionaryRef attributes = taciturn_p521(kSecAttrKeyClassPrivate);
	SecKeyRef key = SecKeyCreateWithData(plain, attributes, &err);
	taciturn_wipe(plain);
	CFRelease(attributes);
	if (key == NULL) {
		taciturn_stop(work, TACITURN_AT_BUILD, err);
		return NULL;
	}

	// The key built has to be the record's: an encrypted key can be made by
	// whoever has the enclave key's public half (docs/design.md F27).
	SecKeyRef public = SecKeyCopyPublicKey(key);
	CFDataRef point = public != NULL ? SecKeyCopyExternalRepresentation(public, &err) : NULL;
	if (public != NULL) {
		CFRelease(public);
	}
	int same = point != NULL && CFDataGetLength(point) == TACITURN_P521_POINT &&
		memcmp(CFDataGetBytePtr(point), work->point, TACITURN_P521_POINT) == 0;
	if (point != NULL) {
		CFRelease(point);
	}
	if (!same) {
		CFRelease(key);
		taciturn_stop(work, TACITURN_AT_PUBLIC, err);
		return NULL;
	}

	CFDataRef message = CFDataCreate(NULL, work->message, work->message_size);
	CFDataRef signature = SecKeyCreateSignature(key, kSecKeyAlgorithmECDSASignatureMessageX962SHA512, message, &err);
	CFRelease(key);
	if (signature == NULL) {
		CFRelease(message);
		taciturn_stop(work, TACITURN_AT_SIGN, err);
		return NULL;
	}

	// And the signature has to verify with the point given, by a key built
	// from that point alone: whatever the framework made of the decrypted
	// bytes, nothing leaves that the record's public key does not verify.
	CFDataRef given = CFDataCreate(NULL, work->point, TACITURN_P521_POINT);
	attributes = taciturn_p521(kSecAttrKeyClassPublic);
	SecKeyRef recorded = SecKeyCreateWithData(given, attributes, &err);
	CFRelease(attributes);
	CFRelease(given);
	if (recorded == NULL) {
		CFRelease(signature);
		CFRelease(message);
		taciturn_stop(work, TACITURN_AT_VERIFY, err);
		return NULL;
	}
	Boolean verified = SecKeyVerifySignature(recorded, kSecKeyAlgorithmECDSASignatureMessageX962SHA512, message, signature, &err);
	CFRelease(recorded);
	CFRelease(message);
	if (!verified) {
		CFRelease(signature);
		taciturn_stop(work, TACITURN_AT_VERIFY, err);
		return NULL;
	}

	work->out->signature = signature;
	work->out->stage = TACITURN_DONE;
	return NULL;
}

// taciturn_apart runs the work on a thread made for it alone, on a stack
// that is this function's own mapping, locked in memory so that no page of
// it goes to the swap file, with every signal blocked. When the thread has
// ended the whole stack is cleared and unmapped. The calling thread touches
// no key. No stack, no work: a failure here is the work's stage, and run
// was never called (docs/design.md F23, "Signing").
static void taciturn_apart(void *(*run)(void *), taciturn_work *work) {
	// Until the work says otherwise, it did not run.
	work->out->stage = TACITURN_NO_THREAD;

	size_t page = (size_t)getpagesize();
	// With MAP_ANON, the descriptor is where mmap takes the tag.
	unsigned char *map = mmap(NULL, page + TACITURN_STACK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, VM_MAKE_TAG(TACITURN_STACK_TAG), 0);
	if (map == MAP_FAILED) {
		work->out->stage = TACITURN_NO_STACK;
		work->out->error.code = errno;
		return;
	}
	if (mprotect(map, page, PROT_NONE) != 0) {
		work->out->stage = TACITURN_NO_STACK;
		work->out->error.code = errno;
		munmap(map, page + TACITURN_STACK);
		return;
	}
	if (mlock(map + page, TACITURN_STACK) != 0) {
		work->out->stage = TACITURN_NO_LOCK;
		work->out->error.code = errno;
		munmap(map, page + TACITURN_STACK);
		return;
	}

	pthread_attr_t attr;
	pthread_t thread;
	int rc = pthread_attr_init(&attr);
	if (rc == 0) {
		rc = pthread_attr_setstack(&attr, map + page, TACITURN_STACK);
		if (rc == 0) {
			// The thread starts with every signal blocked: it inherits
			// this mask, which is put back at once.
			sigset_t all, old;
			sigfillset(&all);
			pthread_sigmask(SIG_SETMASK, &all, &old);
			rc = pthread_create(&thread, &attr, run, work);
			pthread_sigmask(SIG_SETMASK, &old, NULL);
		}
		pthread_attr_destroy(&attr);
	}
	if (rc != 0) {
		work->out->stage = TACITURN_NO_THREAD;
		work->out->error.code = rc;
	} else {
		pthread_join(thread, NULL);
	}

	memset_s(map + page, TACITURN_STACK, 0, TACITURN_STACK);
	munmap(map, page + TACITURN_STACK);
}

// taciturn_wrapped_make makes a P-521 key encrypted to the key given.
static void taciturn_wrapped_make(SecKeyRef wrapping, taciturn_outcome *out) {
	memset(out, 0, sizeof *out);
	taciturn_work work = {.wrapping = wrapping, .out = out};
	taciturn_apart(taciturn_make_run, &work);
}

// taciturn_wrapped_sign signs with the encrypted key: by the enclave key
// under the label, or by the key given when there is one.
static void taciturn_wrapped_sign(
	const char *label, SecKeyRef wrapping,
	const void *cipher, size_t cipher_size, const void *point,
	const void *message, size_t message_size, taciturn_outcome *out) {
	memset(out, 0, sizeof *out);
	taciturn_work work = {
		.label = label,
		.wrapping = wrapping,
		.cipher = cipher,
		.cipher_size = cipher_size,
		.point = point,
		.message = message,
		.message_size = message_size,
		.out = out,
	};
	taciturn_apart(taciturn_sign_run, &work);
}

// taciturn_made_point is where an outcome holds the public point of the key
// that was made.
static const void *taciturn_made_point(const taciturn_outcome *out) {
	return out->made_point;
}

// taciturn_stand_in makes a P-256 key in software, in this process: what
// the package's tests encrypt a wrapped key to where no enclave answers.
// Nothing but the tests calls it.
static SecKeyRef taciturn_stand_in(taciturn_error *e) {
	CFErrorRef err = NULL;
	int bits = 256;
	CFNumberRef size = CFNumberCreate(NULL, kCFNumberIntType, &bits);
	CFMutableDictionaryRef private_attributes = taciturn_dictionary();
	CFDictionarySetValue(private_attributes, kSecAttrIsPermanent, kCFBooleanFalse);
	CFMutableDictionaryRef attributes = taciturn_dictionary();
	CFDictionarySetValue(attributes, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
	CFDictionarySetValue(attributes, kSecAttrKeySizeInBits, size);
	CFDictionarySetValue(attributes, kSecPrivateKeyAttrs, private_attributes);
	SecKeyRef key = SecKeyCreateRandomKey(attributes, &err);
	taciturn_capture(err, e);
	CFRelease(attributes);
	CFRelease(private_attributes);
	CFRelease(size);
	return key;
}

// taciturn_stand_in_point is the public half of a stand-in, as a point.
static CFDataRef taciturn_stand_in_point(SecKeyRef key, taciturn_error *e) {
	CFErrorRef err = NULL;
	SecKeyRef public = SecKeyCopyPublicKey(key);
	if (public == NULL) {
		e->code = 0;
		strncpy(e->message, "no public key", sizeof e->message);
		return NULL;
	}
	CFDataRef point = SecKeyCopyExternalRepresentation(public, &err);
	taciturn_capture(err, e);
	CFRelease(public);
	return point;
}

// taciturn_stand_in_public builds a P-256 public key from its point: a
// stand-in that a wrapped key can be encrypted to and that decrypts
// nothing, for a test in which another process holds the private half.
// Nothing but the tests calls it.
static SecKeyRef taciturn_stand_in_public(const void *point, size_t size, taciturn_error *e) {
	CFErrorRef err = NULL;
	int bits = 256;
	CFNumberRef number = CFNumberCreate(NULL, kCFNumberIntType, &bits);
	CFMutableDictionaryRef attributes = taciturn_dictionary();
	CFDictionarySetValue(attributes, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
	CFDictionarySetValue(attributes, kSecAttrKeyClass, kSecAttrKeyClassPublic);
	CFDictionarySetValue(attributes, kSecAttrKeySizeInBits, number);
	CFDataRef data = CFDataCreate(NULL, point, size);
	SecKeyRef key = SecKeyCreateWithData(data, attributes, &err);
	taciturn_capture(err, e);
	CFRelease(data);
	CFRelease(attributes);
	CFRelease(number);
	return key;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"math/big"
	"unsafe"
)

// Wrapped is a wrapped key that was just made: its public point, its
// encrypted form for the record, and the enclave key it is encrypted to,
// which exists in this process alone until Store puts it in the keychain.
// It holds nothing of the P-521 private key: that was made, encrypted and
// cleared on a thread of its own before this value existed.
type Wrapped struct {
	wrapping  *Key
	public    []byte
	encrypted []byte
}

// GenerateWrapped makes an enclave key of the class and a P-521 key
// encrypted to it (docs/design.md, "Keys"). The P-521 key can be used when
// the enclave agrees to decrypt it, which is the class.
func GenerateWrapped(class Class) (*Wrapped, error) {
	wrapping, err := Generate(class)
	if err != nil {
		return nil, err
	}

	wrapping.handle.mu.Lock()
	public, encrypted, err := makeApart(wrapping.handle.ref)
	wrapping.handle.mu.Unlock()

	if err != nil {
		wrapping.Close()

		return nil, err
	}

	return &Wrapped{wrapping: wrapping, public: public, encrypted: encrypted}, nil
}

// Public is the wrapped key's public half as an uncompressed P-521 point.
func (w *Wrapped) Public() []byte {
	return append([]byte(nil), w.public...)
}

// Encrypted is the wrapped key as its record keeps it: of use to whoever
// can have the enclave key decrypt it, and to nobody else.
func (w *Wrapped) Encrypted() []byte {
	return append([]byte(nil), w.encrypted...)
}

// Store puts the enclave key in the keychain under the label, as
// Key.Store does: from then on SignWrapped finds it.
func (w *Wrapped) Store(label string) error {
	return w.wrapping.Store(label)
}

// Close releases the reference to the enclave key. Closing twice is
// harmless.
func (w *Wrapped) Close() {
	w.wrapping.Close()
}

// SignWrapped signs SHA-512 of the message with the wrapped key: the
// enclave key labelled so decrypts encrypted, and the key that comes out
// has to be the one whose public point is public, or nothing is signed and
// the error is ErrMismatch. No enclave key under the label is ErrNotFound.
// It all happens on a thread and a stack made for this signature and
// cleared after it; when those cannot be had, nothing is signed.
func SignWrapped(label string, public, encrypted, message []byte) (sigR, sigS *big.Int, err error) {
	err = ValidateLabel(label)
	if err != nil {
		return nil, nil, err
	}

	err = validateWrapped(public, encrypted)
	if err != nil {
		return nil, nil, err
	}

	_, err = AccessGroup()
	if err != nil {
		return nil, nil, err
	}

	clabel := C.CString(label)
	defer C.free(unsafe.Pointer(clabel))

	return signApart(clabel, 0, public, encrypted, message)
}

// makeApart makes a P-521 key encrypted to the key given.
func makeApart(wrapping C.SecKeyRef) (public, encrypted []byte, err error) {
	if wrapping == 0 {
		return nil, nil, fmt.Errorf("key is closed: %w", ErrInvalid)
	}

	out := newOutcome()
	defer C.free(unsafe.Pointer(out))

	C.taciturn_wrapped_make(wrapping, out)

	if out.stage != C.TACITURN_DONE {
		return nil, nil, stopped(out)
	}

	encrypted = takeData(out.made_cipher)
	public = C.GoBytes(C.taciturn_made_point(out), C.TACITURN_P521_POINT)

	err = validateWrapped(public, encrypted)
	if err != nil {
		return nil, nil, fmt.Errorf("the key made: %w", errors.Join(ErrInternal, err))
	}

	return public, encrypted, nil
}

// signApart signs with the encrypted key, by the enclave key under the
// label or, when wrapping is not zero, by that key.
func signApart(
	label *C.char,
	wrapping C.SecKeyRef,
	public, encrypted, message []byte,
) (sigR, sigS *big.Int, err error) {
	var messagePtr unsafe.Pointer
	if len(message) > 0 {
		messagePtr = unsafe.Pointer(&message[0])
	}

	out := newOutcome()
	defer C.free(unsafe.Pointer(out))

	C.taciturn_wrapped_sign(
		label, wrapping,
		unsafe.Pointer(&encrypted[0]), C.size_t(len(encrypted)), unsafe.Pointer(&public[0]),
		messagePtr, C.size_t(len(message)), out,
	)

	if out.stage != C.TACITURN_DONE {
		return nil, nil, stopped(out)
	}

	return parseDER(takeData(out.signature))
}

// newOutcome is an outcome in C's memory, the caller's to free: the signing
// thread writes it, and it is no memory of Go's.
func newOutcome() *C.taciturn_outcome {
	return (*C.taciturn_outcome)(C.calloc(1, C.sizeof_taciturn_outcome))
}

// stopped is the error of work that did not finish, by where it stopped.
func stopped(out *C.taciturn_outcome) error {
	code := int(out.error.code)

	switch out.stage {
	case C.TACITURN_NO_STACK:
		return fmt.Errorf("no stack for the key, errno %d: %w", code, ErrInternal)
	case C.TACITURN_NO_LOCK:
		return fmt.Errorf("the key's stack could not be locked in memory, errno %d: %w", code, ErrInternal)
	case C.TACITURN_NO_THREAD:
		return fmt.Errorf("no thread for the key, error %d: %w", code, ErrInternal)
	case C.TACITURN_AT_LOOKUP:
		if out.error.code == C.errSecItemNotFound {
			return fmt.Errorf("enclave key of the wrapped key: %w", ErrNotFound)
		}

		return classify("looking the enclave key up", out.error)
	case C.TACITURN_AT_DECRYPT:
		return classify("decrypting the wrapped key", out.error)
	case C.TACITURN_AT_SHAPE:
		return fmt.Errorf("not a P-521 private key: %w", ErrInvalid)
	case C.TACITURN_AT_BUILD:
		return fmt.Errorf("building the key, OSStatus %d: %w", code, ErrInvalid)
	case C.TACITURN_AT_PUBLIC:
		return fmt.Errorf("the wrapped key is not the record's: %w", ErrMismatch)
	case C.TACITURN_AT_VERIFY:
		return fmt.Errorf("the signature does not verify with the record's key: %w", ErrMismatch)
	case C.TACITURN_AT_SIGN:
		return classify("signing", out.error)
	case C.TACITURN_AT_MAKE:
		return classify("making the P-521 key", out.error)
	case C.TACITURN_AT_EXPORT:
		return classify("reading the new key", out.error)
	case C.TACITURN_AT_ENCRYPT:
		return classify("encrypting the new key", out.error)
	default:
		return fmt.Errorf("stage %d: %w", int(out.stage), ErrInternal)
	}
}

// softwareKey is a P-256 key made in software, for the package's tests: what a
// wrapped key is encrypted to where no enclave answers.
type softwareKey struct {
	ref    C.SecKeyRef
	public []byte
}

// newSoftwareKey makes one. Only darwin_export_test.go calls it.
func newSoftwareKey() (*softwareKey, error) {
	var cerr C.taciturn_error

	ref := C.taciturn_stand_in(&cerr)
	if ref == 0 {
		return nil, classify("making the stand-in", cerr)
	}

	point := C.taciturn_stand_in_point(ref, &cerr)
	if point == 0 {
		C.CFRelease(C.CFTypeRef(ref))

		return nil, classify("reading the stand-in", cerr)
	}

	return &softwareKey{ref: ref, public: takeData(point)}, nil
}

// newSoftwarePublic is the public half alone, from its point: it can be
// encrypted to and decrypts nothing. Only darwin_export_test.go calls it.
func newSoftwarePublic(point []byte) (*softwareKey, error) {
	if len(point) != PointSize {
		return nil, fmt.Errorf("a point of %d bytes: %w", len(point), ErrInvalid)
	}

	var cerr C.taciturn_error

	ref := C.taciturn_stand_in_public(unsafe.Pointer(&point[0]), C.size_t(len(point)), &cerr)
	if ref == 0 {
		return nil, classify("building the stand-in", cerr)
	}

	return &softwareKey{ref: ref, public: append([]byte(nil), point...)}, nil
}

func (s *softwareKey) release() {
	if s.ref != 0 {
		C.CFRelease(C.CFTypeRef(s.ref))
		s.ref = 0
	}
}
