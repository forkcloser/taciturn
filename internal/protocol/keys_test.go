package protocol_test

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/forkcloser/taciturn/internal/protocol"
)

// ecdsaCase is one algorithm the package encodes, as the sources fix it:
// the curve identifier of RFC 5656 section 10.1 and the size of an
// uncompressed point, one byte and two coordinates of 32 or 66 bytes.
type ecdsaCase struct {
	algorithm string
	curve     string
	pointSize int
}

func ecdsaCases() []ecdsaCase {
	return []ecdsaCase{
		{"ecdsa-sha2-nistp256", "nistp256", 65},
		{"ecdsa-sha2-nistp521", "nistp521", 133},
	}
}

func one() *big.Int { return big.NewInt(1) }

// pointOf is bytes of the shape of an uncompressed point of the case.
func (c ecdsaCase) pointOf(fill byte) []byte {
	return append([]byte{4}, bytes.Repeat([]byte{fill}, c.pointSize-1)...)
}

// A public key blob round-trips through the encoder and the decoder, for
// each algorithm, and the decoder is held to the same bound as the other
// decoders: every prefix, every extension and every overlong length is
// ErrInvalid, as are another algorithm, a curve that is not the
// algorithm's and a malformed point.
func TestECDSAPublicKeyPointRoundTrip(t *testing.T) {
	t.Parallel()

	for _, c := range ecdsaCases() {
		t.Run(c.algorithm, func(t *testing.T) {
			t.Parallel()

			point := c.pointOf(0x33)

			blob, err := protocol.ECDSAPublicKey(c.algorithm, point)
			if err != nil {
				t.Fatal(err)
			}

			if want := cat(str([]byte(c.algorithm)), str([]byte(c.curve)), str(point)); !bytes.Equal(blob, want) {
				t.Fatalf("blob\n%x\nwant\n%x", blob, want)
			}

			algorithm, back, err := protocol.ECDSAPublicKeyPoint(blob)
			if err != nil || algorithm != c.algorithm || !bytes.Equal(back, point) {
				t.Fatalf("round trip: %q %x %v", algorithm, back, err)
			}

			for n := range blob {
				if _, _, err = protocol.ECDSAPublicKeyPoint(blob[:n]); !errors.Is(err, protocol.ErrInvalid) {
					t.Fatalf("prefix of %d bytes: %v", n, err)
				}
			}

			trailing := append(append([]byte{}, blob...), 0)
			if _, _, err = protocol.ECDSAPublicKeyPoint(trailing); !errors.Is(err, protocol.ErrInvalid) {
				t.Fatalf("trailing byte: %v", err)
			}

			for _, off := range walkStrings(blob, 0, 3) {
				mutated := append([]byte{}, blob...)
				mutated[off], mutated[off+1], mutated[off+2], mutated[off+3] = 0xFF, 0xFF, 0xFF, 0xFF

				if _, _, err = protocol.ECDSAPublicKeyPoint(mutated); !errors.Is(err, protocol.ErrInvalid) {
					t.Fatalf("length at %d overlong: %v", off, err)
				}
			}

			name, curve := str([]byte(c.algorithm)), str([]byte(c.curve))

			wrong := map[string][]byte{
				"ed25519":          cat(str([]byte("ssh-ed25519")), curve, str(point)),
				"p384":             cat(str([]byte("ecdsa-sha2-nistp384")), str([]byte("nistp384")), str(point)),
				"other curve":      cat(name, str([]byte("nistp384")), str(point)),
				"compressed point": cat(name, curve, str(append([]byte{2}, point[1:1+(c.pointSize-1)/2]...))),
				"compressed tag":   cat(name, curve, str(append([]byte{2}, point[1:]...))),
				"short point":      cat(name, curve, str(point[:c.pointSize-1])),
				"long point":       cat(name, curve, str(append(append([]byte{}, point...), 0))),
				"no point":         cat(name, curve, str(nil)),
				"empty":            nil,
			}

			for label, data := range wrong {
				if _, _, err := protocol.ECDSAPublicKeyPoint(data); !errors.Is(err, protocol.ErrInvalid) {
					t.Fatalf("%s: got %v", label, err)
				}
			}
		})
	}
}

// A point of one curve under the other's names is refused by the encoder
// and by the decoder: the algorithm, the curve and the point's size go
// together or not at all.
func TestECDSACurvesDoNotMix(t *testing.T) {
	t.Parallel()

	cases := ecdsaCases()

	for i, c := range cases {
		other := cases[(i+1)%len(cases)]
		point := other.pointOf(0x44)

		if _, err := protocol.ECDSAPublicKey(c.algorithm, point); !errors.Is(err, protocol.ErrInvalid) {
			t.Fatalf("a %s point encoded as %s: %v", other.curve, c.algorithm, err)
		}

		for name, blob := range map[string][]byte{
			"point of the other":           cat(str([]byte(c.algorithm)), str([]byte(c.curve)), str(point)),
			"curve of the other":           cat(str([]byte(c.algorithm)), str([]byte(other.curve)), str(c.pointOf(0x44))),
			"curve and point of the other": cat(str([]byte(c.algorithm)), str([]byte(other.curve)), str(point)),
		} {
			if _, _, err := protocol.ECDSAPublicKeyPoint(blob); !errors.Is(err, protocol.ErrInvalid) {
				t.Fatalf("%s, %s: %v", c.algorithm, name, err)
			}
		}
	}
}

// An algorithm the package does not encode is refused by every function
// that takes one, whatever comes with it.
func TestUnknownAlgorithmsAreRefused(t *testing.T) {
	t.Parallel()

	for _, algorithm := range []string{
		"",
		"ecdsa-sha2-nistp384",
		"ssh-ed25519",
		"rsa-sha2-512",
		"ECDSA-SHA2-NISTP256",
		"ecdsa-sha2-nistp256 ",
		"nistp256",
	} {
		for _, c := range ecdsaCases() {
			if _, err := protocol.ECDSAPublicKey(algorithm, c.pointOf(1)); !errors.Is(err, protocol.ErrInvalid) {
				t.Fatalf("public key as %q: %v", algorithm, err)
			}
		}

		if _, err := protocol.ECDSASignature(algorithm, one(), one()); !errors.Is(err, protocol.ErrInvalid) {
			t.Fatalf("signature as %q: %v", algorithm, err)
		}
	}
}

// The P-256 forms are the general ones held to P-256: they encode what
// those encode, and the decoder refuses a well-formed key of the other
// algorithm.
func TestECDSAP256FormsAreHeldToP256(t *testing.T) {
	t.Parallel()

	p256, p521 := ecdsaCases()[0], ecdsaCases()[1]
	point := p256.pointOf(0x33)

	blob, err := protocol.ECDSAP256PublicKey(point)
	if err != nil {
		t.Fatal(err)
	}

	if want, _ := protocol.ECDSAPublicKey(protocol.AlgorithmECDSAP256, point); !bytes.Equal(blob, want) {
		t.Fatalf("blob\n%x\nwant\n%x", blob, want)
	}

	back, err := protocol.ECDSAP256PublicKeyPoint(blob)
	if err != nil || !bytes.Equal(back, point) {
		t.Fatalf("round trip: %x %v", back, err)
	}

	for n := range blob {
		if _, err = protocol.ECDSAP256PublicKeyPoint(blob[:n]); !errors.Is(err, protocol.ErrInvalid) {
			t.Fatalf("prefix of %d bytes: %v", n, err)
		}
	}

	if _, err = protocol.ECDSAP256PublicKey(p521.pointOf(0x33)); !errors.Is(err, protocol.ErrInvalid) {
		t.Fatalf("a P-521 point: %v", err)
	}

	other, err := protocol.ECDSAPublicKey(protocol.AlgorithmECDSAP521, p521.pointOf(0x33))
	if err != nil {
		t.Fatal(err)
	}

	if _, err = protocol.ECDSAP256PublicKeyPoint(other); !errors.Is(err, protocol.ErrInvalid) {
		t.Fatalf("a P-521 key read as P-256: %v", err)
	}

	sig, err := protocol.ECDSAP256Signature(one(), one())
	if err != nil {
		t.Fatal(err)
	}

	if want, _ := protocol.ECDSASignature(protocol.AlgorithmECDSAP256, one(), one()); !bytes.Equal(sig, want) {
		t.Fatalf("signature\n%x\nwant\n%x", sig, want)
	}
}
