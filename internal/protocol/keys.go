package protocol

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/big"
)

// The names of the key types the agent can speak of, RFC 5656 sections 3.1
// and 10.1. A key's algorithm is all the rest of the agent knows of its
// kind (docs/design.md, "Keys").
const (
	AlgorithmECDSAP256 = "ecdsa-sha2-nistp256"
	AlgorithmECDSAP521 = "ecdsa-sha2-nistp521"
)

// The size of an uncompressed point, 0x04 then two coordinates (SEC 1
// section 2.3.3): of 32 bytes each on P-256, of 66 on P-521.
const (
	p256PointSize = 65
	p521PointSize = 133
)

// ecdsaCurve is what an ECDSA algorithm fixes in its blobs: the curve
// identifier of RFC 5656 section 10.1, and the size of an uncompressed
// point.
type ecdsaCurve struct {
	name      string
	pointSize int
}

// curveOf is the curve of an algorithm the package encodes, and false for
// any other name.
func curveOf(algorithm string) (ecdsaCurve, bool) {
	switch algorithm {
	case AlgorithmECDSAP256:
		return ecdsaCurve{name: "nistp256", pointSize: p256PointSize}, true
	case AlgorithmECDSAP521:
		return ecdsaCurve{name: "nistp521", pointSize: p521PointSize}, true
	default:
		return ecdsaCurve{}, false
	}
}

// has says whether bytes have the shape of an uncompressed point on the
// curve. It does not say the point is on it.
func (c ecdsaCurve) has(point []byte) bool {
	return len(point) == c.pointSize && point[0] == 0x04
}

// ECDSAPublicKey encodes an uncompressed point as the public key blob of
// RFC 5656 section 3.1: the algorithm name, the curve name and the point.
// An algorithm the package does not encode, or a point that is not of its
// curve's size starting with 0x04, is ErrInvalid.
func ECDSAPublicKey(algorithm string, point []byte) ([]byte, error) {
	curve, known := curveOf(algorithm)
	if !known {
		return nil, fmt.Errorf("public key algorithm %q: %w", algorithm, ErrInvalid)
	}

	if !curve.has(point) {
		return nil, fmt.Errorf("%s point of %d bytes: %w", curve.name, len(point), ErrInvalid)
	}

	var out builder

	out.putString(algorithm)
	out.putString(curve.name)
	out.putBytes(point)

	return out.buf, nil
}

// ECDSAPublicKeyPoint decodes a public key blob made by ECDSAPublicKey back
// to its algorithm and its point. Any other blob, another algorithm, a
// curve that is not the algorithm's, a malformed point, trailing bytes, is
// ErrInvalid.
func ECDSAPublicKeyPoint(blob []byte) (algorithm string, point []byte, err error) {
	input := newReader(blob)

	algorithm, err = input.string()
	if err != nil {
		return "", nil, fmt.Errorf("public key algorithm: %w", err)
	}

	curve, known := curveOf(algorithm)
	if !known {
		return "", nil, fmt.Errorf("public key algorithm %q: %w", algorithm, ErrInvalid)
	}

	name, err := input.string()
	if err != nil {
		return "", nil, fmt.Errorf("public key curve: %w", err)
	}

	if name != curve.name {
		return "", nil, fmt.Errorf("public key curve %q: %w", name, ErrInvalid)
	}

	point, err = input.bytes()
	if err != nil {
		return "", nil, fmt.Errorf("public key point: %w", err)
	}

	if !curve.has(point) {
		return "", nil, fmt.Errorf("%s point of %d bytes: %w", curve.name, len(point), ErrInvalid)
	}

	if err := input.done(); err != nil {
		return "", nil, fmt.Errorf("public key: %w", err)
	}

	return algorithm, point, nil
}

// ECDSASignature encodes an ECDSA signature as the blob of RFC 5656
// section 3.1.2: the algorithm name, then r and s as mpints in one string.
// An algorithm the package does not encode, or either value negative, is
// ErrInvalid.
func ECDSASignature(algorithm string, sigR, sigS *big.Int) ([]byte, error) {
	if _, known := curveOf(algorithm); !known {
		return nil, fmt.Errorf("signature algorithm %q: %w", algorithm, ErrInvalid)
	}

	if sigR.Sign() < 0 || sigS.Sign() < 0 {
		return nil, fmt.Errorf("negative signature value: %w", ErrInvalid)
	}

	var inner builder

	inner.putMPInt(sigR)
	inner.putMPInt(sigS)

	var out builder

	out.putString(algorithm)
	out.putBytes(inner.buf)

	return out.buf, nil
}

// ECDSAP256PublicKey is ECDSAPublicKey for a P-256 point.
func ECDSAP256PublicKey(point []byte) ([]byte, error) {
	return ECDSAPublicKey(AlgorithmECDSAP256, point)
}

// ECDSAP256PublicKeyPoint is ECDSAPublicKeyPoint for a blob that has to be
// a P-256 key: a well-formed key of another algorithm is ErrInvalid too.
func ECDSAP256PublicKeyPoint(blob []byte) ([]byte, error) {
	algorithm, point, err := ECDSAPublicKeyPoint(blob)
	if err != nil {
		return nil, err
	}

	if algorithm != AlgorithmECDSAP256 {
		return nil, fmt.Errorf("public key algorithm %q: %w", algorithm, ErrInvalid)
	}

	return point, nil
}

// ECDSAP256Signature is ECDSASignature for a P-256 signature.
func ECDSAP256Signature(sigR, sigS *big.Int) ([]byte, error) {
	return ECDSASignature(AlgorithmECDSAP256, sigR, sigS)
}

// Fingerprint is the SHA-256 fingerprint of a public key blob in the form
// ssh-keygen -l prints: "SHA256:" and the unpadded base64 of the digest.
func Fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)

	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}
