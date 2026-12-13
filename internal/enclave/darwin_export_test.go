//go:build darwin && cgo

package enclave

import "math/big"

// StandIn is a P-256 key made in software, in the test's process: what a
// test encrypts a wrapped key to where no enclave answers. Tests only: the
// package itself encrypts a wrapped key to an enclave key and to nothing
// else, and decrypts with the enclave key its label names.
type StandIn struct {
	key *softwareKey
}

// NewStandIn makes one; Close releases it.
func NewStandIn() (*StandIn, error) {
	key, err := newSoftwareKey()
	if err != nil {
		return nil, err
	}

	return &StandIn{key: key}, nil
}

// NewStandInFor is the public half of a P-256 key whose private half is
// somewhere else: a wrapped key can be made to it, and it signs nothing.
func NewStandInFor(point []byte) (*StandIn, error) {
	key, err := newSoftwarePublic(point)
	if err != nil {
		return nil, err
	}

	return &StandIn{key: key}, nil
}

// Public is the stand-in's public half, an uncompressed P-256 point.
func (s *StandIn) Public() []byte {
	return append([]byte(nil), s.key.public...)
}

// Close releases the framework's reference.
func (s *StandIn) Close() {
	s.key.release()
}

// MakeWrappedTo is the making of GenerateWrapped, with the stand-in where
// the enclave key would be.
func MakeWrappedTo(s *StandIn) (public, encrypted []byte, err error) {
	return makeApart(s.key.ref)
}

// SignWrappedWith is SignWrapped, with the stand-in where the enclave key
// its label names would be.
func SignWrappedWith(s *StandIn, public, encrypted, message []byte) (sigR, sigS *big.Int, err error) {
	err = validateWrapped(public, encrypted)
	if err != nil {
		return nil, nil, err
	}

	return signApart(nil, s.key.ref, public, encrypted, message)
}
