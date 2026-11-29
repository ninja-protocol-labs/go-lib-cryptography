// Package secp256r1 is the public API for the secp256r1 (NIST P-256)
// curve, wrapping crypto/ecdsa and crypto/ecdh.
//
// The one piece of crypto/elliptic used is MarshalCompressed and
// UnmarshalCompressed, for the compressed public key encoding: point
// encoding, not arithmetic, and the only pair there without a deprecation
// notice. Converting between that and the uncompressed SEC 1 form the
// stdlib deals in is done by hand rather than through the deprecated
// elliptic.Marshal and Unmarshal.
//
// Three things secp256k1 offers that this does not, all because
// crypto/ecdsa exposes no primitive for them and hand-rolling would mean
// reimplementing curve arithmetic: no hedged signing (crypto/ecdsa already
// mixes fresh entropy into every signature), no high-s rejection (a
// Bitcoin policy, not part of FIPS 186-5), and no public key recovery.
//
// High-s is still something a caller can deal with: IsLowS reports it and
// Normalize removes it, for verifiers outside this package that hold P-256
// signatures to the low half. Order and HalfOrder give the bounds.
package secp256r1

const (
	// SeckeyLen is the byte length of a private key: a scalar in [1, n-1].
	SeckeyLen = 32

	// PubkeyCompressedLen and PubkeyUncompressedLen are the two SEC 1
	// public key encodings; the compressed one is canonical here.
	PubkeyCompressedLen   = 33
	PubkeyUncompressedLen = 65

	// DigestLen is the byte length of the digest Sign takes.
	DigestLen = 32

	// SignatureCompactLen is r ∥ s; SignatureScalarLen is each half.
	SignatureCompactLen = 64
	SignatureScalarLen  = SignatureCompactLen / 2

	// SharedSecretLen is the byte length of what ECDH returns.
	SharedSecretLen = 32
)

// order is n, the order of P-256's group, and halfOrder is ⌊n/2⌋.
var (
	order = [SeckeyLen]byte{
		0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
	}
	halfOrder = [SeckeyLen]byte{
		0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
	}
)

// Order returns n, the order of P-256's group, big-endian.
//
// It is a function rather than a variable so that no caller can change it
// for everyone else.
func Order() [SeckeyLen]byte {
	return order
}

// HalfOrder returns ⌊n/2⌋, big-endian: the bound a protocol that wants
// unique signatures holds s to. This package does not; see IsLowS.
func HalfOrder() [SeckeyLen]byte {
	return halfOrder
}
