package secp256r1

import (
	"math/big"

	"github.com/ninja-protocol-labs/go-lib-cryptography/encoding"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

// Signature is an ECDSA signature as the pair (r, s), each a big-endian
// scalar.
//
// Unlike secp256k1's, these are not normalised: crypto/ecdsa produces
// whichever s it produces, and both (r, s) and (r, n-s) verify. A protocol
// that needs signatures to be a unique identifier has to enforce that
// itself.
type Signature struct {
	r [SignatureScalarLen]byte
	s [SignatureScalarLen]byte
}

// SignatureFromBytes parses r ∥ s, rejecting a zero half. Unlike
// secp256k1 there is no high-s rule: FIPS 186-5 has none.
func SignatureFromBytes(b []byte) (*Signature, error) {
	var sig Signature

	if len(b) != SignatureCompactLen {
		return nil, ErrInvalidSignature
	}

	copy(sig.r[:], b[:SignatureScalarLen])
	copy(sig.s[:], b[SignatureScalarLen:])
	if sig.r == [SignatureScalarLen]byte{} || sig.s == [SignatureScalarLen]byte{} {
		return nil, ErrInvalidSignature
	}

	return &sig, nil
}

// crypto/ecdsa signs and verifies ASN.1 but exposes no parser for (r, s),
// so the SEQUENCE of two INTEGERs is read here with cryptobyte — what
// crypto/ecdsa uses internally, and strict where encoding/asn1 is lenient.
func SignatureFromDER(b []byte) (*Signature, error) {
	var inner cryptobyte.String

	input := cryptobyte.String(b)
	if !input.ReadASN1(&inner, asn1.SEQUENCE) || !input.Empty() {
		return nil, ErrInvalidSignature
	}

	r, s := new(big.Int), new(big.Int)
	if !inner.ReadASN1Integer(r) || !inner.ReadASN1Integer(s) || !inner.Empty() {
		return nil, ErrInvalidSignature
	}

	return signatureFromScalars(r, s)
}

func signatureFromScalars(r, s *big.Int) (*Signature, error) {
	var sig Signature

	if r.Sign() <= 0 || s.Sign() <= 0 ||
		r.BitLen() > 8*SignatureScalarLen || s.BitLen() > 8*SignatureScalarLen {
		return nil, ErrInvalidSignature
	}

	r.FillBytes(sig.r[:])
	s.FillBytes(sig.s[:])
	return &sig, nil
}

// Bytes returns the compact encoding, r ∥ s, as a copy.
func (sig *Signature) Bytes() [SignatureCompactLen]byte {
	var b [SignatureCompactLen]byte

	copy(b[:SignatureScalarLen], sig.r[:])
	copy(b[SignatureScalarLen:], sig.s[:])
	return b
}

// DER returns the ASN.1 DER encoding, which is the form crypto/ecdsa and
// most non-blockchain protocols exchange.
//
// It is a slice because DER is variable-length. DER integers are signed
// and minimally encoded, so a leading zero byte is prepended when the high
// bit is set and stripped otherwise, giving 70 to 72 bytes for almost
// every signature. Note the difference from secp256k1, which never reaches
// 72 because it normalises s below n/2 and so never pads it.
func (sig *Signature) DER() []byte {
	var b cryptobyte.Builder

	r, s := sig.scalars()
	b.AddASN1(asn1.SEQUENCE, func(c *cryptobyte.Builder) {
		c.AddASN1BigInt(r)
		c.AddASN1BigInt(s)
	})
	return b.BytesOrPanic()
}

// Equal reports whether o holds the same r and s. It is nil-safe, and not
// constant-time — a signature is public.
func (sig *Signature) Equal(o *Signature) bool {
	if o == nil {
		return false
	}
	return sig.r == o.r && sig.s == o.s
}

// IsZero catches a `var sig Signature`; no constructor returns one, since
// r and s are both rejected at zero.
func (sig *Signature) IsZero() bool {
	return sig == nil || *sig == Signature{}
}

// String returns the compact encoding as lowercase hex.
func (sig *Signature) String() string {
	b := sig.Bytes()
	return encoding.Hex.Encode(b[:])
}

// R returns r, the first half of the signature, big-endian.
func (sig *Signature) R() [SignatureScalarLen]byte {
	return sig.r
}

// S returns s, the second half of the signature, big-endian.
func (sig *Signature) S() [SignatureScalarLen]byte {
	return sig.s
}

// IsLowS reports whether s is at most HalfOrder.
//
// Nothing in this package requires it — FIPS 186-5 has no such rule and
// Verify accepts both forms — but verifiers elsewhere do: OpenZeppelin's
// P256 library, for one, rejects high-s so that a signature is a unique
// value. This is how a caller checks before handing a signature over.
func (sig *Signature) IsLowS() bool {
	_, s := sig.scalars()
	return s.Cmp(new(big.Int).SetBytes(halfOrder[:])) <= 0
}

// Normalize returns the low-s form of sig, (r, n-s) when s is above
// HalfOrder, and whether it had to negate s. Both forms verify here; the
// low one is what verifiers that insist on uniqueness accept.
//
// P-256 signatures carry no recovery id, so unlike secp256k1 there is
// nothing else for the caller to adjust. SignatureFromBytes does not
// range-check s against n, so an s at or above n comes back unchanged and
// false: it is not a signature either form of which is valid.
func (sig *Signature) Normalize() (*Signature, bool) {
	out := *sig
	if sig.IsLowS() {
		return &out, false
	}

	n := new(big.Int).SetBytes(order[:])
	_, s := sig.scalars()
	if s.Cmp(n) >= 0 {
		return &out, false
	}

	new(big.Int).Sub(n, s).FillBytes(out.s[:])
	return &out, true
}

func (sig *Signature) scalars() (r, s *big.Int) {
	return new(big.Int).SetBytes(sig.r[:]), new(big.Int).SetBytes(sig.s[:])
}
