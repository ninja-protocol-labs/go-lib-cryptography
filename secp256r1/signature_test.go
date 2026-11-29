package secp256r1

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSignatureRoundTrip(t *testing.T) {
	for range 50 {
		sig := signOK(t, randKey(t), randDigest(t))

		b := sig.Bytes()
		fromCompact, err := SignatureFromBytes(b[:])
		require.NoError(t, err)
		assert.True(t, sig.Equal(fromCompact))

		fromDER, err := SignatureFromDER(sig.DER())
		require.NoError(t, err)
		assert.True(t, sig.Equal(fromDER))
	}
}

func TestSignatureFromBytesRejectsInvalid(t *testing.T) {
	b := signOK(t, keyN(t, 1), randDigest(t)).Bytes()

	zeroR := make([]byte, SignatureCompactLen)
	copy(zeroR[SignatureScalarLen:], scalarN(t, 1))

	zeroS := make([]byte, SignatureCompactLen)
	copy(zeroS, scalarN(t, 1))

	for _, tt := range []struct {
		name string
		in   []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"short", b[:SignatureCompactLen-1]},
		{"long", append(b[:], 0)},
		{"all zero", make([]byte, SignatureCompactLen)},
		{"r is zero", zeroR},
		{"s is zero", zeroS},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := SignatureFromBytes(tt.in)
			assert.ErrorIs(t, err, ErrInvalidSignature)
		})
	}
}

func TestSignatureFromDERRejectsInvalid(t *testing.T) {
	sig := signOK(t, keyN(t, 1), randDigest(t))
	der := sig.DER()
	compact := sig.Bytes()

	for _, tt := range []struct {
		name string
		in   []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"truncated", der[:len(der)-1]},
		{"trailing byte", append(append([]byte{}, der...), 0)},
		{"compact form", compact[:]},
		{"not a sequence", bytes.Repeat([]byte{0xff}, len(der))},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := SignatureFromDER(tt.in)
			assert.ErrorIs(t, err, ErrInvalidSignature)
		})
	}
}

// DER is what X.509 and TLS carry, so a signature must survive the trip
// through it and still verify.
func TestDERRoundTripVerifies(t *testing.T) {
	k := randKey(t)
	d := randDigest(t)

	sig := signOK(t, k, d)
	back, err := SignatureFromDER(sig.DER())
	require.NoError(t, err)

	assert.True(t, Verify(k.PublicKey(), d, back))
}

func TestSignatureEqualAndIsZero(t *testing.T) {
	var uninit Signature
	var nilSig *Signature

	d := randDigest(t)
	a := signOK(t, keyN(t, 1), d)
	b := signOK(t, keyN(t, 2), d)

	assert.True(t, a.Equal(a))
	assert.False(t, a.Equal(b))
	assert.False(t, a.Equal(nil))

	assert.True(t, uninit.IsZero())
	assert.True(t, nilSig.IsZero())
	assert.False(t, a.IsZero())
}

func TestSignatureString(t *testing.T) {
	sig := signOK(t, keyN(t, 1), randDigest(t))

	b := sig.Bytes()
	assert.Equal(t, hex.EncodeToString(b[:]), sig.String())
}

func TestOrderAndHalfOrder(t *testing.T) {
	n := new(big.Int).SetBytes(mustHex(t, curveOrder))

	got := Order()
	assert.Equal(t, mustHex(t, curveOrder), got[:])
	assert.Equal(t, 0, n.Cmp(curve().Params().N))

	half := HalfOrder()
	assert.Equal(t, 0, new(big.Int).Rsh(n, 1).Cmp(new(big.Int).SetBytes(half[:])))
}

func TestOrderIsACopy(t *testing.T) {
	got := Order()
	got[0] = 0
	again := Order()
	assert.Equal(t, mustHex(t, curveOrder), again[:])
}

func TestSignatureRAndS(t *testing.T) {
	sig := signOK(t, randKey(t), randDigest(t))

	b := sig.Bytes()
	r, s := sig.R(), sig.S()
	assert.Equal(t, b[:SignatureScalarLen], r[:])
	assert.Equal(t, b[SignatureScalarLen:], s[:])
}

func TestIsLowSAtTheBoundary(t *testing.T) {
	half := HalfOrder()
	above := new(big.Int).Add(new(big.Int).SetBytes(half[:]), big.NewInt(1))

	atHalf := make([]byte, SignatureCompactLen)
	copy(atHalf, scalarN(t, 1))
	copy(atHalf[SignatureScalarLen:], half[:])
	sigAtHalf, err := SignatureFromBytes(atHalf)
	require.NoError(t, err)
	assert.True(t, sigAtHalf.IsLowS(), "s = n/2 is low")

	justAbove := make([]byte, SignatureCompactLen)
	copy(justAbove, scalarN(t, 1))
	above.FillBytes(justAbove[SignatureScalarLen:])
	sigAbove, err := SignatureFromBytes(justAbove)
	require.NoError(t, err)
	assert.False(t, sigAbove.IsLowS(), "s = n/2 + 1 is high")
}

func TestNormalizeKeepsBothFormsVerifying(t *testing.T) {
	sawHigh, sawLow := false, false

	for range 200 {
		k := randKey(t)
		d := randDigest(t)
		sig := signOK(t, k, d)

		out, flipped := sig.Normalize()
		assert.True(t, out.IsLowS())
		assert.True(t, Verify(k.PublicKey(), d, out), "the low form verifies")
		assert.Equal(t, !sig.IsLowS(), flipped)

		if flipped {
			sawHigh = true
			assert.Equal(t, sig.R(), out.R())
			before, after := sig.S(), out.S()
			sum := new(big.Int).Add(new(big.Int).SetBytes(before[:]), new(big.Int).SetBytes(after[:]))
			assert.Equal(t, 0, sum.Cmp(curve().Params().N), "s + s' = n")
		} else {
			sawLow = true
			assert.True(t, sig.Equal(out))
		}
	}

	assert.True(t, sawHigh && sawLow, "crypto/ecdsa should produce both halves over 200 signatures")
}

func TestNormalizeLeavesOutOfRangeSAlone(t *testing.T) {
	b := make([]byte, SignatureCompactLen)
	copy(b, scalarN(t, 1))
	copy(b[SignatureScalarLen:], mustHex(t, curveOrder))
	sig, err := SignatureFromBytes(b)
	require.NoError(t, err)

	out, flipped := sig.Normalize()
	assert.False(t, flipped)
	assert.True(t, sig.Equal(out))
	assert.False(t, out.IsLowS())
}

func TestNormalizeDoesNotModifyItsReceiver(t *testing.T) {
	for range 50 {
		sig := signOK(t, randKey(t), randDigest(t))
		before := sig.Bytes()

		_, _ = sig.Normalize()
		assert.Equal(t, before, sig.Bytes())
	}
}
