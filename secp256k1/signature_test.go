package secp256k1

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSignatureFromBytesRoundTrip(t *testing.T) {
	for range 100 {
		sig, _, _ := testSignature(t)

		b := sig.Bytes()
		same, err := SignatureFromBytes(b[:])
		require.NoError(t, err)
		assert.True(t, sig.Equal(same))
	}
}

func TestSignatureFromDERRoundTrip(t *testing.T) {
	for range 100 {
		sig, _, _ := testSignature(t)

		same, err := SignatureFromDER(sig.DER())
		require.NoError(t, err)
		assert.True(t, sig.Equal(same))
	}
}

func TestSignatureFromBytesRejectsInvalid(t *testing.T) {
	order := mustHex(t, curveOrder)

	atOrder := make([]byte, SignatureCompactLen)
	copy(atOrder, order)
	copy(atOrder[SignatureScalarLen:], scalarN(t, 1))

	sAtOrder := make([]byte, SignatureCompactLen)
	copy(sAtOrder, scalarN(t, 1))
	copy(sAtOrder[SignatureScalarLen:], order)

	zeroR := make([]byte, SignatureCompactLen)
	copy(zeroR[SignatureScalarLen:], scalarN(t, 1))

	zeroS := make([]byte, SignatureCompactLen)
	copy(zeroS, scalarN(t, 1))

	tests := []struct {
		name string
		in   []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"short", make([]byte, SignatureCompactLen-1)},
		{"long", make([]byte, SignatureCompactLen+1)},
		{"all zero", make([]byte, SignatureCompactLen)},
		{"all 0xff", bytes.Repeat([]byte{0xff}, SignatureCompactLen)},
		{"r is zero", zeroR},
		{"s is zero", zeroS},
		{"r equals the order", atOrder},
		{"s equals the order", sAtOrder},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := SignatureFromBytes(tt.in)
			assert.ErrorIs(t, err, ErrInvalidSignature)
		})
	}
}

func TestSignatureFromDERRejectsInvalid(t *testing.T) {
	sig, _, _ := testSignature(t)
	der := sig.DER()

	truncated := der[:len(der)-1]

	trailing := append(append([]byte{}, der...), 0x00)

	compact := sig.Bytes()

	tests := []struct {
		name string
		in   []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"truncated", truncated},
		{"trailing byte", trailing},
		{"compact form", compact[:]},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := SignatureFromDER(tt.in)
			assert.ErrorIs(t, err, ErrInvalidSignature)
		})
	}
}

// Sign is RFC 6979 deterministic: identical inputs, identical bytes.
func TestSignatureIsDeterministic(t *testing.T) {
	k, _ := randKeyPair(t)
	d := randDigest(t)

	first, err := Sign(k, d)
	require.NoError(t, err)
	second, err := Sign(k, d)
	require.NoError(t, err)

	assert.True(t, first.Equal(second))
}

// Sign always normalizes s into the lower half of the order; negating it
// gives the malleated form, which must differ and be high.
func TestSignNeverProducesHighS(t *testing.T) {
	for range 200 {
		sig, _, _ := testSignature(t)

		assert.False(t, isHighS(t, sig))

		mal := negateS(t, sig)
		assert.True(t, isHighS(t, mal))
		assert.False(t, sig.Equal(mal))
	}
}

func TestSignatureEqual(t *testing.T) {
	a, _, _ := testSignature(t)
	b, _, _ := testSignature(t)

	assert.True(t, a.Equal(a))
	assert.False(t, a.Equal(b))
	assert.False(t, a.Equal(nil))
	assert.False(t, a.Equal(negateS(t, a)))
}

func TestSignatureIsZero(t *testing.T) {
	var uninit Signature
	var nilSig *Signature

	sig, _, _ := testSignature(t)

	assert.True(t, uninit.IsZero())
	assert.True(t, nilSig.IsZero())
	assert.False(t, sig.IsZero())
}

func TestSignatureString(t *testing.T) {
	sig, _, _ := testSignature(t)

	b := sig.Bytes()
	assert.Equal(t, hex.EncodeToString(b[:]), sig.String())
}

func TestOrderAndHalfOrder(t *testing.T) {
	n := new(big.Int).SetBytes(mustHex(t, curveOrder))

	got := Order()
	assert.Equal(t, mustHex(t, curveOrder), got[:])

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
	sig, _, _ := testSignature(t)

	b := sig.Bytes()
	r, s := sig.R(), sig.S()
	assert.Equal(t, b[:SignatureScalarLen], r[:])
	assert.Equal(t, b[SignatureScalarLen:], s[:])
}

func TestIsLowS(t *testing.T) {
	for range 100 {
		sig, _, _ := testSignature(t)

		assert.True(t, sig.IsLowS(), "Sign must produce low-s")
		assert.False(t, negateS(t, sig).IsLowS())
	}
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

func TestNormalizeLowSIsAnEqualCopy(t *testing.T) {
	sig, _, _ := testSignature(t)

	out, flipped := sig.Normalize()
	assert.False(t, flipped)
	assert.True(t, sig.Equal(out))
	assert.NotSame(t, sig, out)
}

func TestNormalizeUndoesMalleation(t *testing.T) {
	for range 100 {
		k, _ := randKeyPair(t)
		d := randDigest(t)
		sig, id, err := SignRecoverable(k, d)
		require.NoError(t, err)

		high := negateS(t, sig)
		require.True(t, isHighS(t, high))

		out, flipped := high.Normalize()
		assert.True(t, flipped)
		assert.True(t, out.IsLowS())
		assert.True(t, sig.Equal(out), "normalising (r, n-s) gives back (r, s)")
		assert.True(t, Verify(k.PublicKey(), d, out))

		recovered, err := Recover(d, out, id)
		require.NoError(t, err)
		assert.True(t, recovered.Equal(k.PublicKey()))
	}
}

func TestNormalizeFlipsTheRecoveryIDOfTheHighForm(t *testing.T) {
	k, _ := randKeyPair(t)
	d := randDigest(t)
	sig, id, err := SignRecoverable(k, d)
	require.NoError(t, err)

	high := negateS(t, sig)
	highKey, err := recoverAllowingHighS(t, d, high, id^1)
	require.NoError(t, err)
	assert.True(t, highKey.Equal(k.PublicKey()), "the high form recovers with the flipped id")

	out, flipped := high.Normalize()
	require.True(t, flipped)
	recovered, err := Recover(d, out, id)
	require.NoError(t, err)
	assert.True(t, recovered.Equal(k.PublicKey()), "after Normalize the id flips back")
}

func TestNormalizeDoesNotModifyItsReceiver(t *testing.T) {
	sig, _, _ := testSignature(t)
	high := negateS(t, sig)
	before := high.Bytes()

	_, _ = high.Normalize()
	assert.Equal(t, before, high.Bytes())
}
