package secp256k1

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The expected points were computed with an independent affine
// implementation of the curve, not with dcrd.
const (
	vecA    = "d952fe0740d9d14011fc8ead3ab7de3c739d3aa93ce9254c10b0134d80d26a30"
	vecB    = "2a8e4bc8cb10ff6b8a3c38b6a2f7f1a4c1f1d3b6e7c5a9081726354433221100"
	vecAB   = "02f65d5153401623cf8fc813d222b8cbbac7bdbb43857555507aedcbc922d47dbd"
	vecT    = "9c4d1f0e2b3a5968776655443322110fedcba98765432100112233445566778f"
	vecAT   = "75a01d156c142aa88962e3f16dd9ef4da6ba0749f2e3a61061ffe8050602a07e"
	vecAPub = "02d1629164a5cf7f763530fbe98773c1cf9b90c93e0796e2145dca4f574311d2dd"
)

func TestSharedPointVector(t *testing.T) {
	a, err := PrivateKeyFromBytes(mustHex(t, vecA))
	require.NoError(t, err)
	b, err := PrivateKeyFromBytes(mustHex(t, vecB))
	require.NoError(t, err)

	ab, err := a.SharedPoint(b.PublicKey())
	require.NoError(t, err)
	assert.Equal(t, vecAB, ab.String())

	ba, err := b.SharedPoint(a.PublicKey())
	require.NoError(t, err)
	assert.True(t, ab.Equal(ba))
}

func TestSharedPointSmallScalars(t *testing.T) {
	two, err := PrivateKeyFromBytes(scalarN(t, 2))
	require.NoError(t, err)
	three, err := PrivateKeyFromBytes(scalarN(t, 3))
	require.NoError(t, err)
	six, err := PrivateKeyFromBytes(scalarN(t, 6))
	require.NoError(t, err)

	got, err := two.SharedPoint(three.PublicKey())
	require.NoError(t, err)
	assert.True(t, got.Equal(six.PublicKey()))
	assert.Equal(t, "03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556", got.String())
}

func TestSharedPointIsSymmetric(t *testing.T) {
	for range 50 {
		a, _ := randKeyPair(t)
		b, _ := randKeyPair(t)

		ab, err := a.SharedPoint(b.PublicKey())
		require.NoError(t, err)
		ba, err := b.SharedPoint(a.PublicKey())
		require.NoError(t, err)
		assert.True(t, ab.Equal(ba))
	}
}

func TestSharedPointRejectsNil(t *testing.T) {
	k, _ := randKeyPair(t)

	_, err := k.SharedPoint(nil)
	assert.ErrorIs(t, err, ErrInvalidPublicKey)

	var nk *PrivateKey
	_, err = nk.SharedPoint(k.PublicKey())
	assert.ErrorIs(t, err, ErrInvalidPrivateKey)
}

func TestTweakAddVector(t *testing.T) {
	a, err := PrivateKeyFromBytes(mustHex(t, vecA))
	require.NoError(t, err)

	priv, err := a.TweakAdd(mustHex(t, vecT))
	require.NoError(t, err)
	got := priv.Bytes()
	assert.Equal(t, vecAT, hex.EncodeToString(got[:]))

	pub, err := a.PublicKey().TweakAdd(mustHex(t, vecT))
	require.NoError(t, err)
	assert.Equal(t, vecAPub, pub.String())
	assert.True(t, pub.Equal(priv.PublicKey()))
}

func TestTweakAddPrivateMatchesPublic(t *testing.T) {
	for range 50 {
		k, _ := randKeyPair(t)
		tw := randSeckey(t)

		priv, err := k.TweakAdd(tw)
		require.NoError(t, err)
		pub, err := k.PublicKey().TweakAdd(tw)
		require.NoError(t, err)
		assert.True(t, pub.Equal(priv.PublicKey()))
	}
}

func TestTweakAddZeroIsIdentity(t *testing.T) {
	k, _ := randKeyPair(t)
	zero := make([]byte, SeckeyLen)

	priv, err := k.TweakAdd(zero)
	require.NoError(t, err)
	assert.True(t, priv.Equal(k))

	pub, err := k.PublicKey().TweakAdd(zero)
	require.NoError(t, err)
	assert.True(t, pub.Equal(k.PublicKey()))
}

func TestTweakAddRejects(t *testing.T) {
	one, err := PrivateKeyFromBytes(scalarN(t, 1))
	require.NoError(t, err)

	minusOne := mustHex(t, curveOrder)
	minusOne[SeckeyLen-1]--

	tests := []struct {
		name string
		in   []byte
	}{
		{"nil", nil},
		{"short", make([]byte, SeckeyLen-1)},
		{"long", make([]byte, SeckeyLen+1)},
		{"order", mustHex(t, curveOrder)},
		{"all ones", mustHex(t, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")},
		{"sum is zero", minusOne},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := one.TweakAdd(tt.in)
			assert.ErrorIs(t, err, ErrInvalidTweak)

			_, err = one.PublicKey().TweakAdd(tt.in)
			assert.ErrorIs(t, err, ErrInvalidTweak)
		})
	}

	var nk *PrivateKey
	_, err = nk.TweakAdd(scalarN(t, 1))
	assert.ErrorIs(t, err, ErrInvalidPrivateKey)
}
