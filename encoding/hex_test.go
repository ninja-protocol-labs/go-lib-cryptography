package encoding

import (
	"bytes"
	"math"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHexRoundTrip(t *testing.T) {
	cases := [][]byte{
		nil,
		{},
		{0x00},
		{0xff},
		{0xde, 0xad, 0xbe, 0xef},
		bytes.Repeat([]byte{0x00}, 32),
	}
	for _, in := range cases {
		s := Hex.Encode(in)

		got, err := Hex.Decode(s)
		require.NoError(t, err, "Decode(%q)", s)
		// bytes.Equal, not assert.Equal: a nil input round-trips to an
		// empty slice, which is the same bytes and a different value.
		assert.True(t, bytes.Equal(in, got), "round trip of %x = %x", in, got)
	}
}

func TestHexEncodeIsLowercaseAndUnprefixed(t *testing.T) {
	in := []byte{0xde, 0xad, 0xbe, 0xef}

	assert.Equal(t, "deadbeef", Hex.Encode(in))
	assert.Equal(t, "0xdeadbeef", Hex.EncodePrefixed(in))
}

func TestHexDecodeNormalises(t *testing.T) {
	// The point of having our own hex: a string arrives prefixed or not,
	// in either case or mixed, and the caller should not have to guess.
	want := []byte{0xde, 0xad, 0xbe, 0xef}
	for _, s := range []string{
		"deadbeef",
		"DEADBEEF",
		"DeAdBeEf",
		"0xdeadbeef",
		"0xDEADBEEF",
		"0XdeadBEEF",
	} {
		got, err := Hex.Decode(s)
		require.NoError(t, err, "Decode(%q)", s)
		assert.Equal(t, want, got, "Decode(%q)", s)
	}
}

func TestHexDecodeRejectsBadInput(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want error
	}{
		{"odd length", "abc", ErrMalformed},
		{"odd length with prefix", "0xabc", ErrMalformed},
		{"non-hex character", "zz", ErrInvalidCharacter},
		{"prefix only leaves odd", "0x0", ErrMalformed},
		// Odd length is checked before the alphabet, so a five-character
		// string reports the length problem it actually has.
		{"internal space, odd length", "de ad", ErrMalformed},
		{"internal space, even length", "de ad  ", ErrMalformed},
		{"non-hex at even length", "dexxad", ErrInvalidCharacter},
		// One prefix comes off, not one of each: "0x0Xab" is "0Xab" after
		// the first, and "X" is not a hex digit.
		{"two prefixes", "0x0Xab", ErrInvalidCharacter},
		{"two lowercase prefixes", "0x0xab", ErrInvalidCharacter},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Hex.Decode(tt.in)
			assert.ErrorIs(t, err, tt.want, "Decode(%q)", tt.in)
		})
	}
}

func TestHexDecodeIntoChecksLength(t *testing.T) {
	// The form that pairs with this module's fixed-size arrays.
	var k [4]byte
	require.NoError(t, Hex.DecodeInto(k[:], "0xdeadbeef"))
	assert.Equal(t, [4]byte{0xde, 0xad, 0xbe, 0xef}, k)

	for _, s := range []string{"deadbe", "deadbeef00"} {
		var short [4]byte
		assert.ErrorIs(t, Hex.DecodeInto(short[:], s), ErrInvalidLength, "DecodeInto(%q)", s)
	}
}

func TestHexDecodeIntoLeavesDestinationAloneOnError(t *testing.T) {
	// A rejected decode must not half-fill the destination, or a caller
	// that ignores the error gets a key made of two different strings.
	k := [4]byte{1, 2, 3, 4}

	require.Error(t, Hex.DecodeInto(k[:], "ffffff"), "DecodeInto accepted the wrong length")
	assert.Equal(t, [4]byte{1, 2, 3, 4}, k, "destination was modified")
}

func TestHexEncodeBig(t *testing.T) {
	tests := []struct {
		in   *big.Int
		want string
	}{
		{big.NewInt(0), "0x0"},
		{big.NewInt(1), "0x1"},
		{big.NewInt(255), "0xff"},
		{big.NewInt(256), "0x100"},
		{new(big.Int).Lsh(big.NewInt(1), 256), "0x1" + string(bytes.Repeat([]byte{'0'}, 64))},
	}
	for _, tt := range tests {
		got, err := Hex.EncodeBig(tt.in)
		require.NoError(t, err)
		assert.Equal(t, tt.want, got)
	}
}

func TestHexEncodeBigRejectsNegativeAndNil(t *testing.T) {
	_, err := Hex.EncodeBig(big.NewInt(-1))
	assert.ErrorIs(t, err, ErrNegative)

	_, err = Hex.EncodeBig(nil)
	assert.ErrorIs(t, err, ErrMalformed)
}

func TestHexDecodeBig(t *testing.T) {
	tests := []struct {
		in   string
		want int64
	}{
		{"0x0", 0},
		{"0", 0},
		{"0x1", 1},
		{"0xff", 255},
		{"0XFF", 255},
		{"0x100", 256},
		{"0x00ff", 255},
		{"aBc", 0xabc},
	}
	for _, tt := range tests {
		got, err := Hex.DecodeBig(tt.in)
		require.NoError(t, err, "DecodeBig(%q)", tt.in)
		assert.Equal(t, tt.want, got.Int64(), "DecodeBig(%q)", tt.in)
	}
}

func TestHexDecodeBigRejectsBadInput(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want error
	}{
		{"empty", "", ErrMalformed},
		{"prefix only", "0x", ErrMalformed},
		{"plus sign", "+ff", ErrInvalidCharacter},
		{"minus sign", "-ff", ErrInvalidCharacter},
		{"minus after prefix", "0x-ff", ErrInvalidCharacter},
		{"underscore", "0xf_f", ErrInvalidCharacter},
		{"space", "0x f", ErrInvalidCharacter},
		{"non-hex", "0xfg", ErrInvalidCharacter},
		{"two prefixes", "0x0x1", ErrInvalidCharacter},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Hex.DecodeBig(tt.in)
			assert.ErrorIs(t, err, tt.want, "DecodeBig(%q)", tt.in)
			assert.Nil(t, got)
		})
	}
}

func TestHexBigRoundTrip(t *testing.T) {
	for _, n := range []*big.Int{
		big.NewInt(0),
		big.NewInt(1),
		new(big.Int).SetUint64(math.MaxUint64),
		new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1)),
	} {
		s, err := Hex.EncodeBig(n)
		require.NoError(t, err)
		got, err := Hex.DecodeBig(s)
		require.NoError(t, err)
		assert.Equal(t, 0, n.Cmp(got), "round trip of %s via %q", n, s)
	}
}

func TestHexUint64(t *testing.T) {
	tests := []struct {
		in   uint64
		want string
	}{
		{0, "0x0"},
		{1, "0x1"},
		{0x1b4, "0x1b4"},
		{math.MaxUint64, "0xffffffffffffffff"},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, Hex.EncodeUint64(tt.in))

		got, err := Hex.DecodeUint64(tt.want)
		require.NoError(t, err)
		assert.Equal(t, tt.in, got)
	}
}

func TestHexDecodeUint64(t *testing.T) {
	got, err := Hex.DecodeUint64("0x000000000000000000000000000001b4")
	require.NoError(t, err, "leading zeros do not count against the width")
	assert.Equal(t, uint64(0x1b4), got)

	tests := []struct {
		name string
		in   string
		want error
	}{
		{"empty", "", ErrMalformed},
		{"prefix only", "0x", ErrMalformed},
		{"sign", "-1", ErrInvalidCharacter},
		{"non-hex", "0xg", ErrInvalidCharacter},
		{"65 bits", "0x10000000000000000", ErrOverflow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Hex.DecodeUint64(tt.in)
			assert.ErrorIs(t, err, tt.want, "DecodeUint64(%q)", tt.in)
			assert.Zero(t, got)
		})
	}
}
