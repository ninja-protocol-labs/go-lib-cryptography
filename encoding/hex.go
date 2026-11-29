package encoding

import (
	stdhex "encoding/hex"
	"math/big"
	"strconv"
)

// Prefix is the "0x" that marks a hexadecimal literal. It predates every
// blockchain that uses it — C wrote integer literals this way first — so
// handling it here is a convenience about text, not knowledge of any
// protocol.
const Prefix = "0x"

// HexCodec encodes and decodes hexadecimal. Hex is the instance; there is
// no reason to construct another.
type HexCodec struct{}

// Hex encodes and decodes hexadecimal.
//
// Encode produces lowercase without a prefix; EncodePrefixed adds "0x".
// Decode accepts either case, mixed case, and an optional "0x" — the
// normalisation that keeps a caller from having to guess what shape a
// string arrived in.
var Hex HexCodec

// Encode returns b as lowercase hex, with no prefix.
func (HexCodec) Encode(b []byte) string {
	return stdhex.EncodeToString(b)
}

// EncodePrefixed returns b as lowercase hex with a leading "0x".
func (HexCodec) EncodePrefixed(b []byte) string {
	return Prefix + stdhex.EncodeToString(b)
}

// Decode parses s, which may carry a "0x" prefix and may be upper, lower or
// mixed case.
//
// An odd number of digits is malformed: hex encodes whole bytes, and
// guessing whether the caller meant to pad the front or the back would be
// guessing at their data.
func (HexCodec) Decode(s string) ([]byte, error) {
	s = trimHexPrefix(s)
	if len(s)%2 != 0 {
		return nil, ErrMalformed
	}
	b, err := stdhex.DecodeString(s)
	if err != nil {
		return nil, ErrInvalidCharacter
	}
	return b, nil
}

// DecodeInto parses s into dst, which must be exactly the decoded length.
// See the package doc on why this is the fixed-length form.
func (c HexCodec) DecodeInto(dst []byte, s string) error {
	b, err := c.Decode(s)
	return decodeInto(dst, b, err)
}

// EncodeBig returns n as "0x" followed by its hex digits with no leading
// zeros — "0x0" for zero — the way a hex integer literal is written.
//
// This is the integer form, not the byte form: 255 is "0xff" and 256 is
// "0x100", an odd number of digits Encode never produces. A negative n has
// no such literal and is rejected with ErrNegative, as is a nil one with
// ErrMalformed.
func (HexCodec) EncodeBig(n *big.Int) (string, error) {
	if n == nil {
		return "", ErrMalformed
	}
	if n.Sign() < 0 {
		return "", ErrNegative
	}
	return Prefix + n.Text(16), nil
}

// DecodeBig parses a hex integer: an optional "0x", then one or more digits
// in either case. Leading zeros are allowed and any number of digits is
// fine — odd counts are normal for integers, unlike for bytes.
//
// A sign, whitespace, an underscore or an empty digit string is rejected:
// big.Int's own parser accepts the first three, and a hex literal does not.
func (HexCodec) DecodeBig(s string) (*big.Int, error) {
	digits, err := hexDigits(s)
	if err != nil {
		return nil, err
	}

	n, ok := new(big.Int).SetString(digits, 16)
	if !ok {
		return nil, ErrInvalidCharacter
	}
	return n, nil
}

// EncodeUint64 returns n as a hex integer literal, as EncodeBig does.
func (HexCodec) EncodeUint64(n uint64) string {
	return Prefix + strconv.FormatUint(n, 16)
}

// DecodeUint64 parses a hex integer as DecodeBig does, failing with
// ErrOverflow when the value does not fit in 64 bits. Leading zeros do not
// count against the width.
func (HexCodec) DecodeUint64(s string) (uint64, error) {
	digits, err := hexDigits(s)
	if err != nil {
		return 0, err
	}

	n, err := strconv.ParseUint(digits, 16, 64)
	if err != nil {
		return 0, ErrOverflow
	}
	return n, nil
}

// trimHexPrefix removes one "0x" or "0X", never both.
func trimHexPrefix(s string) string {
	if len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		return s[2:]
	}
	return s
}

// hexDigits strips the prefix and checks that what remains is a non-empty
// run of hex digits, so the integer parsers below never see a sign or a
// separator.
func hexDigits(s string) (string, error) {
	digits := trimHexPrefix(s)
	if digits == "" {
		return "", ErrMalformed
	}
	for i := 0; i < len(digits); i++ {
		c := digits[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
			return "", ErrInvalidCharacter
		}
	}
	return digits, nil
}
