package vault

// This file: SHA-crypt ($5$, $6$), written after the public-domain
// specification «Unix crypt using SHA-256 and SHA-512» by Ulrich Drepper.
// It only verifies hashes imported from another directory (SPEC §26.3).

import (
	"crypto/sha256"
	"crypto/sha512"
	"hash"
)

// cryptAlphabet is the alphabet of the crypt encoding.
const cryptAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// Rounds of SHA-crypt: the default, and the bounds the specification
// moves a stated number into.
const (
	shaCryptDefaultRounds = 5000
	shaCryptMinRounds     = 1000
	shaCryptMaxRounds     = 999999999
	shaCryptMaxSalt       = 16
)

// shaCryptOrder256 and shaCryptOrder512 are the orders in which the
// specification encodes the bytes of the result, three at a time; the
// last group has fewer.
var (
	shaCryptOrder256 = [][]int{
		{0, 10, 20}, {21, 1, 11}, {12, 22, 2}, {3, 13, 23}, {24, 4, 14},
		{15, 25, 5}, {6, 16, 26}, {27, 7, 17}, {18, 28, 8}, {9, 19, 29},
		{-1, 31, 30},
	}
	shaCryptOrder512 = [][]int{
		{0, 21, 42}, {22, 43, 1}, {44, 2, 23}, {3, 24, 45}, {25, 46, 4},
		{47, 5, 26}, {6, 27, 48}, {28, 49, 7}, {50, 8, 29}, {9, 30, 51},
		{31, 52, 10}, {53, 11, 32}, {12, 33, 54}, {34, 55, 13}, {56, 14, 35},
		{15, 36, 57}, {37, 58, 16}, {59, 17, 38}, {18, 39, 60}, {40, 61, 19},
		{62, 20, 41}, {-1, -1, 63},
	}
)

// shaCrypt returns the encoded hash of password with salt and rounds:
// the part after the last «$» of a SHA-crypt string. salt is at most
// shaCryptMaxSalt bytes and rounds within the bounds.
func shaCrypt(sha512Variant bool, password, salt []byte, rounds int) string {
	newHash, order := sha256.New, shaCryptOrder256
	if sha512Variant {
		newHash, order = sha512.New, shaCryptOrder512
	}
	sum := func(h hash.Hash) []byte { return h.Sum(nil) }

	// Digest B: password, salt, password.
	b := newHash()
	b.Write(password)
	b.Write(salt)
	b.Write(password)
	db := sum(b)
	size := len(db)

	// Digest A: password, salt, then B for every byte of the password,
	// then B or the password for every bit of its length.
	a := newHash()
	a.Write(password)
	a.Write(salt)
	n := len(password)
	for ; n > size; n -= size {
		a.Write(db)
	}
	a.Write(db[:n])
	for n = len(password); n > 0; n >>= 1 {
		if n&1 != 0 {
			a.Write(db)
		} else {
			a.Write(password)
		}
	}
	da := sum(a)

	// Sequence P: the digest of the password repeated once per byte of
	// the password, cut to its length.
	dp := newHash()
	for range len(password) {
		dp.Write(password)
	}
	p := repeatTo(sum(dp), len(password))

	// Sequence S: the digest of the salt repeated 16 + A[0] times, cut to
	// the length of the salt.
	ds := newHash()
	for range 16 + int(da[0]) {
		ds.Write(salt)
	}
	s := repeatTo(sum(ds), len(salt))

	c := da
	for i := range rounds {
		h := newHash()
		if i&1 != 0 {
			h.Write(p)
		} else {
			h.Write(c)
		}
		if i%3 != 0 {
			h.Write(s)
		}
		if i%7 != 0 {
			h.Write(p)
		}
		if i&1 != 0 {
			h.Write(c)
		} else {
			h.Write(p)
		}
		c = sum(h)
	}

	out := make([]byte, 0, (size*8+5)/6)
	for _, g := range order {
		var w uint32
		chars := 4
		for _, i := range g {
			w <<= 8
			if i >= 0 {
				w |= uint32(c[i])
			}
		}
		switch {
		case g[0] < 0 && g[1] < 0:
			chars = 2
		case g[0] < 0:
			chars = 3
		}
		for range chars {
			out = append(out, cryptAlphabet[w&0x3f])
			w >>= 6
		}
	}
	return string(out)
}

// repeatTo repeats d to n bytes.
func repeatTo(d []byte, n int) []byte {
	out := make([]byte, 0, n)
	for len(out) < n {
		out = append(out, d[:min(len(d), n-len(out))]...)
	}
	return out
}
