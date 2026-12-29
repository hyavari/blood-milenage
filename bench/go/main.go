// Go side of the benchmark. "lib" is github.com/wmnsk/milenage; "tuned" is a
// hand-written f1-f4 that keeps the AES key schedule between calls.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"fmt"
	"os"
	"sort"
	"strconv"
	"time"

	"github.com/wmnsk/milenage"
)

func next(s *uint64) uint64 {
	*s ^= *s << 13
	*s ^= *s >> 7
	*s ^= *s << 17
	return *s
}

func fill(s *uint64, out []byte) {
	for i := range out {
		out[i] = byte(next(s) >> 24)
	}
}

func fold(h *uint64, b []byte) {
	for _, c := range b {
		*h = (*h ^ uint64(c)) * 1099511628211
	}
}

var akaOnly bool

var amf = []byte{0x80, 0x00}
var snid = []byte{0x13, 0x00, 0x14}

// HMAC-SHA256 written out over stack buffers, so the hand-written path does not allocate.
func kasme(ck, ik, sqnAK []byte) [32]byte {
	var inner [64 + 14]byte
	var outer [64 + 32]byte
	for i := 0; i < 64; i++ {
		var k byte
		if i < 16 {
			k = ck[i]
		} else if i < 32 {
			k = ik[i-16]
		}
		inner[i] = k ^ 0x36
		outer[i] = k ^ 0x5c
	}
	s := [14]byte{0x10, snid[0], snid[1], snid[2], 0, 3, 0, 0, 0, 0, 0, 0, 0, 6}
	copy(s[6:12], sqnAK)
	copy(inner[64:], s[:])
	d := sha256.Sum256(inner[:])
	copy(outer[64:], d[:])
	return sha256.Sum256(outer[:])
}

func emit(h *uint64, sqn, macA, res, ck, ik, ak []byte) {
	if akaOnly {
		fold(h, res)
		fold(h, macA)
		fold(h, ck)
		return
	}
	var autn [16]byte
	for i := 0; i < 6; i++ {
		autn[i] = sqn[i] ^ ak[i]
	}
	copy(autn[6:8], amf)
	copy(autn[8:], macA)
	fold(h, res)
	fold(h, autn[:])
	k := kasme(ck, ik, autn[:6])
	fold(h, k[:])
}

func lib(h *uint64, k, opc, rand, sqn []byte) {
	var v uint64
	for _, c := range sqn {
		v = v<<8 | uint64(c)
	}
	m := milenage.NewWithOPc(k, opc, rand, v, 0x8000)
	macA, err := m.F1()
	if err != nil {
		panic(err)
	}
	res, ck, ik, ak, err := m.F2345()
	if err != nil {
		panic(err)
	}
	emit(h, sqn, macA, res, ck, ik, ak)
}

func tuned(h *uint64, c cipher.Block, opc, rand, sqn []byte) {
	var x, temp, in1, b [16]byte
	for i := range x {
		x[i] = rand[i] ^ opc[i]
	}
	c.Encrypt(temp[:], x[:])
	copy(in1[0:6], sqn)
	copy(in1[6:8], amf)
	copy(in1[8:14], sqn)
	copy(in1[14:16], amf)
	var out [4][16]byte
	for i := range b {
		j := (i + 8) % 16
		b[i] = temp[i] ^ in1[j] ^ opc[j]
	}
	c.Encrypt(out[0][:], b[:])
	for n, p := range [3]struct {
		shift int
		c     byte
	}{{0, 1}, {4, 2}, {8, 4}} {
		for i := range b {
			j := (i + p.shift) % 16
			b[i] = temp[j] ^ opc[j]
		}
		b[15] ^= p.c
		c.Encrypt(out[n+1][:], b[:])
	}
	for n := range out {
		for i := range out[n] {
			out[n][i] ^= opc[i]
		}
	}
	emit(h, sqn, out[0][:8], out[1][8:], out[2][:], out[3][:], out[1][:6])
}

func run(impl, mode string, iters int, h *uint64) {
	akaOnly = mode == "aka"
	seed := uint64(0x9E3779B97F4A7C15)
	k := make([]byte, 16)
	opc := make([]byte, 16)
	fill(&seed, k)
	fill(&seed, opc)
	c, _ := aes.NewCipher(k)
	per := 1
	if mode == "four" {
		per = 4
	}
	rands := make([]byte, 16*per)
	sqns := make([]byte, 6*per)
	for done := 0; done < iters; done += per {
		fill(&seed, rands)
		fill(&seed, sqns)
		if mode == "harness" {
			fold(h, rands[:8])
			for n := 0; n < 3; n++ {
				fold(h, rands[:16])
			}
			continue
		}
		if mode == "kdf" {
			k := kasme(rands[:16], rands[:16], sqns[:6])
			fold(h, k[:])
			continue
		}
		for v := 0; v < per; v++ {
			rand, sqn := rands[16*v:16*v+16], sqns[6*v:6*v+6]
			switch {
			case impl == "lib":
				lib(h, k, opc, rand, sqn)
			case mode == "cold":
				cc, _ := aes.NewCipher(k)
				tuned(h, cc, opc, rand, sqn)
			default:
				tuned(h, c, opc, rand, sqn)
			}
		}
	}
}

func main() {
	secs := 2
	if len(os.Args) > 1 {
		secs, _ = strconv.Atoi(os.Args[1])
	}
	for _, impl := range []string{"tuned", "lib"} {
		for _, mode := range []string{"one", "four", "cold", "kdf", "aka", "harness"} {
			h := uint64(14695981039346656037)
			run(impl, mode, 10000, &h)
			fmt.Printf("verify %-5s %-4s %d\n", impl, mode, h)
		}
	}
	for _, impl := range []string{"tuned", "lib"} {
		for _, mode := range []string{"one", "four", "cold", "kdf", "aka", "harness"} {
			var r []int64
			for i := 0; i < 5; i++ {
				h := uint64(14695981039346656037)
				n := 0
				t0 := time.Now()
				for time.Since(t0) < time.Duration(secs)*time.Second {
					run(impl, mode, 1000, &h)
					n += 1000
				}
				r = append(r, time.Since(t0).Nanoseconds()/int64(n))
			}
			sort.Slice(r, func(i, j int) bool { return r[i] < r[j] })
			fmt.Printf("bench %-5s %-4s %d ns/vector (min %d, max %d)\n", impl, mode, r[2], r[0], r[4])
		}
	}
}
