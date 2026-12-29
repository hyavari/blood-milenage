// An independent S6a client for the mock HSS: go-diameter for the protocol,
// wmnsk/milenage to re-derive every vector the server returns.
//   e2e <addr> [load-requests]
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/wmnsk/milenage"
)

const (
	imsi = "001010000000001"
	v3   = 10415
	s6a  = 16777251
)

var (
	k, _   = hex.DecodeString("465b5ce8b199b49faa5f0a2ee238a6bc")
	opc, _ = hex.DecodeString("cd63cb71954a9f4e48a5994e37a02baf")
	plmn   = []byte{0x00, 0xf1, 0x10}
	passed int
)

func check(ok bool, what string) {
	if !ok {
		fmt.Println("FAIL:", what)
		os.Exit(1)
	}
	passed++
}

func air(user string, count uint32, resync []byte) *diam.Message {
	m := diam.NewRequest(318, s6a, dict.Default)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("mme.example.org;1;1"))
	m.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("mme.example.org"))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.org"))
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.org"))
	m.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(user))
	m.NewAVP(1407, avp.Mbit|avp.Vbit, v3, datatype.OctetString(plmn))
	inner := []*diam.AVP{diam.NewAVP(1410, avp.Mbit|avp.Vbit, v3, datatype.Unsigned32(count))}
	if resync != nil {
		inner = append(inner, diam.NewAVP(1411, avp.Mbit|avp.Vbit, v3, datatype.OctetString(resync)))
	}
	m.NewAVP(1408, avp.Mbit|avp.Vbit, v3, &diam.GroupedAVP{AVP: inner})
	return m
}

func call(c net.Conn, m *diam.Message) *diam.Message {
	_, err := m.WriteTo(c)
	check(err == nil, "write")
	a, err := diam.ReadMessage(c, dict.Default)
	check(err == nil, fmt.Sprint("read: ", err))
	check(a.Header.HopByHopID == m.Header.HopByHopID && a.Header.EndToEndID == m.Header.EndToEndID, "identifiers echoed")
	return a
}

// flatten walks the raw AVP bytes so the check does not depend on the
// client's dictionary.
func flatten(b []byte, out map[uint32][][]byte) {
	for len(b) >= 8 {
		code := binary.BigEndian.Uint32(b)
		flags := b[4]
		n := int(b[5])<<16 | int(b[6])<<8 | int(b[7])
		head := 8
		if flags&0x80 != 0 {
			head = 12
		}
		check(n >= head && n <= len(b), "AVP length")
		data := b[head:n]
		out[code] = append(out[code], data)
		if code == 260 || code == 297 || code == 1413 || code == 1414 {
			flatten(data, out)
		}
		n = (n + 3) &^ 3
		if n > len(b) {
			break
		}
		b = b[n:]
	}
}

func avps(m *diam.Message) map[uint32][][]byte {
	raw, err := m.Serialize()
	check(err == nil, "serialize")
	out := map[uint32][][]byte{}
	flatten(raw[20:], out)
	return out
}

func u32(a map[uint32][][]byte, code uint32) uint32 {
	if len(a[code]) == 0 {
		return 0
	}
	return binary.BigEndian.Uint32(a[code][0])
}

// verify re-derives each vector and returns the SQNs the server used.
func verify(a map[uint32][][]byte, want int) []uint64 {
	check(u32(a, 268) == 2001, "Result-Code 2001")
	check(len(a[1414]) == want && len(a[1447]) == want, "vector count")
	var sqns []uint64
	for i := 0; i < want; i++ {
		rand, xres, autn, kasme := a[1447][i], a[1448][i], a[1449][i], a[1450][i]
		check(len(rand) == 16 && len(autn) == 16 && len(kasme) == 32, "lengths")
		m := milenage.NewWithOPc(k, opc, rand, 0, 0x8000)
		res, ck, ik, ak, err := m.F2345()
		check(err == nil && bytes.Equal(res, xres), "XRES")
		var sqn [6]byte
		var v uint64
		for j := range sqn {
			sqn[j] = autn[j] ^ ak[j]
			v = v<<8 | uint64(sqn[j])
		}
		mac, err := milenage.NewWithOPc(k, opc, rand, v, 0x8000).F1()
		check(err == nil && bytes.Equal(autn[8:], mac) && autn[6] == 0x80 && autn[7] == 0, "AUTN")
		h := hmac.New(sha256.New, append(append([]byte{}, ck...), ik...))
		h.Write([]byte{0x10, plmn[0], plmn[1], plmn[2], 0, 3})
		h.Write(autn[:6])
		h.Write([]byte{0, 6})
		check(bytes.Equal(h.Sum(nil), kasme), "KASME")
		sqns = append(sqns, v)
	}
	return sqns
}

func auts(rand []byte, sqnMS uint64) []byte {
	m := milenage.NewWithOPc(k, opc, rand, sqnMS, 0)
	var sqn [6]byte
	for i := range sqn {
		sqn[i] = byte(sqnMS >> (40 - 8*i))
	}
	macS, err := m.F1Star(sqn[:], []byte{0, 0})
	check(err == nil, "f1*")
	akS, err := m.F5Star()
	check(err == nil, "f5*")
	out := append([]byte{}, rand...)
	for i := range sqn {
		out = append(out, sqn[i]^akS[i])
	}
	return append(out, macS...)
}

func main() {
	c, err := net.Dial("tcp", os.Args[1])
	check(err == nil, "connect")
	c.SetDeadline(time.Now().Add(120 * time.Second))

	cer := diam.NewRequest(257, 0, dict.Default)
	cer.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("mme.example.org"))
	cer.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.org"))
	check(u32(avps(call(c, cer)), 268) == 2001, "CEA")
	check(u32(avps(call(c, diam.NewRequest(280, 0, dict.Default))), 268) == 2001, "DWA")

	first := verify(avps(call(c, air(imsi, 1, nil))), 1)
	next := verify(avps(call(c, air(imsi, 4, nil))), 4)
	for i, v := range next {
		check(v == first[0]+32*uint64(i+1), "SQN steps by 32")
	}
	verify(avps(call(c, air(imsi, 9, nil))), 4)

	r := bytes.Repeat([]byte{0x23}, 16)
	after := verify(avps(call(c, air(imsi, 1, auts(r, 0x123400)))), 1)
	check(after[0] == 0x123400+32, "resynchronised SQN")
	bad := auts(r, 0x999900)
	bad[29] ^= 1
	check(u32(avps(call(c, air(imsi, 1, bad))), 298) == 4181, "bad AUTS refused")
	check(verify(avps(call(c, air(imsi, 1, nil))), 1)[0] == 0x123400+64, "SQN unchanged by bad AUTS")

	check(u32(avps(call(c, air("999999999999999", 1, nil))), 298) == 5001, "unknown user")
	u := call(c, diam.NewRequest(316, s6a, dict.Default))
	check(u.Header.CommandFlags&diam.ErrorFlag != 0 && u32(avps(u), 268) == 3001, "unknown command")

	// Two requests in one write, then one request a few bytes at a time.
	a, _ := air(imsi, 1, nil).Serialize()
	b, _ := air(imsi, 2, nil).Serialize()
	_, err = c.Write(append(append([]byte{}, a...), b...))
	check(err == nil, "pipelined write")
	for _, n := range []int{1, 2} {
		m, err := diam.ReadMessage(c, dict.Default)
		check(err == nil, "pipelined read")
		verify(avps(m), n)
	}
	for i := 0; i < len(a); i += 7 {
		_, err = c.Write(a[i:min(i+7, len(a))])
		check(err == nil, "fragment")
		time.Sleep(time.Millisecond)
	}
	m, err := diam.ReadMessage(c, dict.Default)
	check(err == nil, "fragmented read")
	verify(avps(m), 1)

	// A broken header closes that connection only.
	g, err := net.Dial("tcp", os.Args[1])
	check(err == nil, "second connect")
	g.SetDeadline(time.Now().Add(5 * time.Second))
	g.Write(bytes.Repeat([]byte{0xff}, 40))
	n, _ := g.Read(make([]byte, 8))
	check(n == 0, "garbage closes")
	verify(avps(call(c, air(imsi, 1, nil))), 1)
	fmt.Printf("e2e ok, %d checks\n", passed)

	if len(os.Args) < 3 {
		return
	}
	total, _ := strconv.Atoi(os.Args[2])
	for _, vectors := range []uint32{1, 4} {
		req, _ := air(imsi, vectors, nil).Serialize()
		const window = 64
		block := bytes.Repeat(req, window)
		buf := make([]byte, 1<<20)
		t0 := time.Now()
		sent := 0
		for sent < total {
			_, err = c.Write(block)
			check(err == nil, "load write")
			sent += window
			got, have := 0, 0
			for got < window {
				n, err := c.Read(buf[have:])
				check(err == nil, "load read")
				have += n
				at := 0
				for have-at >= 4 {
					l := int(binary.BigEndian.Uint32(buf[at:]) & 0xffffff)
					if have-at < l {
						break
					}
					at += l
					got++
				}
				have = copy(buf, buf[at:have])
			}
		}
		d := time.Since(t0)
		passed = 0
		fmt.Printf("load vectors=%d requests=%d rate=%.0f AIA/s\n", vectors, sent, float64(sent)/d.Seconds())
		verify(avps(call(c, air(imsi, vectors, nil))), int(vectors))
	}
}
