<p align="center"><img src="docs/logo.svg" width="140" alt="blood-milenage logo: a blood drop holding a SIM chip"></p>

# blood-milenage

The mobile network's SIM authentication functions, written in
[Blood](https://github.com/anomalyco/blood): MILENAGE (3GPP TS 35.206), the LTE
key K_ASME (TS 33.401), and a mock HSS that answers Diameter S6a
Authentication-Information-Requests.

> It is a lab tool. Blood is pre-alpha and nothing here is audited. Do not use it
> with real subscriber keys.

On an Apple M2 with the CPU's AES instructions, one LTE authentication vector
costs about **140 ns** of work (207 ns measured, less 70 ns of benchmark
harness). With AES in pure Blood it is about 710 ns.

## What is in it

| Folder | Contents |
|---|---|
| `milenage/` | The library: OPc, f1, f1*, f2 to f5, f5*, resynchronisation, K_ASME, and up to four E-UTRAN vectors per call. Pure Blood, no FFI. |
| `milenage-hw/` | The same vectors with AES on the CPU, through about 60 lines of C (ARMv8 and x86 AES-NI). |
| `mock-hss/` | A Diameter S6a server built on [blood-diameter](https://github.com/hyavari/blood-diameter). |
| `milenage-bench/`, `bench/` | The same work in Blood, C and Go. |

## Quick start

You need Blood 0.0.25 and a C compiler.

```sh
blood pkg fetch        # gets blood-diameter
blood check && blood test
blood build mock-hss -o mockhss --release
./mockhss mock-hss/subscribers.example.txt 3868
```

A subscriber line is `<imsi> <k> <opc> [sqn]`: keys as 32 hex digits, and an
optional starting SQN as 12 hex digits. The server is
`mockhss <file> [port] [idle_seconds]`. It listens on 127.0.0.1 only.

## Using the library

```blood
let m = milenage.Milenage.with_opc(k, opc)      // or with_op(k, op)
let o = m.compute(rand, sqn, amf)               // o.res, o.ck, o.ik, o.ak, o.mac_a

let out: [milenage.Vector; 4] = [milenage.Vector.zero(); 4]
m.vectors(count, rands, sqns, amf, snid, mut out)   // rand, xres, autn, kasme

match m.resync(rand, auts) {                    // AUTS from the USIM
    .Some(sqn_ms) => ...,
    .None => ...,                               // MAC-S did not match
}
```

With CPU AES, `milenage_hw.HwAes128.new(k)` returns `.None` on a CPU without the
instructions, so fall back to `Milenage`, as the mock HSS does. The dependency
needs `allow_ffi: true`, and `main` or a test must provide the C functions:

```blood
provide { milenage_hw.AesHw } {
    if milenage_hw.HwAes128.new(k) is .Some(aes) {
        aes.vectors(opc, count, rands, sqns, amf, snid, mut out)
    }
}
```

## Benchmark

![Time per authentication vector](docs/vectors.svg)

Apple M2, one thread, median of five 2 second runs, in ns per vector. Every
program prints the same checksum for the same 10,000 inputs.

| Case | Blood, software AES | Blood, CPU AES | C, CommonCrypto | C, no library | Go | Go, wmnsk/milenage |
|---|---|---|---|---|---|---|
| One vector | 777 | 207 | 460 | 240 | 521 | 1390 |
| Four per request | 360 | 211 | 482 | 259 | 563 | 1415 |
| Key not cached | 1366 | 601 | 612 | 372 | 619 | 1416 |
| f1 to f4 only (AES) | 660 | 77 | 100 | 98 | 258 | 1077 |
| K_ASME only (HMAC-SHA-256) | 135 | 135 | 397 | 171 | 299 | 300 |
| Harness alone | 70 | 70 | 70 | 72 | 105 | 100 |

Every row includes the harness: generating the random inputs and checksumming the
outputs. The last row measures it for a full vector (the AES and K_ASME rows
checksum fewer bytes, so their share is a bit smaller). wmnsk/milenage has no
K_ASME, so that column's K_ASME and harness figures come from the same code as
the Go column.

![Where the time goes](docs/parts.svg)

How to read it:

- **Software AES is the slow part of Blood.** It is bit-sliced, always does 16
  blocks, and is private to the standard library, so this repo carries a copy.
- **A user package cannot call the AES instructions from Blood.** The compiler
  has an intrinsic for them but accepts it only in its own code, so a small C
  file does the rounds.
- **With CPU AES and a cached key, Blood is in the same range as C** with no
  library calls. Blood measures 30 to 50 ns faster, but both call the same C for
  AES, the C program was not tuned beyond `-O3`, and the difference was not
  investigated. Do not read it as Blood beating C. With a cold key C wins, 372 ns
  against 601, because Blood's key schedule is still bit-sliced.
- **CommonCrypto loses in the key derivation**, to per-call overhead in its
  hashing API.
- **Go loses in both halves**: it encrypts one block per call, and its hashing
  costs more. Its harness is also about 35 ns slower.
- `wmnsk/milenage` sets up the key on every function call, so the hand-written Go
  column is the fairer comparison.

The C and Go programs do not wipe secrets. The Blood library wipes its large
buffers, which counts against Blood here.

Run it with `bench/run.sh`; redraw the charts with `python3 bench/charts.py`. It
needs macOS (CommonCrypto), clang and Go. Raw output is in
`bench/results/milenage.txt`.

## Server throughput

One connection, 64 requests in flight, client on the same machine, 500,000
requests per run, CPU AES:

| Vectors per request | Answers per second |
|---|---|
| 1 | 523,000 |
| 4 | 386,000 |

An earlier run with software AES gave 373,000 and 320,000. The load loop is in the
test client: `go run . 127.0.0.1:3868 500000` from `mock-hss/e2e`. It counts
answers and checks one full answer after each run, not every one.

## Testing

- AES: FIPS 197 appendix C.1; the 16 lanes of a batch against single blocks.
- MILENAGE: test sets 1 to 6 of TS 35.207.
- CPU AES: the same vectors as software AES for 2,000 random inputs.
- K_ASME: a value computed outside Blood with Python's `hmac`.
- Server: `mock-hss/e2e` is a Go client (go-diameter) that checks XRES and AUTN
  against [wmnsk/milenage](https://github.com/wmnsk/milenage) and K_ASME against
  Go's HMAC, and covers resynchronisation, errors, split and pipelined messages:

```sh
./mockhss mock-hss/subscribers.example.txt 3868 &
cd mock-hss/e2e && go run . 127.0.0.1:3868
```

Tests and the client pass on macOS arm64 and Linux arm64. The x86-64 AES code
compiles but has not been run.

## Limits

- At most four vectors per request (the specification allows five).
- Sequence numbers are lost on restart and start again from the subscriber line
  (0 by default). A USIM then asks for resynchronisation, which works.
- No TLS, no SCTP, no peer authentication, and no capability exchange is required
  first. Anyone who can connect can advance a subscriber's SQN, or replay an old
  resynchronisation token.
- At most 256 connections; one with no traffic for 120 seconds is closed.
- Keys stay in memory while the server runs, about 4 KB per subscriber, and not
  every temporary copy of a secret is wiped.

## License

MIT. `milenage/aes.blood` is copied from Blood's standard library, MIT,
Copyright (c) 2026 Anomaly (`milenage/LICENSE-blood`).
