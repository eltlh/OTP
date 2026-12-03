# OTP Cryptography & Key-Reuse Attack Lab

An educational, offline cryptography research repository that implements
the **One-Time Pad (OTP)** in C, and a laboratory of **attacks against
OTP key reuse and malleability** in C++. Every byte that moves through
this code is explained — this README is written so you can read the
source, run the examples, and verify every XOR by hand.

> **This is not a production cryptography library.** It exists to teach
> OTP's mathematics and the implementation mistakes that break it. See
> [§35 Security limitations of this educational project](#35-security-limitations-of-this-educational-project).

---

## Table of contents

1. [Project overview](#1-project-overview)
2. [Learning objectives](#2-learning-objectives)
3. [Repository architecture](#3-repository-architecture)
4. [Prerequisites](#4-prerequisites)
5. [Build instructions (macOS and Linux)](#5-build-instructions-macos-and-linux)
6. [How to run tests](#6-how-to-run-tests)
7. [What is cryptography?](#7-what-is-cryptography)
8. [Symmetric encryption explained](#8-symmetric-encryption-explained)
9. [What is a One-Time Pad?](#9-what-is-a-one-time-pad)
10. [Plaintext, key, and ciphertext](#10-plaintext-key-and-ciphertext)
11. [XOR explained from the binary level](#11-xor-explained-from-the-binary-level)
12. [ASCII vs. hexadecimal vs. binary](#12-ascii-vs-hexadecimal-vs-binary)
13. [OTP encryption step by step](#13-otp-encryption-step-by-step)
14. [OTP decryption step by step](#14-otp-decryption-step-by-step)
15. [Why the same XOR function performs encryption and decryption](#15-why-the-same-xor-function-performs-encryption-and-decryption)
16. [The four OTP requirements](#16-the-four-otp-requirements)
17. [Perfect secrecy and Shannon's definition](#17-perfect-secrecy-and-shannons-definition)
18. [Confidentiality vs. integrity vs. authentication](#18-confidentiality-vs-integrity-vs-authentication)
19. [Why OTP does not provide integrity](#19-why-otp-does-not-provide-integrity)
20. [What is a two-time pad?](#20-what-is-a-two-time-pad)
21. [Why key reuse is dangerous](#21-why-key-reuse-is-dangerous)
22. [Derivation of C1 XOR C2 = M1 XOR M2](#22-derivation-of-c1-xor-c2--m1-xor-m2)
23. [Complete PAY:100 / PAY:900 worked example](#23-complete-pay100--pay900-worked-example)
24. [Explaining 0x08 in extreme detail](#24-explaining-0x08-in-extreme-detail)
25. [What the attacker knows and does not know after XORing two ciphertexts](#25-what-the-attacker-knows-and-does-not-know-after-xoring-two-ciphertexts)
26. [Known-plaintext attack](#26-known-plaintext-attack)
27. [Recovering reused key bytes](#27-recovering-reused-key-bytes)
28. [Crib dragging](#28-crib-dragging)
29. [Ciphertext malleability](#29-ciphertext-malleability)
30. [Bit-flipping demonstration](#30-bit-flipping-demonstration)
31. [Limitations and attack assumptions](#31-limitations-and-attack-assumptions)
32. [Real-world cryptographic implementation mistakes](#32-real-world-cryptographic-implementation-mistakes)
33. [Why modern applications use authenticated encryption](#33-why-modern-applications-use-authenticated-encryption)
34. [AES-GCM and ChaCha20-Poly1305 at a conceptual level](#34-aes-gcm-and-chacha20-poly1305-at-a-conceptual-level)
35. [Security limitations of this educational project](#35-security-limitations-of-this-educational-project)
36. [Further reading and research exercises](#36-further-reading-and-research-exercises)

---

## 1. Project overview

This repository has two separate, intentionally decoupled modules:

- **Part A (C, `src/c/`)** — a correct implementation of the OTP XOR
  primitive: `otp_xor()`. It encrypts and decrypts arbitrary binary data,
  including embedded null bytes, with explicit error handling.
- **Part B (C++, `src/cpp/`)** — an *attack laboratory* that demonstrates
  what happens when the four strict OTP requirements (§16) are violated,
  specifically key reuse ("two-time pad") and the complete absence of
  integrity protection ("malleability" / bit-flipping).

Both modules share one running example throughout this document and the
test suite, so you can trace a single set of bytes from plaintext,
through encryption, through an attack, and back:

```text
M1 = "PAY:100"      M2 = "PAY:900"      K = 3a71c40955a218
```

## 2. Learning objectives

After working through this repository you should be able to:

- Explain, byte by byte, how OTP encryption and decryption work.
- Prove algebraically why `C1 XOR C2 = M1 XOR M2` when a key is reused.
- Perform a known-plaintext attack to recover reused key bytes by hand
  and in code.
- Explain the difference between "recovered the key" and "recovered the
  XOR of two plaintexts" — and never confuse the two.
- Explain why OTP (and XOR ciphers in general) give **no integrity
  guarantee**, and demonstrate a bit-flipping attack that proves it.
- Explain why real systems use **authenticated encryption** (AES-GCM,
  ChaCha20-Poly1305) instead of raw XOR streams.

## 3. Repository architecture

```text
otp-research-lab/
│
├── CMakeLists.txt          Top-level build: builds both languages + tests
├── README.md                This document
├── LICENSE                   MIT license
├── .gitignore
│
├── include/otp/
│   ├── otp.h                 Public C API: otp_xor(), otp_status
│   └── hex.h                 Public C API: hex_encode()/hex_decode()
│
├── src/
│   ├── c/                    Part A — OTP algorithm (C11)
│   │   ├── otp.c              otp_xor() implementation
│   │   ├── hex.c               hex codec implementation
│   │   └── otp_demo.c          `otp_demo` CLI (encrypt/decrypt)
│   │
│   └── cpp/                  Part B — attack laboratory (C++17)
│       ├── attacks.hpp         Attack function declarations + theory
│       ├── attacks.cpp         Attack implementations
│       └── main.cpp            `otp_attack` CLI (xor/known-plaintext/crib/bitflip)
│
├── tests/
│   ├── test_otp.c             C unit tests (CTest)
│   ├── test_attacks.cpp       C++ unit tests (CTest)
│   └── CMakeLists.txt          Registers unit tests AND CLI integration tests
│
└── examples/
    └── README.md              Copy-pasteable end-to-end walkthrough
```

The C and C++ modules are linked only through the shared `hex.h` codec
(used by both CLIs to parse command-line hex) — `otp_attack` deliberately
does **not** depend on `otp_xor()` for its attacks, because a real
attacker in these scenarios does not have access to an "encrypt" function;
they only have ciphertext bytes and (sometimes) plaintext bytes. The one
exception is `bit_flip()`, which is given the key purely so this lab can
show what a legitimate receiver computes after an attacker tampers with a
message in transit (§30).

## 4. Prerequisites

- A C11-capable C compiler (GCC ≥ 7, Clang ≥ 6, or Apple Clang).
- A C++17-capable C++ compiler (GCC ≥ 8, Clang ≥ 6, or Apple Clang).
- CMake ≥ 3.16.
- No third-party libraries — only the C/C++ standard libraries.

macOS:

```bash
xcode-select --install          # provides clang/clang++
brew install cmake               # or: sudo port install cmake
```

Linux (Debian/Ubuntu):

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake
```

## 5. Build instructions (macOS and Linux)

```bash
git clone <this-repository-url> otp-research-lab
cd otp-research-lab

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build

# Resulting executables:
./build/otp_demo    --help   # (run with no args to see usage)
./build/otp_attack  --help
```

The build compiles with `-Wall -Wextra -Wpedantic` on GCC/Clang and
produces zero warnings. `otp_c` (the C library) and `otp_attacks_lib`
(the C++ library) are built as static libraries that the two CLIs link
against, so the core algorithms are reusable outside the CLI tools too.

## 6. How to run tests

```bash
cd build
ctest --output-on-failure
```

This runs two kinds of tests (see `tests/CMakeLists.txt`):

- **Unit tests** (`test_otp`, `test_attacks`) — exercise the C and C++
  APIs directly, including the mandatory PAY:100/PAY:900 regression
  vectors (§23).
- **CLI integration tests** — invoke the actual `otp_demo` and
  `otp_attack` executables with the exact commands documented in this
  README and assert on their real stdout, so the README's examples are
  continuously verified against the compiled binaries, not just prose.

## 7. What is cryptography?

Cryptography is the study of techniques for securing information against
adversaries. Its classic goals are **confidentiality** (keeping content
secret from unauthorized readers), **integrity** (detecting unauthorized
modification), and **authentication** (proving who created a message).
This project's C module provides a confidentiality primitive only, and
the C++ module exists specifically to show the consequences of treating
"encrypted" as synonymous with "secure" — see §18-19.

## 8. Symmetric encryption explained

In **symmetric encryption**, the same secret value (the key) is used for
both encryption and decryption. This contrasts with *asymmetric*
(public-key) encryption, where different keys are used for each
direction. OTP is the simplest possible symmetric cipher: the key is used
literally, byte-for-byte, against the message via XOR — there are no
rounds, no substitution boxes, no key schedule.

## 9. What is a One-Time Pad?

A One-Time Pad is a symmetric cipher where:

- The key is a sequence of random bytes **at least as long as the
  message**.
- Encryption XORs each plaintext byte with the corresponding key byte.
- The key is used for **exactly one** message, then discarded forever.

When all of its requirements (§16) are followed exactly, OTP is the only
known cipher proven to achieve **perfect secrecy** (§17) — a mathematical
guarantee no modern cipher (AES, ChaCha20, etc.) claims, because they
trade perfect secrecy for keys that are short, reusable, and practical.

## 10. Plaintext, key, and ciphertext

| Term        | Meaning                                                    |
|-------------|-------------------------------------------------------------|
| Plaintext (M)  | The original, readable message before encryption.       |
| Key (K)        | The secret byte sequence combined with the message.      |
| Ciphertext (C) | The output of encryption — what travels over the wire.   |

In this project these are always raw `uint8_t` byte sequences, never
null-terminated strings — see §12 for why that distinction matters.

## 11. XOR explained from the binary level

XOR (`^`, exclusive or) compares two bits and outputs `1` if they differ,
`0` if they are the same:

```text
 A | B | A XOR B
---|---|--------
 0 | 0 |    0
 0 | 1 |    1
 1 | 0 |    1
 1 | 1 |    0
```

Applied to a whole byte, XOR works independently on each of the 8 bit
positions. Two properties make XOR the engine of OTP:

```text
Self-inverse:   A XOR B XOR B = A        (XOR twice with the same value undoes it)
Identity:        A XOR 0 = A
Commutative:     A XOR B = B XOR A
Associative:     (A XOR B) XOR C = A XOR (B XOR C)
```

The self-inverse property is why `otp_xor()` (`src/c/otp.c`) is used for
*both* encryption and decryption (§15), and the associative/commutative
properties are what let us algebraically cancel the key in §22.

## 12. ASCII vs. hexadecimal vs. binary

These are three different **representations** of the same underlying
byte — never confuse them:

```text
Binary:        00110001
Hexadecimal:   0x31          (two hex digits per byte; base 16)
Decimal:        49
ASCII meaning:  the character '1'
```

- **Binary** is what the hardware actually stores and what XOR actually
  operates on.
- **Hexadecimal** is a compact, human-typable way to write bytes (what
  `--key-hex` and `--c1`/`--c2` etc. accept on the command line, decoded
  by `hex_decode()` in `src/c/hex.c`).
- **ASCII** is a *convention* for interpreting certain byte values as
  printable characters. Not every byte has a meaningful ASCII
  interpretation (e.g. `0x08` does not spell the character `'8'` — see
  §24, this exact confusion is the whole point of that section).

This project's core `otp_xor()` function never assumes ASCII; it treats
every input as opaque bytes, which is why it also correctly encrypts and
decrypts binary data containing `0x00` (tested in
`tests/test_otp.c::test_binary_with_null_bytes`).

## 13. OTP encryption step by step

Given plaintext bytes `M[0..n)` and key bytes `K[0..n)` of equal length:

```text
for i in 0 .. n:
    C[i] = M[i] XOR K[i]
```

This is exactly the loop inside `otp_xor()` in `src/c/otp.c`. Concretely,
for the first byte of our running example (`'P'` = `0x50`) with key byte
`0x3a`:

```text
  M[0] = 0x50 = 01010000
  K[0] = 0x3a = 00111010
  -----------------------
  C[0] = 0x6a = 01101010
```

## 14. OTP decryption step by step

Decryption is the *identical* operation, run against the ciphertext
instead of the plaintext:

```text
for i in 0 .. n:
    M[i] = C[i] XOR K[i]
```

Continuing the example:

```text
  C[0] = 0x6a = 01101010
  K[0] = 0x3a = 00111010
  -----------------------
  M[0] = 0x50 = 01010000   = 'P'  ✓ recovered
```

## 15. Why the same XOR function performs encryption and decryption

Substitute the encryption equation into the decryption equation:

```text
Decrypt(Encrypt(M, K), K)
  = (M XOR K) XOR K
  = M XOR (K XOR K)        (associativity)
  = M XOR 0                (K XOR K = 0, XOR is self-inverse)
  = M
```

Because `C = M XOR K` and `M = C XOR K` are the *same formula* with the
roles of `M` and `C` swapped, one function — `otp_xor()` — correctly
implements both directions. This is proven in code by
`tests/test_otp.c::test_double_xor_identity`, which XORs data with a key
twice and asserts the result equals the original input, and by
`test_round_trip`, which encrypts then decrypts and checks round-trip
equality. The `otp_demo` CLI (`src/c/otp_demo.c`) exposes `encrypt` and
`decrypt` as separate subcommands purely for readability — internally
both call `otp_xor()` with no difference in logic.

## 16. The four OTP requirements

OTP's security proof (§17) depends on **all four** of these holding:

1. **Truly random key** — every key byte must come from a uniform,
   unpredictable source (a hardware RNG or CSPRNG seeded from a real
   entropy source), *not* `rand()`, *not* a PRNG seeded from
   `time(NULL)`, and not any algorithmically-generated sequence. A
   pattern-free-looking sequence is not the same as a cryptographically
   unpredictable one.
2. **Key at least as long as the message** — otherwise some message
   bytes are not protected by any key material at all (or the key must
   repeat, which reduces to a weaker stream cipher, not OTP).
3. **Secret key** — known only to the sender and legitimate receiver.
4. **Used exactly once** — a key must never encrypt a second message.
   Breaking this rule creates a "two-time pad" and is the entire subject
   of §20-§28 and Attack 1/2 in `src/cpp/attacks.cpp`.

> **This repository's C module deliberately accepts caller-supplied key
> bytes and never generates them.** It does not call `rand()` and makes
> no claim that any particular byte sequence is a valid OTP key — that
> property depends entirely on *how the bytes were generated*, which is
> outside what source code can verify. Treat every key in this README's
> examples as a **teaching fixture**, not a real secret.

## 17. Perfect secrecy and Shannon's definition

Claude Shannon (1949) defined **perfect secrecy**: a cipher has perfect
secrecy if the ciphertext reveals *no* information about the plaintext —
formally, the probability distribution of possible plaintexts given the
ciphertext is identical to the prior probability distribution of
plaintexts (before seeing any ciphertext at all):

```text
P(M = m | C = c) = P(M = m)     for every plaintext m and ciphertext c
```

OTP achieves this **only when all four requirements in §16 hold**,
because for any ciphertext `C` and *any* candidate plaintext `M'` of the
same length, there exists exactly one key `K' = C XOR M'` that would
produce `C` from `M'`. Since every key is equally likely a priori, every
plaintext of that length is an equally likely explanation for a given
ciphertext — the ciphertext is uninformative on its own. This is a much
stronger guarantee than modern ciphers offer: AES's security is
*computational* (secure because brute force is infeasible), while OTP's
is *information-theoretic* (secure even against an attacker with
unlimited computing power) — provided the key was truly random, as long
as the message, secret, and used once.

## 18. Confidentiality vs. integrity vs. authentication

| Property        | Question it answers                                  | Does this project's OTP primitive provide it? |
|------------------|--------------------------------------------------------|:---:|
| Confidentiality  | Can an eavesdropper read the message?                 | Yes, under §16's requirements |
| Integrity        | Can a tamperer change the message undetected?          | **No** — see §19, §29-30 |
| Authentication   | Can the receiver verify who really sent it?             | **No** — OTP has no sender identity concept |

These are three independent properties. A cipher can provide one without
the others, and OTP is the textbook example of strong confidentiality
with **zero** integrity or authentication.

## 19. Why OTP does not provide integrity

`otp_xor()` has no concept of "this ciphertext is malformed." Every
possible byte string of the correct length decrypts to *some* plaintext
— there is no checksum, tag, or structure that a tampered ciphertext
could fail to satisfy. This means an attacker who intercepts a ciphertext
in transit can modify it, and the receiver's `otp_xor()` call will
silently produce a *different, attacker-influenced* plaintext with no
error, no exception, and no indication that anything is wrong. This is
proven concretely in §29-30 with the bit-flipping attack.

## 20. What is a two-time pad?

A **two-time pad** is what you get the moment OTP's "used exactly once"
requirement (§16, item 4) is violated: the same key `K` encrypts two
different messages, `M1` and `M2`:

```text
C1 = M1 XOR K
C2 = M2 XOR K
```

The name is a deliberate misnomer — it is not a variant cipher, it is OTP
with a single broken assumption, and that one broken assumption is enough
to destroy the perfect-secrecy guarantee of §17 entirely.

## 21. Why key reuse is dangerous

The moment two ciphertexts share a key, an eavesdropper who has *both*
ciphertexts (not even the key!) can algebraically remove the key from
consideration, as proven in §22. The key stops acting as "noise" that
hides the message, because it is now common to both observations and can
be cancelled out. The attacker learns `M1 XOR M2`, which — depending on
what the attacker already suspects about the messages — can be enough to
fully recover both plaintexts (§26-28).

## 22. Derivation of `C1 XOR C2 = M1 XOR M2`

```text
C1 XOR C2
  = (M1 XOR K) XOR (M2 XOR K)              [substitute C1, C2]
  = M1 XOR K XOR M2 XOR K                   [XOR has no parentheses needed;
                                              associative & commutative]
  = M1 XOR M2 XOR (K XOR K)                  [regroup the two K terms]
  = M1 XOR M2 XOR 0                          [K XOR K = 0, any value XOR
                                              itself is zero]
  = M1 XOR M2
```

This is implemented by `otp_attacks::xor_ciphertexts()` in
`src/cpp/attacks.cpp`, which XORs the two ciphertext byte vectors
directly — it never touches a key, because the whole point is that the
attacker does not have one.

## 23. Complete PAY:100 / PAY:900 worked example

This is the example used throughout this README and the test suite
(`tests/test_otp.c::test_xor_known_vector`,
`tests/test_attacks.cpp::test_two_time_pad_known_vector` and
`::test_known_plaintext_recovery`).

Alice sends two messages, both encrypted with the **same** (reused) key:

```text
M1 = "PAY:100"   M2 = "PAY:900"   K = 3a71c40955a218
```

**Step 1 — plaintexts as bytes:**

```text
         P   A   Y   :   1   0   0
M1  =   50  41  59  3a  31  30  30
M2  =   50  41  59  3a  39  30  30
```

Only one character differs between the two messages — `'1'` (`0x31`)
in M1 vs. `'9'` (`0x39`) in M2, both at byte index 4.

**Step 2 — encrypt both with the same key** (`C = M XOR K`, §13):

```text
K   =   3a  71  c4  09  55  a2  18

C1 = M1 XOR K:
  50^3a=6a  41^71=30  59^c4=9d  3a^09=33  31^55=64  30^a2=92  30^18=28
  C1  =   6a  30  9d  33  64  92  28

C2 = M2 XOR K:
  50^3a=6a  41^71=30  59^c4=9d  3a^09=33  39^55=6c  30^a2=92  30^18=28
  C2  =   6a  30  9d  33  6c  92  28
```

Notice C1 and C2 are identical in every byte except index 4 (`0x64` vs.
`0x6c`) — exactly the one index where the plaintexts differed. This is
not a coincidence; it falls directly out of §22: wherever `M1[i] ==
M2[i]`, `C1[i]` must equal `C2[i]` too, because the same key byte is
applied to the same plaintext byte.

**Step 3 — attacker intercepts C1 and C2, computes `C1 XOR C2`:**

```text
    6a 30 9d 33 64 92 28
  ^ 6a 30 9d 33 6c 92 28
  ---------------------
    00 00 00 00 08 00 00
```

Reproduce this yourself:

```bash
./build/otp_attack xor --c1 6a309d33649228 --c2 6a309d336c9228
# -> 00000000080000
```

Six of the seven bytes XOR to `0x00` because the key cancelled out *and*
the corresponding plaintext bytes were identical (`X XOR X = 0`). Byte 4
is `0x08` — the one place the plaintexts actually differed. §24 explains
exactly what `0x08` does and does not tell the attacker.

## 24. Explaining `0x08` in extreme detail

This is the single most important, most commonly misunderstood byte in
this whole project. Read this section slowly.

```text
ASCII '1' = 0x31 = 00110001
ASCII '9' = 0x39 = 00111001

  00110001
^ 00111001
----------
  00001000  =  0x08
```

Now, the critical warning:

> **`0x08` does NOT mean the original character was `'8'`.**

Why would anyone think that? Because `'8'` is ASCII `0x38`, and `0x08`
*looks* numerically close to `0x38` if you're skimming hex digits
carelessly (`08` vs `38`) — but closeness in hex notation has **no
cryptographic or ASCII meaning whatsoever**. `0x08` is not a printable
ASCII character at all (it's the control code "backspace"). It is purely
**the XOR result of two unrelated original bytes**, and by itself proves
nothing about either one:

```text
0x08  =  the hexadecimal value of the XOR of byte_A and byte_B
'8'   =  ASCII character EIGHT, which is the distinct byte value 0x38
'1'   =  ASCII character ONE,   which is the distinct byte value 0x31
'9'   =  ASCII character NINE,  which is the distinct byte value 0x39
```

In isolation, `0x08` is consistent with *infinitely many* byte pairs that
XOR to it — `('1','9')`, `('0','8')`, `('A', 'I')`, two arbitrary binary
bytes, anything where `byte_A XOR byte_B == 0x08`. Knowing `M1 XOR M2 =
0x08` at this position tells you the two original bytes **differ by
exactly this XOR pattern** — nothing more — *until* you bring in outside
knowledge (such as "I already know M1 was `'1'` because I know the
message format") to pin down what M2 must be. That outside knowledge is
precisely what the known-plaintext attack in §26 supplies.

## 25. What the attacker knows and does not know after XORing two ciphertexts

After computing `C1 XOR C2 = M1 XOR M2` (§22-23), the attacker's position
is exactly this:

**Knows:**
- The two ciphertexts were encrypted with the same key (an assumption,
  usually inferred from context — e.g. both messages came from the same
  sender in the same session).
- The bytewise XOR of the two original plaintexts.
- Every byte position where the two plaintexts were **identical**
  (those positions XOR to `0x00`).

**Does NOT know:**
- The key `K`, in whole or in part.
- Either plaintext `M1` or `M2` individually.
- Which of the two messages, if either, matches any guess the attacker
  might make — `M1 XOR M2` is symmetric in `M1` and `M2`; nothing in the
  XOR result distinguishes "this changed from M1 to M2" from "this
  changed from M2 to M1."

Recovering an actual plaintext from this point requires *additional*
information: either a known plaintext (§26) or an educated guess, i.e. a
crib (§28).

## 26. Known-plaintext attack

**Attacker's initial knowledge:** ciphertext `C1`, its true plaintext
`M1` (perhaps guessed, perhaps leaked, perhaps a known file header), and
a second ciphertext `C2` believed to share the same key at the same
offset.
**Attacker's capability:** byte-wise XOR.
**Attacker's objective:** recover the key, then decrypt `C2`.
**Mathematical foundation:**

```text
K  = C1 XOR M1
M2 = C2 XOR K
```

**Step-by-step execution**, using the PAY example:

```text
C1 = 6a 30 9d 33 64 92 28
M1 = 50 41 59 3a 31 30 30
-------------------------
K  = 3a 71 c4 09 55 a2 18     (= C1 XOR M1, byte by byte)

C2 = 6a 30 9d 33 6c 92 28
K  = 3a 71 c4 09 55 a2 18
-------------------------
M2 = 50 41 59 3a 39 30 30     (= C2 XOR K)  ->  "PAY:900"
```

Reproduce this yourself:

```bash
./build/otp_attack known-plaintext \
  --c1 6a309d33649228 --p1 5041593a313030 --c2 6a309d336c9228
# Recovered key:               3a71c40955a218
# Recovered second plaintext:  5041593a393030  ("PAY:900")
```

**What is recovered:** the full 7-byte key (because 7 bytes of known
plaintext were supplied), and the full second plaintext.
**What is NOT recovered:** any key byte beyond the length of the known
plaintext — `otp_attacks::known_plaintext_attack()`
(`src/cpp/attacks.cpp`) only ever produces
`min(len(C1), len(M1))` key bytes, by construction. Supply fewer known
plaintext bytes and you recover proportionally fewer key bytes and
fewer bytes of `M2` — see
`tests/test_attacks.cpp::test_known_plaintext_partial_recovery` for a
worked case with only 3 known plaintext bytes.
**Security impact:** total compromise of every message that reused this
key at this offset.
**Mitigations:** never reuse a key (§16); if a stream cipher is needed
with reusable keys, use an authenticated stream construction (§33-34)
derived from a nonce, never raw repeated XOR.

## 27. Recovering reused key bytes

This is a special emphasis on the middle step of §26, because it is the
step people most often describe incorrectly. `K = C1 XOR M1` recovers key
bytes **only at positions where `M1` is actually known** — it is not an
approximation or a guess, it is an exact algebraic recovery (XOR is
invertible), but it is *strictly bounded* by how much known plaintext you
have. A common and important mistake to avoid: **do not** conflate
"I computed `C1 XOR C2`" (§22, which needs no known plaintext and yields
`M1 XOR M2`) with "I computed `C1 XOR M1`" (this section, which needs
known plaintext and yields the actual key `K`). They use the same
operator but answer completely different questions — review §25 if this
distinction isn't crisp yet.

## 28. Crib dragging

**Attacker's initial knowledge:** `xor_result = M1 XOR M2` (from §22),
and a *suspected* fragment of text ("crib") the attacker believes appears
in one of the two original messages at some offset — but, unlike §26,
*no confirmed* known plaintext.
**Attacker's capability:** XOR the crib against a slice of `xor_result`.
**Attacker's objective:** generate a *candidate* fragment of the other
message and judge, by inspection, whether it looks like real content.
**Mathematical foundation:**

```text
candidate = xor_result[offset .. offset + len(crib)) XOR crib
```

If the crib is right, the candidate is a true fragment of the other
plaintext:

```text
xor_result XOR crib = (M1 XOR M2) XOR M1 = M2      (when crib == M1 here)
```

If the crib is wrong, the candidate is meaningless noise that typically
does not resemble readable text — crib dragging is an iterative,
judgment-driven technique, trying different cribs and offsets, not an
automatic decryption button.

```bash
./build/otp_attack crib --xor 00000000080000 --crib 5041593a --offset 0
# -> 5041593a
# Note: this is a CANDIDATE fragment ... judge whether it makes sense ...
```

Here the crib `"PAY:"` (hex `5041593a`) was dragged at offset 0 against
`xor_result`, and the candidate that comes out is `5041593a` = `"PAY:"`
again — consistent with both messages starting with `"PAY:"`, which we
already know is true in this constructed example. In a real unknown
scenario, the attacker would not already know the answer; they would try
plausible cribs (`"PAY:"`, `"From:"`, `"{\"amo"`, etc.) at different
offsets and keep only the candidates that decode to sensible text.
`otp_attacks::apply_crib()` (`src/cpp/attacks.cpp`) performs **only the
arithmetic** — it throws `std::out_of_range` if the crib does not fit at
the requested offset, but it has no way to judge whether a candidate
"looks right"; that judgment is explicitly left to the human or an
external scoring function, consistent with how real crib dragging works.

## 29. Ciphertext malleability

**Malleability** means an attacker can transform a ciphertext into a
*different, related* ciphertext whose decryption is a *predictable*
function of the original plaintext and the attacker's chosen change —
all without knowing the key or the plaintext. XOR ciphers (including OTP)
are maximally malleable: flipping any ciphertext bit flips the
corresponding plaintext bit, with mathematical certainty, every time.

This is a **different vulnerability from key reuse** (§20-28). Key reuse
is a confidentiality failure that requires two ciphertexts under the same
key. Malleability is an integrity failure that requires only **one**
ciphertext and works even under perfect, single-use OTP keys. Do not
conflate the two attacks — they have different preconditions, different
attacker capabilities, and different fixes.

## 30. Bit-flipping demonstration

**Attacker's initial knowledge:** a ciphertext `C` in transit. Nothing
about the key or plaintext is required.
**Attacker's capability:** modify bytes of `C` before it reaches the
receiver.
**Attacker's objective:** force a *chosen* change in the receiver's
decrypted plaintext.
**Mathematical foundation:**

```text
C' = C XOR DELTA                      (attacker's tampered ciphertext)
M' = C' XOR K                         (receiver's decryption of C')
   = (C XOR DELTA) XOR K
   = (C XOR K) XOR DELTA               (reassociate)
   = M XOR DELTA                       (because C XOR K = M)
```

So the receiver's *wrong* plaintext `M'` differs from the real plaintext
`M` by exactly `DELTA` — a value the attacker chose, without ever
learning `M` or `K`.

```bash
./build/otp_attack bitflip \
  --ciphertext 6a309d33649228 --key 3a71c40955a218 --delta 18
# Modified ciphertext (C'):               72309d33649228
# Resulting plaintext (M') after decrypt: 4841593a313030   ("HAY:100")
```

Here `delta = 0x18` is XORed only into the first ciphertext byte. The
receiver, trusting the ciphertext, decrypts it and gets `"HAY:100"`
instead of `"PAY:100"` — the attacker turned `'P'` into `'H'`
(`0x50 XOR 0x18 = 0x48 = 'H'`) by picking `DELTA[0] = 0x18`, **without
ever knowing the key was `3a71c40955a218`** (the `--key` flag here exists
only so the lab can show you the receiver's side; see the note printed by
the CLI and the doc comment on `bit_flip()` in `src/cpp/attacks.hpp`).

**What is recovered:** nothing about the plaintext or key — this is not
a confidentiality attack.
**What is achieved instead:** a chosen, predictable corruption of the
receiver's plaintext.
**Security impact:** an attacker who knows (or guesses) the *position* of
sensitive content — e.g. "byte 10 is probably a dollar amount's leading
digit" — can flip it to a different, chosen value, entirely undetected,
because OTP has no way to signal "this was tampered with" (§19).
**Mitigations:** always pair encryption with an integrity/authentication
mechanism — see §33-34.

## 31. Limitations and attack assumptions

Every attack in `src/cpp/attacks.cpp` depends on explicit assumptions
that this lab makes visible rather than hiding:

- **§22/§26 key-reuse attacks** assume the two ciphertexts were produced
  with the *exact same key bytes, at the exact same starting offset*. If
  a nonce, counter, or different offset were involved, the simple XOR
  cancellation in §22 would not occur.
- **§26 known-plaintext attack** recovers key material only for the
  length of plaintext actually known — see §27's warning against
  over-claiming.
- **§28 crib dragging** produces *candidates*, never certainties; a wrong
  crib produces a wrong candidate with no warning that it is wrong.
- **§29-30 bit-flipping** assumes the attacker can intercept and modify
  ciphertext in transit (an "on-path" or "active" attacker) — a passive
  eavesdropper who can only read traffic cannot run this attack.
- This entire repository is an **offline, synthetic laboratory**: every
  example message, key, and ciphertext is supplied locally by you, the
  reader. Nothing here performs network interception or touches any
  system you do not own — see §35 and the project's scope notice.

## 32. Real-world cryptographic implementation mistakes

Key reuse and malleability are not hypothetical — they have broken real
systems:

- **WEP (Wi-Fi, 802.11)** reused short RC4 keystreams across packets via
  a small IV space, enabling key-reuse-style attacks that fully broke
  WEP's confidentiality.
- **Microsoft Office / older PDF encryption schemes** and various custom
  "encrypted" file formats have shipped with a single hardcoded or
  reused XOR/RC4 key across all files, allowing exactly the two-time-pad
  attack in §22 against any two files encrypted with the tool.
- **Stream cipher nonce reuse** (e.g. reusing a ChaCha20 or AES-CTR nonce
  with the same key) reduces those modern ciphers to the same two-time
  pad vulnerability described here — the underlying math in §22 is
  identical regardless of how sophisticated the cipher is, because any
  stream cipher is "OTP with a pseudorandom, nonce-derived pad" and
  inherits OTP's key-reuse fragility exactly.
- **Padding-oracle and bit-flipping attacks** against CBC-mode encryption
  without a MAC (e.g. early SSL/TLS implementations, some JWT libraries
  before "alg": "none" and unauthenticated encryption were disallowed)
  are direct descendants of the malleability principle in §29-30.

## 33. Why modern applications use authenticated encryption

Every attack in this repository becomes **impossible** if encryption is
paired with a cryptographic **integrity tag** that the receiver verifies
*before* trusting any decrypted output. **Authenticated Encryption with
Associated Data (AEAD)** schemes bundle confidentiality and integrity
into one primitive:

- Bit-flipping (§29-30) fails: any modification to the ciphertext causes
  tag verification to fail, and the receiver discards the message
  instead of decrypting attacker-controlled garbage.
- Key/nonce reuse is still dangerous in AEAD (the math in §22 still
  applies to the underlying keystream!) — which is precisely why AEAD
  schemes are built around **unique nonces per message** and why nonce
  reuse remains a documented, catastrophic misuse case even for AES-GCM.

## 34. AES-GCM and ChaCha20-Poly1305 at a conceptual level

Both are AEAD ciphers in widespread real-world use (TLS 1.3, SSH, Signal,
WireGuard):

- **AES-GCM**: AES in **counter mode** generates a pseudorandom keystream
  (conceptually: a cryptographically strong, nonce-derived OTP-like pad)
  that is XORed with the plaintext — structurally similar to this
  project's `otp_xor()`! — and then a **GHASH**-based authentication tag
  is computed over the ciphertext and associated data. The receiver
  recomputes the tag and rejects the message if it does not match,
  closing exactly the gap described in §19.
- **ChaCha20-Poly1305**: ChaCha20 is a stream cipher generating a
  keystream XORed with the plaintext (again, structurally an OTP-style
  XOR step driven by a strong pseudorandom pad instead of a true random
  one), and **Poly1305** computes a fast, secure authentication tag.

In both cases, the "XOR with a pad" idea you implemented in `otp_xor()`
is still at the heart of the cipher — what makes these schemes
*practical* and *secure* in a way raw OTP is not, is (a) the pad is
derived deterministically from a short key and a per-message nonce
instead of requiring a truly random pad as long as the message, and
(b) an authentication tag closes the integrity hole demonstrated in
§29-30. Neither achieves OTP's information-theoretic perfect secrecy
(§17) — their security is computational — but that trade is what makes
them usable for real traffic volumes.

## 35. Security limitations of this educational project

- `otp_xor()` performs the OTP *mathematical operation* only; it has no
  opinion on where key bytes came from. Supplying `rand()`-derived,
  short, reused, or otherwise non-ideal key bytes will not raise an
  error — it is not possible for library code to verify randomness, and
  this project does not pretend otherwise (§16).
- No key generation, key exchange, key storage, or secure erasure is
  implemented. A real OTP system needs all of these and they are
  entirely out of scope here.
- The attack laboratory operates only on byte buffers you provide
  locally; it performs no network I/O, no interception, and targets no
  external system (§12 of the original project brief; also see the
  project's scope statement below).
- This code has not been audited and must never be used to protect real
  secrets. Use AEAD ciphers (§33-34) from a vetted, maintained
  cryptography library for anything real.

**Scope note:** This is an offline cryptography education laboratory.
All demonstrations use locally supplied synthetic messages and
ciphertexts that you provide on the command line or in test code. It
does not implement network interception, unauthorized access, or attacks
against third-party systems, and should not be adapted to do so.

## 36. Further reading and research exercises

Further reading:

- Claude Shannon, *Communication Theory of Secrecy Systems* (1949) — the
  origin of perfect secrecy (§17).
- NIST SP 800-38D — the AES-GCM specification.
- RFC 8439 — ChaCha20 and Poly1305 for IETF protocols.
- Any introductory cryptography course material covering "stream cipher
  nonce reuse" — the same vulnerability as §20-22, in modern dress.

Suggested exercises, roughly in increasing difficulty:

1. Modify `examples/` to encrypt three messages under one key instead of
   two, and perform pairwise `xor_ciphertexts()` calls — what extra
   structure emerges from three-way reuse that two-way reuse doesn't show?
2. Extend `otp_attacks::apply_crib()` with a helper that scores a
   candidate fragment by what fraction of its bytes are printable ASCII,
   and use it to automatically scan many offsets for a given crib.
3. Implement a toy AEAD construction: XOR encryption via `otp_xor()`
   followed by an HMAC-SHA256 tag (using an external crypto library of
   your choice, violating this project's "no dependencies" rule on
   purpose for the exercise) and show that your bit-flipping attack from
   §30 now fails verification.
4. Research and write up, in your own words, exactly how WEP's IV reuse
   (§32) maps onto the `C1 XOR C2 = M1 XOR M2` derivation in §22.

---

## Appendix: CLI reference

### `otp_demo` (Part A)

```text
otp_demo encrypt --key-hex <hex> --input-hex <hex>
otp_demo decrypt --key-hex <hex> --input-hex <hex>
```

`encrypt` and `decrypt` call the identical `otp_xor()` function (§15).
Exit code `0` on success; nonzero with a message on stderr for length
mismatches, invalid hex, or missing arguments.

### `otp_attack` (Part B)

```text
otp_attack xor             --c1 <hex> --c2 <hex>
otp_attack known-plaintext --c1 <hex> --p1 <hex> --c2 <hex>
otp_attack crib            --xor <hex> --crib <hex> --offset <n>
otp_attack bitflip         --ciphertext <hex> --key <hex> --delta <hex>
```

See `examples/README.md` for a full copy-pasteable walkthrough of every
command with expected output.
