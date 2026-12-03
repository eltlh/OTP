# Examples: end-to-end walkthrough

All commands below assume you have already built the project:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
cd build
```

Every command and its expected output here is also verified
automatically as a CTest integration test — see `../tests/CMakeLists.txt`
— so this file can never silently drift from what the compiled binaries
actually do.

## 1. Basic OTP encrypt / decrypt (Part A)

```bash
./otp_demo encrypt --key-hex 3a71c40955a218 --input-hex 5041593a313030
# 6a309d33649228

./otp_demo decrypt --key-hex 3a71c40955a218 --input-hex 6a309d33649228
# 5041593a313030
```

`5041593a313030` decodes as ASCII `"PAY:100"`. Decrypting the ciphertext
with the same key recovers the exact original hex.

Try an in-place round trip to confirm encryption and decryption are
truly inverses:

```bash
KEY=3a71c40955a218
PLAIN=5041593a313030
CIPHER=$(./otp_demo encrypt --key-hex $KEY --input-hex $PLAIN)
echo "cipher: $CIPHER"
./otp_demo decrypt --key-hex $KEY --input-hex $CIPHER
# 5041593a313030   <- back to the original plaintext
```

### Error handling

```bash
# Key shorter than input -> rejected, not silently truncated:
./otp_demo encrypt --key-hex 3a71 --input-hex 5041593a313030
# Error: input and key lengths differ

# Invalid hex characters:
./otp_demo encrypt --key-hex zzzz --input-hex 5041
# Error: invalid --key-hex value (must be an even-length hex string of 0-9a-fA-F)
```

## 2. The two-time pad attack (Part B, Attack 1)

Reusing the key above for a second message, `"PAY:900"`, produces a
second ciphertext:

```bash
./otp_demo encrypt --key-hex 3a71c40955a218 --input-hex 5041593a393030
# 6a309d336c9228
```

An attacker who captures both ciphertexts (but not the key) computes:

```bash
./otp_attack xor --c1 6a309d33649228 --c2 6a309d336c9228
# 00000000080000
```

This is `M1 XOR M2`, not the key and not either plaintext — see
`README.md` §22-25 for exactly what this does and does not reveal.

### Mismatched ciphertext lengths

```bash
./otp_attack xor --c1 6a309d33649228 --c2 6a309d33
# 00000000
# Warning: ciphertexts have different lengths (7 vs 4 bytes). Only the
# first 4 overlapping byte(s) could be analyzed; the remaining bytes of
# the longer ciphertext cannot be compared against the other ciphertext
# and are omitted from the result.
```

## 3. Known-plaintext key recovery (Part B, Attack 2)

If the attacker also happens to know `M1 = "PAY:100"`, they can recover
the actual key and then decrypt `C2` completely:

```bash
./otp_attack known-plaintext \
  --c1 6a309d33649228 --p1 5041593a313030 --c2 6a309d336c9228
# Recovered key:
# 3a71c40955a218
#
# Recovered second plaintext:
# 5041593a393030
```

`5041593a393030` decodes as `"PAY:900"` — fully recovered.

### Partial known plaintext

Supplying fewer known-plaintext bytes recovers proportionally fewer key
bytes and proportionally less of the second message — the tool never
guesses beyond what you gave it:

```bash
./otp_attack known-plaintext \
  --c1 6a309d33649228 --p1 504159 --c2 6a309d336c9228
# Recovered key:
# 3a71c4
#
# Recovered second plaintext:
# 504159              <- only 3 bytes recovered, matching the 3 known
#                         plaintext bytes supplied; nothing beyond that
#                         is guessed
# Warning: only 3 of 7 key byte(s) were recovered; the remaining key
# bytes are unknown and were NOT guessed.
```

## 4. Crib dragging (Part B, Attack 3)

Starting only from the XOR result (as if the attacker did not yet have
confirmed known plaintext), guess that the fragment `"PAY:"` appears at
offset 0 in one of the two messages:

```bash
./otp_attack crib --xor 00000000080000 --crib 5041593a --offset 0
# 5041593a
# Note: this is a CANDIDATE fragment for the OTHER plaintext, not a
# proven recovery. ...
```

The candidate decodes to `"PAY:"` again — consistent with both messages
sharing that prefix. Try an offset that does not fit to see the explicit
bounds check:

```bash
./otp_attack crib --xor 00000000080000 --crib 5041593a --offset 10
# Error: crib does not fit within xor_result at the given offset
```

## 5. Bit-flipping / malleability (Part B, Attack 4)

No key-reuse is needed for this one — a single ciphertext in transit is
enough. `--key` is supplied here only so the lab can print what the
receiver actually decrypts; a real attacker never needs to see it.

```bash
./otp_attack bitflip \
  --ciphertext 6a309d33649228 --key 3a71c40955a218 --delta 18
# Modified ciphertext (C'):
# 72309d33649228
#
# Resulting plaintext (M') after the receiver decrypts:
# 4841593a313030
```

`4841593a313030` decodes as `"HAY:100"` — the attacker turned `'P'` into
`'H'` by choosing `delta[0] = 0x18`, without ever learning the key or the
original plaintext. See `README.md` §29-30 for the full derivation.
