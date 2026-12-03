/*
 * otp.h — Public API for the One-Time Pad (OTP) XOR primitive.
 *
 * This header intentionally exposes a single operation, otp_xor(), because
 * XOR-based OTP encryption and decryption are the SAME mathematical
 * operation:
 *
 *     Ciphertext = Plaintext XOR Key
 *     Plaintext  = Ciphertext XOR Key
 *
 * XOR is its own inverse (A XOR B XOR B = A), so there is no separate
 * "decrypt" code path to get wrong. See README.md section 15 for the proof.
 *
 * This module operates purely on raw bytes (uint8_t), never on
 * null-terminated C strings, so it handles arbitrary binary data —
 * including embedded 0x00 bytes — correctly.
 *
 * IMPORTANT CRYPTOGRAPHIC NOTE
 * -----------------------------
 * This function performs the OTP *mathematical operation*. It does NOT
 * generate cryptographic key material and does NOT enforce the four
 * strict requirements of a true one-time pad:
 *
 *   1. The key must be generated from a uniformly random, independent
 *      source (not rand(), not a PRNG seeded from time()).
 *   2. The key must be at least as long as the message.
 *   3. The key must be kept secret.
 *   4. The key must never be reused for another message.
 *
 * Violating any of these destroys the security guarantees of OTP. This
 * library will happily XOR a short, reused, or predictable key — it is
 * your responsibility (and the attack lab's job, in src/cpp/) to
 * understand what goes wrong when you do. See README.md sections 16-17.
 */

#ifndef OTP_OTP_H
#define OTP_OTP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes returned by otp_xor(). */
typedef enum {
    OTP_OK = 0,                 /* Operation completed successfully.      */
    OTP_ERR_NULL_POINTER,       /* A required pointer was NULL.           */
    OTP_ERR_LENGTH_MISMATCH     /* input_len != key_len.                  */
} otp_status;

/*
 * otp_xor — encrypt or decrypt a buffer against a key of equal length.
 *
 * Because XOR is its own inverse, this single function implements both
 * encryption and decryption:
 *
 *   encrypt: output = otp_xor(plaintext,  key) = plaintext  XOR key
 *   decrypt: output = otp_xor(ciphertext, key) = ciphertext XOR key
 *
 * Parameters:
 *   input      Pointer to the input bytes (plaintext or ciphertext).
 *              May be NULL only if input_len == 0.
 *   input_len  Number of bytes in `input` (and required length of `key`).
 *   key        Pointer to the key bytes. May be NULL only if key_len == 0.
 *   key_len    Number of bytes in `key`. Must equal input_len, or
 *              OTP_ERR_LENGTH_MISMATCH is returned.
 *   output     Pointer to a caller-allocated buffer of at least input_len
 *              bytes that receives the result. May be NULL only if
 *              input_len == 0.
 *
 * Returns:
 *   OTP_OK                     on success.
 *   OTP_ERR_LENGTH_MISMATCH    if input_len != key_len. Checked BEFORE any
 *                              pointer is dereferenced, so mismatched
 *                              lengths never cause an out-of-bounds read
 *                              even if the buffers are too short.
 *   OTP_ERR_NULL_POINTER       if input_len (== key_len) is nonzero and
 *                              any of input, key, or output is NULL.
 *
 * Buffer overlap:
 *   In-place operation is explicitly supported: `output` may be exactly
 *   equal to `input` (same pointer). This is safe because byte i of the
 *   output only ever depends on byte i of the input and byte i of the key.
 *
 *   Partial overlap between `input`/`key`/`output` at DIFFERENT base
 *   addresses (e.g. output starting 1 byte into input) is NOT supported
 *   and yields unspecified results — the same caveat that applies to
 *   memcpy-like functions in the C standard library.
 *
 * Zero length:
 *   If input_len == 0 (which forces key_len == 0 to avoid a mismatch),
 *   the function returns OTP_OK immediately without touching any pointer,
 *   so passing NULL for all three buffers is valid and well-defined.
 */
otp_status otp_xor(const uint8_t *input, size_t input_len,
                    const uint8_t *key, size_t key_len,
                    uint8_t *output);

/* Returns a human-readable, static, non-NULL description of a status code. */
const char *otp_status_string(otp_status status);

#ifdef __cplusplus
}
#endif

#endif /* OTP_OTP_H */
