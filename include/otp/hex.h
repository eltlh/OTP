/*
 * hex.h — Minimal, dependency-free hexadecimal encode/decode helpers.
 *
 * Used by both the C CLI (otp_demo) and the C++ CLI (otp_attack) to move
 * between the hex strings a human types on a command line and the raw
 * uint8_t buffers the OTP and attack primitives operate on. Kept in the
 * shared C header so neither module duplicates this logic.
 */

#ifndef OTP_HEX_H
#define OTP_HEX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    HEX_OK = 0,
    HEX_ERR_NULL_POINTER,      /* NULL hex/out pointer for a nonzero length. */
    HEX_ERR_ODD_LENGTH,        /* Hex string length is not a multiple of 2.  */
    HEX_ERR_INVALID_CHAR,      /* A character outside 0-9a-fA-F was found.   */
    HEX_ERR_BUFFER_TOO_SMALL   /* Caller-supplied buffer cannot hold result. */
} hex_status;

/* Number of bytes decoding a hex string of `hex_len` characters produces. */
size_t hex_decoded_length(size_t hex_len);

/*
 * Decode `hex_len` hex characters at `hex` into bytes written to `out_buf`.
 * `out_buf_capacity` must be >= hex_decoded_length(hex_len).
 * On success, *out_len receives the number of bytes written (may be NULL
 * if the caller does not need it).
 *
 * `hex` need not be null-terminated; exactly `hex_len` characters are read.
 */
hex_status hex_decode(const char *hex, size_t hex_len,
                       uint8_t *out_buf, size_t out_buf_capacity,
                       size_t *out_len);

/*
 * Encode `len` bytes at `bytes` into a lowercase, null-terminated hex
 * string written to `out_buf`. `out_buf_capacity` must be >= (len * 2) + 1.
 */
hex_status hex_encode(const uint8_t *bytes, size_t len,
                       char *out_buf, size_t out_buf_capacity);

#ifdef __cplusplus
}
#endif

#endif /* OTP_HEX_H */
