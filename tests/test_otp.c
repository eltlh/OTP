#include "otp/otp.h"
#include "otp/hex.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "FAIL: %s (%s:%d)\n", (msg), __FILE__, __LINE__); \
            failures++; \
        } \
    } while (0)

/* Regression test for the mandatory PAY:100 worked example from README.md. */
static void test_xor_known_vector(void)
{
    uint8_t plaintext[] = {0x50, 0x41, 0x59, 0x3a, 0x31, 0x30, 0x30};
    uint8_t key[]        = {0x3a, 0x71, 0xc4, 0x09, 0x55, 0xa2, 0x18};
    uint8_t expected[]   = {0x6a, 0x30, 0x9d, 0x33, 0x64, 0x92, 0x28};
    uint8_t output[7];

    otp_status status = otp_xor(plaintext, 7, key, 7, output);
    CHECK(status == OTP_OK, "encrypt should succeed");
    CHECK(memcmp(output, expected, 7) == 0,
          "PAY:100 encrypted bytes must match the known vector");
}

static void test_round_trip(void)
{
    uint8_t plaintext[] = "Hello, OTP!";
    size_t len = sizeof(plaintext) - 1;
    uint8_t key[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
    uint8_t ciphertext[sizeof(plaintext) - 1];
    uint8_t decrypted[sizeof(plaintext) - 1];

    CHECK(otp_xor(plaintext, len, key, len, ciphertext) == OTP_OK,
          "round-trip encrypt must succeed");
    CHECK(otp_xor(ciphertext, len, key, len, decrypted) == OTP_OK,
          "round-trip decrypt must succeed");
    CHECK(memcmp(decrypted, plaintext, len) == 0,
          "decrypted output must equal the original plaintext");
}

static void test_binary_with_null_bytes(void)
{
    uint8_t plaintext[] = {0x00, 0xFF, 0x00, 0x42, 0x00};
    uint8_t key[]       = {0xAA, 0x55, 0xAA, 0x55, 0xAA};
    uint8_t ciphertext[5];
    uint8_t decrypted[5];

    CHECK(otp_xor(plaintext, 5, key, 5, ciphertext) == OTP_OK,
          "encrypting data containing 0x00 bytes must succeed");
    CHECK(otp_xor(ciphertext, 5, key, 5, decrypted) == OTP_OK,
          "decrypting data containing 0x00 bytes must succeed");
    CHECK(memcmp(decrypted, plaintext, 5) == 0,
          "null bytes must round-trip correctly");
}

static void test_empty_input(void)
{
    otp_status status = otp_xor(NULL, 0, NULL, 0, NULL);
    CHECK(status == OTP_OK,
          "a zero-length operation must succeed even with NULL pointers");
}

static void test_length_mismatch(void)
{
    uint8_t a[3] = {1, 2, 3};
    uint8_t b[4] = {1, 2, 3, 4};
    uint8_t out[4];
    otp_status status = otp_xor(a, 3, b, 4, out);
    CHECK(status == OTP_ERR_LENGTH_MISMATCH,
          "mismatched input/key lengths must be rejected");
}

static void test_null_pointer_with_nonzero_length(void)
{
    uint8_t key[3] = {1, 2, 3};
    uint8_t out[3];
    otp_status status = otp_xor(NULL, 3, key, 3, out);
    CHECK(status == OTP_ERR_NULL_POINTER,
          "a NULL input pointer with nonzero length must be rejected");
}

static void test_in_place_operation(void)
{
    uint8_t buffer[] = {0x11, 0x22, 0x33, 0x44};
    uint8_t key[]    = {0xAA, 0xBB, 0xCC, 0xDD};
    uint8_t original[4];
    memcpy(original, buffer, 4);

    CHECK(otp_xor(buffer, 4, key, 4, buffer) == OTP_OK,
          "in-place XOR (output == input) must succeed");

    uint8_t expected[4];
    otp_xor(original, 4, key, 4, expected);
    CHECK(memcmp(buffer, expected, 4) == 0,
          "in-place result must match the out-of-place result");
}

static void test_double_xor_identity(void)
{
    uint8_t data[] = {0xDE, 0xAD, 0xBE, 0xEF};
    uint8_t key[]  = {0x01, 0x02, 0x03, 0x04};
    uint8_t once[4];
    uint8_t twice[4];

    otp_xor(data, 4, key, 4, once);
    otp_xor(once, 4, key, 4, twice);
    CHECK(memcmp(twice, data, 4) == 0,
          "XOR applied twice with the same key must return the original data");
}

static void test_hex_round_trip(void)
{
    const char *hex = "3a71c40955a218";
    size_t hex_len = strlen(hex);
    size_t needed = hex_decoded_length(hex_len);
    uint8_t bytes[16];
    size_t decoded_len = 0;

    CHECK(hex_decode(hex, hex_len, bytes, sizeof(bytes), &decoded_len) == HEX_OK,
          "hex_decode should succeed on a valid hex string");
    CHECK(decoded_len == needed, "decoded length should match expectation");

    char reencoded[32];
    CHECK(hex_encode(bytes, decoded_len, reencoded, sizeof(reencoded)) == HEX_OK,
          "hex_encode should succeed");
    CHECK(strcmp(reencoded, hex) == 0,
          "re-encoded hex should match the original input");
}

static void test_hex_invalid_input(void)
{
    uint8_t bytes[8];
    size_t decoded_len = 0;

    CHECK(hex_decode("abc", 3, bytes, sizeof(bytes), &decoded_len) == HEX_ERR_ODD_LENGTH,
          "odd-length hex input must be rejected");
    CHECK(hex_decode("zz", 2, bytes, sizeof(bytes), &decoded_len) == HEX_ERR_INVALID_CHAR,
          "non-hex characters must be rejected");
}

int main(void)
{
    test_xor_known_vector();
    test_round_trip();
    test_binary_with_null_bytes();
    test_empty_input();
    test_length_mismatch();
    test_null_pointer_with_nonzero_length();
    test_in_place_operation();
    test_double_xor_identity();
    test_hex_round_trip();
    test_hex_invalid_input();

    if (failures == 0) {
        printf("All C tests passed.\n");
        return 0;
    }

    fprintf(stderr, "%d test(s) failed.\n", failures);
    return 1;
}
