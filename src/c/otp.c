#include "otp/otp.h"

otp_status otp_xor(const uint8_t *input, size_t input_len,
                    const uint8_t *key, size_t key_len,
                    uint8_t *output)
{
    /*
     * Length check comes first and touches no pointer, so a caller that
     * passes mismatched lengths can never trigger an out-of-bounds read
     * even if one of the buffers is shorter than its claimed length.
     */
    if (input_len != key_len) {
        return OTP_ERR_LENGTH_MISMATCH;
    }

    if (input_len == 0) {
        /* Nothing to do; NULL is valid for all three buffers here. */
        return OTP_OK;
    }

    if (input == NULL || key == NULL || output == NULL) {
        return OTP_ERR_NULL_POINTER;
    }

    /*
     * The core OTP operation: Ciphertext = Plaintext XOR Key, and because
     * XOR is its own inverse, the identical loop also computes
     * Plaintext = Ciphertext XOR Key. Byte i of the output depends only
     * on byte i of input and byte i of key, which is what makes in-place
     * operation (output == input) safe.
     */
    for (size_t i = 0; i < input_len; ++i) {
        output[i] = (uint8_t)(input[i] ^ key[i]);
    }

    return OTP_OK;
}

const char *otp_status_string(otp_status status)
{
    switch (status) {
        case OTP_OK:
            return "OK";
        case OTP_ERR_NULL_POINTER:
            return "null pointer supplied for a nonzero-length buffer";
        case OTP_ERR_LENGTH_MISMATCH:
            return "input and key lengths differ";
        default:
            return "unknown otp_status";
    }
}
