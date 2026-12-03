#include "otp/hex.h"

static int hex_char_to_value(char c, int *value)
{
    if (c >= '0' && c <= '9') { *value = c - '0';          return 1; }
    if (c >= 'a' && c <= 'f') { *value = 10 + (c - 'a');    return 1; }
    if (c >= 'A' && c <= 'F') { *value = 10 + (c - 'A');    return 1; }
    return 0;
}

size_t hex_decoded_length(size_t hex_len)
{
    return hex_len / 2;
}

hex_status hex_decode(const char *hex, size_t hex_len,
                       uint8_t *out_buf, size_t out_buf_capacity,
                       size_t *out_len)
{
    if (hex_len > 0 && hex == NULL) {
        return HEX_ERR_NULL_POINTER;
    }

    /* Checked before computing `needed` so a truncated odd-length buffer
     * size never gets used to decode anything. */
    if (hex_len % 2 != 0) {
        return HEX_ERR_ODD_LENGTH;
    }

    size_t needed = hex_decoded_length(hex_len);

    if (needed > 0 && out_buf == NULL) {
        return HEX_ERR_NULL_POINTER;
    }
    if (needed > out_buf_capacity) {
        return HEX_ERR_BUFFER_TOO_SMALL;
    }

    for (size_t i = 0; i < needed; ++i) {
        int hi = 0;
        int lo = 0;
        if (!hex_char_to_value(hex[2 * i], &hi) ||
            !hex_char_to_value(hex[2 * i + 1], &lo)) {
            return HEX_ERR_INVALID_CHAR;
        }
        out_buf[i] = (uint8_t)((hi << 4) | lo);
    }

    if (out_len != NULL) {
        *out_len = needed;
    }

    return HEX_OK;
}

hex_status hex_encode(const uint8_t *bytes, size_t len,
                       char *out_buf, size_t out_buf_capacity)
{
    static const char digits[] = "0123456789abcdef";

    if (len > 0 && bytes == NULL) {
        return HEX_ERR_NULL_POINTER;
    }

    size_t needed = (len * 2) + 1; /* +1 for the null terminator */

    if (out_buf == NULL || out_buf_capacity < needed) {
        return HEX_ERR_BUFFER_TOO_SMALL;
    }

    for (size_t i = 0; i < len; ++i) {
        out_buf[2 * i]     = digits[(bytes[i] >> 4) & 0x0F];
        out_buf[2 * i + 1] = digits[bytes[i] & 0x0F];
    }
    out_buf[len * 2] = '\0';

    return HEX_OK;
}
