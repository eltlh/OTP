/*
 * otp_demo — command-line demonstration of the OTP XOR primitive.
 *
 * Both "encrypt" and "decrypt" subcommands call the exact same otp_xor()
 * function, because OTP encryption and decryption are mathematically
 * identical (see include/otp/otp.h and README.md section 15). The two
 * command names exist only to make example scripts and transcripts
 * readable, not because the underlying operation differs.
 *
 * Usage:
 *   otp_demo encrypt --key-hex <hex> --input-hex <hex>
 *   otp_demo decrypt --key-hex <hex> --input-hex <hex>
 */

#include "otp/otp.h"
#include "otp/hex.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(const char *prog)
{
    fprintf(stderr,
        "Usage:\n"
        "  %s encrypt --key-hex <hex> --input-hex <hex>\n"
        "  %s decrypt --key-hex <hex> --input-hex <hex>\n"
        "\n"
        "encrypt and decrypt perform the identical XOR operation; both\n"
        "names are provided so examples read naturally.\n",
        prog, prog);
}

static const char *find_option(int argc, char **argv, const char *name)
{
    for (int i = 0; i < argc - 1; ++i) {
        if (strcmp(argv[i], name) == 0) {
            return argv[i + 1];
        }
    }
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    const char *command = argv[1];
    int is_encrypt = strcmp(command, "encrypt") == 0;
    int is_decrypt = strcmp(command, "decrypt") == 0;

    if (!is_encrypt && !is_decrypt) {
        fprintf(stderr, "Error: unknown command '%s'\n", command);
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    const char *key_hex = find_option(argc, argv, "--key-hex");
    const char *input_hex = find_option(argc, argv, "--input-hex");

    if (key_hex == NULL || input_hex == NULL) {
        fprintf(stderr, "Error: both --key-hex and --input-hex are required\n");
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    size_t key_hex_len = strlen(key_hex);
    size_t input_hex_len = strlen(input_hex);
    size_t key_len = hex_decoded_length(key_hex_len);
    size_t input_len = hex_decoded_length(input_hex_len);

    uint8_t *key_buf = key_len > 0 ? (uint8_t *)malloc(key_len) : NULL;
    uint8_t *input_buf = input_len > 0 ? (uint8_t *)malloc(input_len) : NULL;
    uint8_t *output_buf = input_len > 0 ? (uint8_t *)malloc(input_len) : NULL;

    int exit_code = EXIT_FAILURE;

    if ((key_len > 0 && key_buf == NULL) ||
        (input_len > 0 && (input_buf == NULL || output_buf == NULL))) {
        fprintf(stderr, "Error: out of memory\n");
        free(key_buf);
        free(input_buf);
        free(output_buf);
        return EXIT_FAILURE;
    }

    size_t decoded_key_len = 0;
    size_t decoded_input_len = 0;

    if (hex_decode(key_hex, key_hex_len, key_buf, key_len, &decoded_key_len) != HEX_OK) {
        fprintf(stderr, "Error: invalid --key-hex value (must be an even-length hex string of 0-9a-fA-F)\n");
        goto cleanup;
    }

    if (hex_decode(input_hex, input_hex_len, input_buf, input_len, &decoded_input_len) != HEX_OK) {
        fprintf(stderr, "Error: invalid --input-hex value (must be an even-length hex string of 0-9a-fA-F)\n");
        goto cleanup;
    }

    {
        otp_status status = otp_xor(input_buf, decoded_input_len, key_buf, decoded_key_len, output_buf);
        if (status != OTP_OK) {
            fprintf(stderr, "Error: %s\n", otp_status_string(status));
            goto cleanup;
        }
    }

    {
        size_t out_hex_capacity = (decoded_input_len * 2) + 1;
        char *out_hex = (char *)malloc(out_hex_capacity);
        if (out_hex == NULL) {
            fprintf(stderr, "Error: out of memory\n");
            goto cleanup;
        }
        hex_encode(output_buf, decoded_input_len, out_hex, out_hex_capacity);
        printf("%s\n", out_hex);
        free(out_hex);
    }

    exit_code = EXIT_SUCCESS;

cleanup:
    free(key_buf);
    free(input_buf);
    free(output_buf);
    return exit_code;
}
