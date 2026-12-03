/*
 * otp_attack — command-line laboratory for OTP key-reuse and malleability
 * attacks. See attacks.hpp for the mathematical foundation of each attack
 * and README.md for the fully worked PAY:100 / PAY:900 example.
 *
 * Usage:
 *   otp_attack xor --c1 <hex> --c2 <hex>
 *   otp_attack known-plaintext --c1 <hex> --p1 <hex> --c2 <hex>
 *   otp_attack crib --xor <hex> --crib <hex> --offset <n>
 *   otp_attack bitflip --ciphertext <hex> --key <hex> --delta <hex>
 */

#include "otp/hex.h"
#include "attacks.hpp"

#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

using otp_attacks::Bytes;

namespace {

Bytes decode_hex_or_exit(const std::string &hex, const std::string &field_name)
{
    const size_t needed = hex_decoded_length(hex.size());
    Bytes bytes(needed);
    size_t decoded_len = 0;

    const hex_status status = hex_decode(
        hex.c_str(), hex.size(),
        needed > 0 ? bytes.data() : nullptr, needed,
        &decoded_len);

    if (status != HEX_OK) {
        std::cerr << "Error: invalid hex value for " << field_name
                  << " (must be an even-length hex string of 0-9a-fA-F)\n";
        std::exit(EXIT_FAILURE);
    }

    bytes.resize(decoded_len);
    return bytes;
}

std::string encode_hex(const Bytes &bytes)
{
    const size_t capacity = bytes.size() * 2 + 1;
    std::vector<char> out(capacity);
    hex_encode(bytes.empty() ? nullptr : bytes.data(), bytes.size(), out.data(), capacity);
    return std::string(out.data());
}

const char *find_option(int argc, char **argv, const char *name)
{
    for (int i = 0; i < argc - 1; ++i) {
        if (std::strcmp(argv[i], name) == 0) {
            return argv[i + 1];
        }
    }
    return nullptr;
}

void print_usage(const char *prog)
{
    std::cerr <<
        "Usage:\n"
        "  " << prog << " xor --c1 <hex> --c2 <hex>\n"
        "  " << prog << " known-plaintext --c1 <hex> --p1 <hex> --c2 <hex>\n"
        "  " << prog << " crib --xor <hex> --crib <hex> --offset <n>\n"
        "  " << prog << " bitflip --ciphertext <hex> --key <hex> --delta <hex>\n";
}

int run_xor(int argc, char **argv)
{
    const char *c1_hex = find_option(argc, argv, "--c1");
    const char *c2_hex = find_option(argc, argv, "--c2");
    if (!c1_hex || !c2_hex) {
        std::cerr << "Error: --c1 and --c2 are required\n";
        return EXIT_FAILURE;
    }

    const Bytes c1 = decode_hex_or_exit(c1_hex, "--c1");
    const Bytes c2 = decode_hex_or_exit(c2_hex, "--c2");

    const auto result = otp_attacks::xor_ciphertexts(c1, c2);

    std::cout << encode_hex(result.xor_bytes) << "\n";

    if (result.length_mismatch) {
        std::cerr << "Warning: ciphertexts have different lengths ("
                   << result.c1_len << " vs " << result.c2_len << " bytes). "
                   << "Only the first " << result.overlap_len
                   << " overlapping byte(s) could be analyzed; the remaining "
                   << "bytes of the longer ciphertext cannot be compared "
                   << "against the other ciphertext and are omitted from "
                   << "the result.\n";
    }

    return EXIT_SUCCESS;
}

int run_known_plaintext(int argc, char **argv)
{
    const char *c1_hex = find_option(argc, argv, "--c1");
    const char *p1_hex = find_option(argc, argv, "--p1");
    const char *c2_hex = find_option(argc, argv, "--c2");
    if (!c1_hex || !p1_hex || !c2_hex) {
        std::cerr << "Error: --c1, --p1 and --c2 are required\n";
        return EXIT_FAILURE;
    }

    const Bytes c1 = decode_hex_or_exit(c1_hex, "--c1");
    const Bytes p1 = decode_hex_or_exit(p1_hex, "--p1");
    const Bytes c2 = decode_hex_or_exit(c2_hex, "--c2");

    const auto result = otp_attacks::known_plaintext_attack(c1, p1, c2);

    std::cout << "Recovered key:\n" << encode_hex(result.recovered_key) << "\n\n";
    std::cout << "Recovered second plaintext:\n"
              << encode_hex(result.recovered_plaintext2) << "\n";

    if (result.recovered_key_len < c1.size()) {
        std::cerr << "Warning: only " << result.recovered_key_len << " of "
                   << c1.size() << " key byte(s) were recovered; the "
                   << "remaining key bytes are unknown and were NOT guessed.\n";
    }

    return EXIT_SUCCESS;
}

int run_crib(int argc, char **argv)
{
    const char *xor_hex = find_option(argc, argv, "--xor");
    const char *crib_hex = find_option(argc, argv, "--crib");
    const char *offset_str = find_option(argc, argv, "--offset");
    if (!xor_hex || !crib_hex || !offset_str) {
        std::cerr << "Error: --xor, --crib and --offset are required\n";
        return EXIT_FAILURE;
    }

    const Bytes xor_result = decode_hex_or_exit(xor_hex, "--xor");
    const Bytes crib = decode_hex_or_exit(crib_hex, "--crib");

    char *end = nullptr;
    const long offset_long = std::strtol(offset_str, &end, 10);
    if (end == offset_str || *end != '\0' || offset_long < 0) {
        std::cerr << "Error: --offset must be a non-negative integer\n";
        return EXIT_FAILURE;
    }

    try {
        const Bytes candidate = otp_attacks::apply_crib(
            xor_result, crib, static_cast<size_t>(offset_long));
        std::cout << encode_hex(candidate) << "\n";
        std::cerr << "Note: this is a CANDIDATE fragment for the OTHER "
                     "plaintext, not a proven recovery. It is only correct "
                     "if the crib you supplied truly occurs at this offset "
                     "in one of the two original messages — judge whether "
                     "it makes sense before trusting it.\n";
    } catch (const std::exception &e) {
        std::cerr << "Error: " << e.what() << "\n";
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}

int run_bitflip(int argc, char **argv)
{
    const char *ct_hex = find_option(argc, argv, "--ciphertext");
    const char *key_hex = find_option(argc, argv, "--key");
    const char *delta_hex = find_option(argc, argv, "--delta");
    if (!ct_hex || !key_hex || !delta_hex) {
        std::cerr << "Error: --ciphertext, --key and --delta are required\n";
        return EXIT_FAILURE;
    }

    const Bytes ciphertext = decode_hex_or_exit(ct_hex, "--ciphertext");
    const Bytes key = decode_hex_or_exit(key_hex, "--key");
    const Bytes delta = decode_hex_or_exit(delta_hex, "--delta");

    try {
        const auto result = otp_attacks::bit_flip(ciphertext, key, delta);
        std::cout << "Modified ciphertext (C'):\n"
                  << encode_hex(result.modified_ciphertext) << "\n\n";
        std::cout << "Resulting plaintext (M') after the receiver decrypts:\n"
                  << encode_hex(result.modified_plaintext) << "\n";
        std::cerr << "Note: this attack required no knowledge of the key. "
                     "--key was supplied only so this lab can show what the "
                     "receiver computes; a real attacker chooses DELTA "
                     "without ever seeing it.\n";
    } catch (const std::exception &e) {
        std::cerr << "Error: " << e.what() << "\n";
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}

} // namespace

int main(int argc, char **argv)
{
    if (argc < 2) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    const std::string command = argv[1];

    if (command == "xor") return run_xor(argc - 2, argv + 2);
    if (command == "known-plaintext") return run_known_plaintext(argc - 2, argv + 2);
    if (command == "crib") return run_crib(argc - 2, argv + 2);
    if (command == "bitflip") return run_bitflip(argc - 2, argv + 2);

    std::cerr << "Error: unknown command '" << command << "'\n";
    print_usage(argv[0]);
    return EXIT_FAILURE;
}
