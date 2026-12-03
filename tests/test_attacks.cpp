#include "attacks.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

using otp_attacks::Bytes;

namespace {

int failures = 0;

void check(bool condition, const std::string &message)
{
    if (!condition) {
        std::cerr << "FAIL: " << message << "\n";
        ++failures;
    }
}

Bytes hex_to_bytes(const std::string &hex)
{
    Bytes bytes;
    bytes.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        bytes.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    }
    return bytes;
}

/* Regression test for the mandatory PAY:100 / PAY:900 worked example. */
void test_two_time_pad_known_vector()
{
    const Bytes c1 = hex_to_bytes("6a309d33649228");
    const Bytes c2 = hex_to_bytes("6a309d336c9228");

    const auto result = otp_attacks::xor_ciphertexts(c1, c2);

    const Bytes expected = hex_to_bytes("00000000080000");
    check(result.xor_bytes == expected,
          "C1 XOR C2 must equal M1 XOR M2 for the PAY:100 / PAY:900 example");
    check(!result.length_mismatch,
          "equal-length ciphertexts must not be flagged as mismatched");
}

void test_key_cancellation_property()
{
    const Bytes m1 = {0x01, 0x02, 0x03, 0x04};
    const Bytes m2 = {0xAA, 0xBB, 0xCC, 0xDD};
    const Bytes k  = {0xFF, 0x00, 0x0F, 0xF0};

    const Bytes c1 = otp_attacks::xor_bytes(m1, k);
    const Bytes c2 = otp_attacks::xor_bytes(m2, k);

    const auto result = otp_attacks::xor_ciphertexts(c1, c2);
    const Bytes expected_m1_xor_m2 = otp_attacks::xor_bytes(m1, m2);

    check(result.xor_bytes == expected_m1_xor_m2,
          "C1 XOR C2 must equal M1 XOR M2 for any key, because K XOR K == 0");
}

void test_xor_different_lengths()
{
    const Bytes c1 = {0x01, 0x02, 0x03, 0x04, 0x05};
    const Bytes c2 = {0x01, 0x02, 0x03};

    const auto result = otp_attacks::xor_ciphertexts(c1, c2);

    check(result.length_mismatch, "different-length ciphertexts must be flagged as mismatched");
    check(result.overlap_len == 3, "overlap length must equal the shorter ciphertext's length");
    check(result.xor_bytes.size() == 3, "xor result must only cover the overlapping region");
}

void test_known_plaintext_recovery()
{
    const Bytes c1 = hex_to_bytes("6a309d33649228");
    const Bytes p1 = hex_to_bytes("5041593a313030");
    const Bytes c2 = hex_to_bytes("6a309d336c9228");

    const auto result = otp_attacks::known_plaintext_attack(c1, p1, c2);

    const Bytes expected_key = hex_to_bytes("3a71c40955a218");
    const Bytes expected_m2  = hex_to_bytes("5041593a393030");

    check(result.recovered_key == expected_key,
          "recovered key must match the known OTP key for the PAY example");
    check(result.recovered_plaintext2 == expected_m2,
          "recovered second plaintext must equal PAY:900");
}

void test_known_plaintext_partial_recovery()
{
    /* Only 3 bytes of known plaintext -> only 3 key bytes can be recovered,
     * and only 3 bytes of the second ciphertext can be decrypted. */
    const Bytes c1 = {0x6a, 0x30, 0x9d, 0x33, 0x64};
    const Bytes p1 = {0x50, 0x41, 0x59};
    const Bytes c2 = {0x6a, 0x30, 0x9d, 0x33, 0x64, 0x92};

    const auto result = otp_attacks::known_plaintext_attack(c1, p1, c2);

    check(result.recovered_key.size() == 3,
          "recovered key must be limited to the known-plaintext length");
    check(result.recovered_plaintext2.size() == 3,
          "recovered plaintext must be limited to the recovered key length");
}

void test_known_plaintext_empty_inputs()
{
    const Bytes empty;
    const auto result = otp_attacks::known_plaintext_attack(empty, empty, empty);
    check(result.recovered_key.empty(), "empty inputs must recover no key bytes");
    check(result.recovered_plaintext2.empty(), "empty inputs must recover no plaintext bytes");
}

void test_crib_dragging_valid_offset()
{
    const Bytes xor_result = hex_to_bytes("00000000080000");
    const Bytes crib = hex_to_bytes("5041593a");

    const Bytes candidate = otp_attacks::apply_crib(xor_result, crib, 0);
    const Bytes expected = hex_to_bytes("5041593a");

    check(candidate == expected,
          "crib dragging at offset 0 must reproduce the matching plaintext prefix");
}

void test_crib_dragging_invalid_offset()
{
    const Bytes xor_result = hex_to_bytes("00000000080000");
    const Bytes crib = hex_to_bytes("5041593a");

    bool threw = false;
    try {
        otp_attacks::apply_crib(xor_result, crib, 10);
    } catch (const std::out_of_range &) {
        threw = true;
    }
    check(threw, "crib dragging past the end of xor_result must throw std::out_of_range");
}

void test_crib_dragging_exact_fit()
{
    const Bytes xor_result = hex_to_bytes("00000000080000");
    const Bytes crib = hex_to_bytes("000000");

    /* offset 4, crib length 3 -> exactly reaches the end (7 bytes total). */
    bool threw = false;
    try {
        otp_attacks::apply_crib(xor_result, crib, 4);
    } catch (const std::out_of_range &) {
        threw = true;
    }
    check(!threw, "a crib that exactly fits to the end of xor_result must not throw");
}

void test_bit_flipping()
{
    const Bytes m = {'H', 'e', 'l', 'l', 'o'};
    const Bytes k = {0x11, 0x22, 0x33, 0x44, 0x55};
    const Bytes c = otp_attacks::xor_bytes(m, k);

    const Bytes delta = {static_cast<uint8_t>('H' ^ 'Z'), 0, 0, 0, 0};

    const auto result = otp_attacks::bit_flip(c, k, delta);

    check(result.modified_plaintext[0] == 'Z',
          "flipping the first ciphertext byte must flip the decrypted byte by the same delta");
    check(result.modified_plaintext[1] == m[1],
          "bytes outside delta's range must decrypt unchanged");
}

void test_bit_flip_length_mismatch_throws()
{
    const Bytes c = {0x01, 0x02, 0x03};
    const Bytes k = {0x01, 0x02};
    const Bytes delta = {0x01};

    bool threw = false;
    try {
        otp_attacks::bit_flip(c, k, delta);
    } catch (const std::invalid_argument &) {
        threw = true;
    }
    check(threw, "bit_flip must reject a key whose length does not match the ciphertext");
}

void test_bit_flip_oversized_delta_throws()
{
    const Bytes c = {0x01, 0x02};
    const Bytes k = {0x01, 0x02};
    const Bytes delta = {0x01, 0x02, 0x03};

    bool threw = false;
    try {
        otp_attacks::bit_flip(c, k, delta);
    } catch (const std::invalid_argument &) {
        threw = true;
    }
    check(threw, "bit_flip must reject a delta longer than the ciphertext");
}

} // namespace

int main()
{
    test_two_time_pad_known_vector();
    test_key_cancellation_property();
    test_xor_different_lengths();
    test_known_plaintext_recovery();
    test_known_plaintext_partial_recovery();
    test_known_plaintext_empty_inputs();
    test_crib_dragging_valid_offset();
    test_crib_dragging_invalid_offset();
    test_crib_dragging_exact_fit();
    test_bit_flipping();
    test_bit_flip_length_mismatch_throws();
    test_bit_flip_oversized_delta_throws();

    if (failures == 0) {
        std::cout << "All C++ tests passed.\n";
        return 0;
    }

    std::cerr << failures << " test(s) failed.\n";
    return 1;
}
