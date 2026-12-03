#include "attacks.hpp"

#include <algorithm>
#include <stdexcept>

namespace otp_attacks {

Bytes xor_bytes(const Bytes &a, const Bytes &b)
{
    const size_t len = std::min(a.size(), b.size());
    Bytes result(len);
    for (size_t i = 0; i < len; ++i) {
        result[i] = static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return result;
}

XorResult xor_ciphertexts(const Bytes &ciphertext1, const Bytes &ciphertext2)
{
    XorResult result;
    result.c1_len = ciphertext1.size();
    result.c2_len = ciphertext2.size();
    result.overlap_len = std::min(result.c1_len, result.c2_len);
    result.length_mismatch = (result.c1_len != result.c2_len);
    result.xor_bytes = xor_bytes(ciphertext1, ciphertext2);
    return result;
}

AttackResult known_plaintext_attack(const Bytes &ciphertext1,
                                     const Bytes &known_plaintext1,
                                     const Bytes &ciphertext2)
{
    AttackResult result;

    /* K = C1 XOR M1, limited to the bytes where both are known. */
    result.recovered_key = xor_bytes(ciphertext1, known_plaintext1);
    result.recovered_key_len = result.recovered_key.size();

    /* M2 = C2 XOR K, limited to the recovered key length. */
    const size_t m2_len = std::min(result.recovered_key_len, ciphertext2.size());
    result.recovered_plaintext2.resize(m2_len);
    for (size_t i = 0; i < m2_len; ++i) {
        result.recovered_plaintext2[i] =
            static_cast<uint8_t>(ciphertext2[i] ^ result.recovered_key[i]);
    }
    result.recovered_plaintext2_len = m2_len;

    return result;
}

Bytes apply_crib(const Bytes &xor_result, const Bytes &crib, size_t offset)
{
    if (offset > xor_result.size() || crib.size() > xor_result.size() - offset) {
        throw std::out_of_range(
            "crib does not fit within xor_result at the given offset");
    }

    Bytes candidate(crib.size());
    for (size_t i = 0; i < crib.size(); ++i) {
        candidate[i] = static_cast<uint8_t>(xor_result[offset + i] ^ crib[i]);
    }
    return candidate;
}

BitFlipResult bit_flip(const Bytes &original_ciphertext,
                        const Bytes &key,
                        const Bytes &delta)
{
    if (key.size() != original_ciphertext.size()) {
        throw std::invalid_argument(
            "key length must match the ciphertext length");
    }
    if (delta.size() > original_ciphertext.size()) {
        throw std::invalid_argument(
            "delta must not be longer than the ciphertext");
    }

    BitFlipResult result;
    result.modified_ciphertext = original_ciphertext;
    for (size_t i = 0; i < delta.size(); ++i) {
        result.modified_ciphertext[i] =
            static_cast<uint8_t>(result.modified_ciphertext[i] ^ delta[i]);
    }

    /* M' = C' XOR K, computed over the full ciphertext length. */
    result.modified_plaintext = xor_bytes(result.modified_ciphertext, key);

    return result;
}

} // namespace otp_attacks
