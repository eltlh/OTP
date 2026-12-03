/*
 * attacks.hpp — OTP key-reuse and malleability attack laboratory.
 *
 * Every function here operates on plain std::vector<uint8_t> buffers that
 * the caller is assumed to have obtained honestly in an educational
 * setting (e.g. decoded from hex typed on a command line). This module
 * does not perform any network interception; see README.md section 12
 * for scope and ethics notes.
 */

#ifndef OTP_ATTACKS_HPP
#define OTP_ATTACKS_HPP

#include <cstddef>
#include <cstdint>
#include <vector>

namespace otp_attacks {

using Bytes = std::vector<uint8_t>;

/*
 * xor_bytes — XOR two byte sequences up to the length of the shorter one.
 *
 * This is the shared primitive underneath every attack below: reused-key
 * cancellation, known-plaintext recovery, crib dragging, and bit-flipping
 * all reduce to "compute a XOR, then reason about what cancelled."
 */
Bytes xor_bytes(const Bytes &a, const Bytes &b);

struct XorResult {
    Bytes xor_bytes;             /* M1 XOR M2 over the overlapping region. */
    size_t c1_len = 0;
    size_t c2_len = 0;
    size_t overlap_len = 0;      /* min(c1_len, c2_len)                    */
    bool length_mismatch = false;
};

/*
 * Attack 1 — two-time pad (ciphertext XOR).
 *
 * Attacker knowledge:   two ciphertexts C1, C2 believed to share a key.
 * Attacker capability:  can XOR arbitrary byte strings together.
 * Attacker objective:   learn something about the plaintexts without
 *                       knowing the key.
 *
 * Mathematical foundation:
 *   C1 = M1 XOR K
 *   C2 = M2 XOR K
 *   C1 XOR C2 = (M1 XOR K) XOR (M2 XOR K) = M1 XOR M2 XOR (K XOR K)
 *             = M1 XOR M2                   because K XOR K = 0
 *
 * What is recovered:     M1 XOR M2 (the bytewise XOR of both plaintexts).
 * What is NOT recovered: the key K, nor M1 or M2 individually.
 *
 * If the two ciphertexts have different lengths, only the overlapping
 * prefix (the first min(len) bytes) can be compared; XorResult reports
 * length_mismatch so the caller can warn that the remaining bytes of the
 * longer ciphertext were not analyzed.
 */
XorResult xor_ciphertexts(const Bytes &ciphertext1, const Bytes &ciphertext2);

struct AttackResult {
    Bytes recovered_key;
    Bytes recovered_plaintext2;
    size_t recovered_key_len = 0;
    size_t recovered_plaintext2_len = 0;
};

/*
 * Attack 2 — known-plaintext key recovery.
 *
 * Attacker knowledge:   ciphertext1, its plaintext M1, and ciphertext2 —
 *                       where C1 and C2 were produced with the SAME key
 *                       bytes starting at the SAME offset (the defining
 *                       assumption of a reused-key / two-time-pad attack).
 * Attacker capability:  byte-wise XOR.
 * Attacker objective:   recover the reused key bytes, then use them to
 *                       decrypt the other ciphertext.
 *
 * Mathematical foundation:
 *   K  = C1 XOR M1              (only where both are known)
 *   M2 = C2 XOR K                (only where K was recovered)
 *
 * What is recovered:     min(len(C1), len(M1)) key bytes, and in turn
 *                       min(that many, len(C2)) bytes of M2.
 * What is NOT recovered: any key byte beyond the known-plaintext overlap,
 *                       or any byte of M2 beyond the recovered key length.
 *                       This function never guesses — recovered_key and
 *                       recovered_plaintext2 are simply shorter than the
 *                       full ciphertexts when knowledge is incomplete.
 */
AttackResult known_plaintext_attack(const Bytes &ciphertext1,
                                     const Bytes &known_plaintext1,
                                     const Bytes &ciphertext2);

/*
 * Attack 3 — crib dragging.
 *
 * Attacker knowledge:   xor_result = M1 XOR M2 (from xor_ciphertexts), and
 *                       a guessed fragment ("crib") the attacker suspects
 *                       appears in ONE of the two plaintexts at a given
 *                       byte offset.
 * Attacker capability:  XOR the crib against that slice of xor_result.
 * Attacker objective:   produce a CANDIDATE fragment of the OTHER
 *                       plaintext at the same offset, then judge by eye
 *                       (or automated scoring) whether it looks like
 *                       real text.
 *
 * Mathematical foundation:
 *   candidate = xor_result[offset .. offset + len(crib)) XOR crib
 *
 *   If the crib is correct for message A at this offset, then:
 *     xor_result XOR crib = (M_A XOR M_B) XOR M_A = M_B
 *   revealing the corresponding fragment of message B. If the crib is
 *   wrong, the candidate is meaningless garbage that looks like noise.
 *
 * This function performs the arithmetic only. It does NOT verify that the
 * crib was correct — that judgment belongs to the attacker (a human, or a
 * scoring heuristic such as "looks like ASCII text").
 *
 * Throws std::out_of_range if the crib does not fit inside xor_result at
 * the given offset.
 */
Bytes apply_crib(const Bytes &xor_result, const Bytes &crib, size_t offset);

struct BitFlipResult {
    Bytes modified_ciphertext;   /* C' = C XOR DELTA                       */
    Bytes modified_plaintext;    /* M' = C' XOR K, what the receiver gets  */
};

/*
 * Attack 4 — malleability / bit-flipping.
 *
 * Attacker knowledge:   a ciphertext C in transit. The attacker does NOT
 *                       need to know the key K or the plaintext M to run
 *                       this attack.
 * Attacker capability:  modify bytes of C in transit before the receiver
 *                       decrypts it.
 * Attacker objective:   cause a predictable, chosen change in the
 *                       receiver's decrypted plaintext, without being
 *                       able to read or choose the plaintext itself.
 *
 * Mathematical foundation:
 *   C' = C XOR DELTA
 *   M' = C' XOR K = (C XOR DELTA) XOR K = (C XOR K) XOR DELTA = M XOR DELTA
 *
 * `key` is accepted here ONLY so this educational lab can show what the
 * receiver computes after decrypting C'. A real attacker performing this
 * attack never learns or needs K — they choose DELTA to produce a desired
 * M XOR DELTA without ever seeing M or K.
 *
 * This is an INTEGRITY/AUTHENTICATION failure, not a confidentiality
 * break: the attacker does not learn M, but they can corrupt it in a
 * chosen way. See README.md sections 29-30 — do not confuse this with
 * the key-reuse attacks above, which are a different vulnerability.
 *
 * Throws std::invalid_argument if key.size() != original_ciphertext.size()
 * or if delta.size() > original_ciphertext.size().
 */
BitFlipResult bit_flip(const Bytes &original_ciphertext,
                        const Bytes &key,
                        const Bytes &delta);

} // namespace otp_attacks

#endif // OTP_ATTACKS_HPP
