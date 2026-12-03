# --- Unit tests ----------------------------------------------------------

add_executable(test_otp test_otp.c)
target_link_libraries(test_otp PRIVATE otp_c)
add_test(NAME unit_test_otp COMMAND test_otp)

add_executable(test_attacks test_attacks.cpp)
target_link_libraries(test_attacks PRIVATE otp_attacks_lib)
add_test(NAME unit_test_attacks COMMAND test_attacks)

# --- CLI integration tests exercising the exact examples in README.md ----

add_test(NAME cli_otp_demo_encrypt
         COMMAND otp_demo encrypt --key-hex 3a71c40955a218 --input-hex 5041593a313030)
set_tests_properties(cli_otp_demo_encrypt PROPERTIES PASS_REGULAR_EXPRESSION "^6a309d33649228")

add_test(NAME cli_otp_demo_decrypt
         COMMAND otp_demo decrypt --key-hex 3a71c40955a218 --input-hex 6a309d33649228)
set_tests_properties(cli_otp_demo_decrypt PROPERTIES PASS_REGULAR_EXPRESSION "^5041593a313030")

add_test(NAME cli_otp_demo_length_mismatch
         COMMAND otp_demo encrypt --key-hex 3a71 --input-hex 5041593a313030)
set_tests_properties(cli_otp_demo_length_mismatch PROPERTIES WILL_FAIL TRUE)

add_test(NAME cli_otp_demo_bad_hex
         COMMAND otp_demo encrypt --key-hex zzzz --input-hex 5041)
set_tests_properties(cli_otp_demo_bad_hex PROPERTIES WILL_FAIL TRUE)

add_test(NAME cli_otp_demo_missing_args
         COMMAND otp_demo encrypt --key-hex 3a71)
set_tests_properties(cli_otp_demo_missing_args PROPERTIES WILL_FAIL TRUE)

add_test(NAME cli_otp_attack_xor
         COMMAND otp_attack xor --c1 6a309d33649228 --c2 6a309d336c9228)
set_tests_properties(cli_otp_attack_xor PROPERTIES PASS_REGULAR_EXPRESSION "^00000000080000")

add_test(NAME cli_otp_attack_known_plaintext
         COMMAND otp_attack known-plaintext --c1 6a309d33649228 --p1 5041593a313030 --c2 6a309d336c9228)
set_tests_properties(cli_otp_attack_known_plaintext PROPERTIES
         PASS_REGULAR_EXPRESSION "Recovered key:\n3a71c40955a218\n\nRecovered second plaintext:\n5041593a393030")

add_test(NAME cli_otp_attack_crib
         COMMAND otp_attack crib --xor 00000000080000 --crib 5041593a --offset 0)
set_tests_properties(cli_otp_attack_crib PROPERTIES PASS_REGULAR_EXPRESSION "^5041593a")

add_test(NAME cli_otp_attack_crib_invalid_offset
         COMMAND otp_attack crib --xor 00000000080000 --crib 5041593a --offset 99)
set_tests_properties(cli_otp_attack_crib_invalid_offset PROPERTIES WILL_FAIL TRUE)

add_test(NAME cli_otp_attack_missing_args
         COMMAND otp_attack xor --c1 6a309d33649228)
set_tests_properties(cli_otp_attack_missing_args PROPERTIES WILL_FAIL TRUE)

add_test(NAME cli_otp_attack_bitflip
         COMMAND otp_attack bitflip --ciphertext 6a309d33649228 --key 3a71c40955a218 --delta 6a)
set_tests_properties(cli_otp_attack_bitflip PROPERTIES PASS_REGULAR_EXPRESSION "Modified ciphertext")
