cmake_minimum_required(VERSION 3.16)
project(otp_research_lab LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

# --- Part A: C implementation of the OTP primitive -------------------------

add_library(otp_c STATIC
    src/c/otp.c
    src/c/hex.c
)
target_include_directories(otp_c PUBLIC include)

add_executable(otp_demo src/c/otp_demo.c)
target_link_libraries(otp_demo PRIVATE otp_c)

# --- Part B: C++ attack laboratory -----------------------------------------

add_library(otp_attacks_lib STATIC
    src/cpp/attacks.cpp
)
target_include_directories(otp_attacks_lib PUBLIC src/cpp)

add_executable(otp_attack src/cpp/main.cpp)
target_link_libraries(otp_attack PRIVATE otp_attacks_lib otp_c)

# --- Tests -------------------------------------------------------------

enable_testing()
add_subdirectory(tests)
