cmake_minimum_required(VERSION 3.16)
project(kast CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)

# the crypto layer needs only OpenSSL: no Qt, no networking
add_library(kast_crypto crypto/openssl_backend.cpp crypto/identity.cpp)
target_include_directories(kast_crypto PUBLIC crypto)
target_link_libraries(kast_crypto PUBLIC OpenSSL::Crypto)

add_library(kast_election election/election.cpp election/codec.cpp election/state.cpp election/join.cpp)
target_include_directories(kast_election PUBLIC election)
target_link_libraries(kast_election PUBLIC kast_crypto)

add_library(kast_storage storage/store.cpp storage/files.cpp storage/backup.cpp)
target_include_directories(kast_storage PUBLIC storage)
target_link_libraries(kast_storage PUBLIC kast_election)

enable_testing()
add_executable(crypto_tests tests/crypto_tests.cpp)
target_link_libraries(crypto_tests PRIVATE kast_crypto)
add_test(NAME crypto COMMAND crypto_tests)
add_executable(election_tests tests/election_tests.cpp)
target_link_libraries(election_tests PRIVATE kast_election)
add_test(NAME election COMMAND election_tests)
add_executable(storage_tests tests/storage_tests.cpp)
target_link_libraries(storage_tests PRIVATE kast_storage)
add_test(NAME storage COMMAND storage_tests)
