#include <aegis/sha256.h>

#include <array>
#include <cassert>
#include <cstring>
#include <string>

namespace {

std::string to_hex(
    const std::array<unsigned char, AEGIS_SHA256_SIZE>& digest
) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(AEGIS_SHA256_SIZE * 2U);

    for (unsigned char byte : digest) {
        result.push_back(digits[byte >> 4U]);
        result.push_back(digits[byte & 0x0fU]);
    }

    return result;
}

}

int main() {
    std::array<unsigned char, AEGIS_SHA256_SIZE> digest{};

    // Standard SHA-256 test vector for the empty message.
    assert(aegis_sha256(nullptr, 0, digest.data()) == 1);
    assert(
        to_hex(digest) ==
        "e3b0c44298fc1c149afbf4c8996fb924"
        "27ae41e4649b934ca495991b7852b855"
    );

    // Standard SHA-256 test vector for "abc".
    constexpr unsigned char abc[] = {'a', 'b', 'c'};
    assert(aegis_sha256(abc, sizeof(abc), digest.data()) == 1);
    assert(
        to_hex(digest) ==
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    );

    // A multi-block vector exercises the full-block path.
    const std::string repeated(1000, 'a');
    assert(
        aegis_sha256(
            reinterpret_cast<const unsigned char*>(repeated.data()),
            repeated.size(),
            digest.data()
        ) == 1
    );
    assert(
        to_hex(digest) ==
        "41edece42d63e8d9bf515a9ba6932e1c"
        "20cbc9f5a5d134645adb5db1b9737ea3"
    );

    assert(aegis_sha256(nullptr, 1, digest.data()) == 0);
    assert(aegis_sha256(abc, sizeof(abc), nullptr) == 0);

    return 0;
}
