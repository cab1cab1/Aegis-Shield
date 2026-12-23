#include <aegis/signature_db.h>

#include <array>
#include <cctype>
#include <cstring>
#include <fstream>
#include <string>
#include <unordered_map>

struct aegis_signature_db {
    std::unordered_map<std::string, std::string> entries;
};

namespace {

constexpr std::size_t digest_hex_size = 64;
constexpr std::size_t max_line_size = 512;
constexpr std::size_t max_entries = 100000;

int hex_value(unsigned char value) {
    if (value >= '0' && value <= '9') {
        return value - '0';
    }
    if (value >= 'a' && value <= 'f') {
        return value - 'a' + 10;
    }
    if (value >= 'A' && value <= 'F') {
        return value - 'A' + 10;
    }
    return -1;
}

bool normalize_digest(const char* input, std::string& output) {
    if (!input || std::strlen(input) != digest_hex_size) {
        return false;
    }

    output.clear();
    output.reserve(digest_hex_size);

    for (std::size_t i = 0; i < digest_hex_size; ++i) {
        const int value = hex_value(
            static_cast<unsigned char>(input[i])
        );
        if (value < 0) {
            return false;
        }

        constexpr char digits[] = "0123456789abcdef";
        output.push_back(digits[value]);
    }

    return true;
}

std::string digest_to_hex(const unsigned char digest[32]) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(digest_hex_size);

    for (std::size_t i = 0; i < 32; ++i) {
        result.push_back(digits[digest[i] >> 4U]);
        result.push_back(digits[digest[i] & 0x0fU]);
    }

    return result;
}

bool valid_name(const std::string& name) {
    if (name.empty() || name.size() > 128) {
        return false;
    }

    for (unsigned char value : name) {
        if (value < 0x20U || value > 0x7eU) {
            return false;
        }
    }

    return true;
}

bool parse_line(
    const std::string& line,
    std::string& digest,
    std::string& name
) {
    if (line.empty() || line[0] == '#') {
        return true;
    }

    const std::size_t separator = line.find('\t');
    if (separator != digest_hex_size ||
        line.find('\t', separator + 1U) != std::string::npos) {
        return false;
    }

    const std::string raw_digest = line.substr(0, separator);
    if (!normalize_digest(raw_digest.c_str(), digest)) {
        return false;
    }

    name = line.substr(separator + 1U);
    return valid_name(name);
}

}

extern "C" {

aegis_signature_db* aegis_signature_db_create(void) {
    try {
        return new aegis_signature_db{};
    } catch (...) {
        return nullptr;
    }
}

void aegis_signature_db_destroy(aegis_signature_db* database) {
    delete database;
}

int aegis_signature_db_add(
    aegis_signature_db* database,
    const char* sha256_hex,
    const char* threat_name
) {
    if (!database || !threat_name) {
        return 0;
    }

    std::string digest;
    if (!normalize_digest(sha256_hex, digest)) {
        return 0;
    }

    const std::string name(threat_name);
    if (!valid_name(name) || database->entries.size() >= max_entries) {
        return 0;
    }

    try {
        return database->entries.emplace(digest, name).second ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

int aegis_signature_db_load_file(
    aegis_signature_db* database,
    const char* path
) {
    if (!database || !path || path[0] == '\0') {
        return 0;
    }

    std::ifstream input(path);
    if (!input.is_open()) {
        return 0;
    }

    std::unordered_map<std::string, std::string> replacement;
    std::string line;

    try {
        while (std::getline(input, line)) {
            if (line.size() > max_line_size) {
                return 0;
            }

            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }

            if (line.empty() || line[0] == '#') {
                continue;
            }

            std::string digest;
            std::string name;
            if (!parse_line(line, digest, name) ||
                replacement.size() >= max_entries ||
                !replacement.emplace(digest, name).second) {
                return 0;
            }
        }

        if (input.bad()) {
            return 0;
        }

        database->entries.swap(replacement);
        return 1;
    } catch (...) {
        return 0;
    }
}

int aegis_signature_db_find(
    const aegis_signature_db* database,
    const unsigned char digest[32],
    char* out_name,
    unsigned long long out_name_capacity
) {
    if (!database || !digest || !out_name || out_name_capacity == 0) {
        return -1;
    }

    const auto found = database->entries.find(digest_to_hex(digest));
    if (found == database->entries.end()) {
        out_name[0] = '\0';
        return 0;
    }

    if (found->second.size() + 1U > out_name_capacity) {
        out_name[0] = '\0';
        return -1;
    }

    std::memcpy(
        out_name,
        found->second.c_str(),
        found->second.size() + 1U
    );
    return 1;
}

unsigned long long aegis_signature_db_count(
    const aegis_signature_db* database
) {
    if (!database) {
        return 0;
    }

    return static_cast<unsigned long long>(database->entries.size());
}

}
