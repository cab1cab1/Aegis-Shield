#include <aegis/scan_result.h>
#include <aegis/sha256.h>
#include <aegis/signature_db.h>

#include <array>
#include <cassert>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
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
    aegis_scan_result result{};

    aegis_scan_result_reset(&result);
    assert(result.status == AEGIS_SCAN_UNKNOWN);
    assert(result.bytes_scanned == 0);
    assert(result.detections == 0);

    assert(
        aegis_scan_result_set(
            &result,
            AEGIS_SCAN_CLEAN,
            4096,
            0,
            "No known signatures detected"
        ) == 1
    );
    assert(result.status == AEGIS_SCAN_CLEAN);
    assert(result.bytes_scanned == 4096);
    assert(result.detections == 0);
    assert(
        std::strcmp(
            result.description,
            "No known signatures detected"
        ) == 0
    );

    assert(
        aegis_scan_result_set(
            &result,
            AEGIS_SCAN_CLEAN,
            1024,
            1,
            "Invalid combination"
        ) == 0
    );

    assert(
        aegis_scan_result_set(
            &result,
            AEGIS_SCAN_SUSPICIOUS,
            2048,
            1,
            "Requires further inspection"
        ) == 1
    );
    assert(result.status == AEGIS_SCAN_SUSPICIOUS);
    assert(result.detections == 1);

    assert(
        aegis_scan_result_set(
            &result,
            AEGIS_SCAN_THREAT,
            8192,
            1,
            "Test signature match"
        ) == 1
    );
    assert(result.status == AEGIS_SCAN_THREAT);

    assert(
        aegis_scan_result_set(
            nullptr,
            AEGIS_SCAN_CLEAN,
            0,
            0,
            nullptr
        ) == 0
    );
    assert(
        aegis_scan_result_set(
            &result,
            static_cast<aegis_scan_status>(999),
            0,
            0,
            nullptr
        ) == 0
    );
    assert(aegis_scan_status_string(AEGIS_SCAN_ERROR) != nullptr);

    aegis_signature_db* database = aegis_signature_db_create();
    assert(database != nullptr);

    constexpr unsigned char sample[] = {'a', 'b', 'c'};
    std::array<unsigned char, AEGIS_SHA256_SIZE> digest{};
    assert(aegis_sha256(sample, sizeof(sample), digest.data()) == 1);

    const std::string hash = to_hex(digest);
    assert(
        aegis_signature_db_add(
            database,
            hash.c_str(),
            "Aegis.Test.Sample"
        ) == 1
    );
    assert(aegis_signature_db_count(database) == 1);

    char threat_name[129]{};
    assert(
        aegis_signature_db_find(
            database,
            digest.data(),
            threat_name,
            sizeof(threat_name)
        ) == 1
    );
    assert(std::strcmp(threat_name, "Aegis.Test.Sample") == 0);

    assert(
        aegis_signature_db_find(
            database,
            digest.data(),
            threat_name,
            2
        ) == -1
    );
    assert(
        aegis_signature_db_add(
            database,
            hash.c_str(),
            "Duplicate"
        ) == 0
    );
    assert(
        aegis_signature_db_add(
            database,
            "not-a-sha256",
            "Invalid"
        ) == 0
    );

    namespace fs = std::filesystem;
    const auto unique_id =
        std::chrono::steady_clock::now().time_since_epoch().count();
    const fs::path db_path =
        fs::temp_directory_path() /
        ("aegis_signatures_" + std::to_string(unique_id) + ".txt");

    {
        std::ofstream output(db_path);
        assert(output.is_open());
        output << "# Aegis test database\n";
        output << hash << "\tAegis.Test.Loaded\n";
    }

    assert(
        aegis_signature_db_load_file(
            database,
            db_path.string().c_str()
        ) == 1
    );
    assert(aegis_signature_db_count(database) == 1);
    assert(
        aegis_signature_db_find(
            database,
            digest.data(),
            threat_name,
            sizeof(threat_name)
        ) == 1
    );
    assert(std::strcmp(threat_name, "Aegis.Test.Loaded") == 0);

    // A malformed replacement must not destroy the previously loaded data.
    {
        std::ofstream output(db_path, std::ios::trunc);
        assert(output.is_open());
        output << "bad-entry\tMalformed\n";
    }
    assert(
        aegis_signature_db_load_file(
            database,
            db_path.string().c_str()
        ) == 0
    );
    assert(aegis_signature_db_count(database) == 1);
    assert(
        aegis_signature_db_find(
            database,
            digest.data(),
            threat_name,
            sizeof(threat_name)
        ) == 1
    );

    std::error_code cleanup_error;
    fs::remove(db_path, cleanup_error);
    assert(!cleanup_error);

    aegis_signature_db_destroy(database);
    return 0;
}
