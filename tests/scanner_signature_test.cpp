#include <aegis/scanner.h>
#include <aegis/sha256.h>
#include <aegis/signature_db.h>

#include <array>
#include <cassert>
#include <chrono>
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
    namespace fs = std::filesystem;
    const auto unique_id =
        std::chrono::steady_clock::now().time_since_epoch().count();
    const fs::path path =
        fs::temp_directory_path() /
        ("aegis_signature_scan_" + std::to_string(unique_id) + ".bin");

    const std::string contents = "Aegis harmless signature test fixture";
    {
        std::ofstream output(path, std::ios::binary);
        assert(output.is_open());
        output.write(
            contents.data(),
            static_cast<std::streamsize>(contents.size())
        );
        assert(output.good());
    }

    aegis_scan_report report{};

    // Without signatures, scanning must never claim a clean result.
    assert(aegis_scan_file(path.string().c_str(), 4096, &report) == 1);
    assert(report.result.status == AEGIS_SCAN_UNKNOWN);

    aegis_signature_db* database = aegis_signature_db_create();
    assert(database != nullptr);

    // An empty database is not sufficient evidence for a clean verdict.
    assert(
        aegis_scan_file_with_signatures(
            path.string().c_str(),
            4096,
            database,
            &report
        ) == 1
    );
    assert(report.result.status == AEGIS_SCAN_UNKNOWN);

    std::array<unsigned char, AEGIS_SHA256_SIZE> digest{};
    assert(
        aegis_sha256(
            reinterpret_cast<const unsigned char*>(contents.data()),
            contents.size(),
            digest.data()
        ) == 1
    );
    const std::string hash = to_hex(digest);

    assert(
        aegis_signature_db_add(
            database,
            hash.c_str(),
            "Aegis.Test.Detection"
        ) == 1
    );

    assert(
        aegis_scan_file_with_signatures(
            path.string().c_str(),
            4096,
            database,
            &report
        ) == 1
    );
    assert(report.result.status == AEGIS_SCAN_THREAT);
    assert(report.result.detections == 1);
    assert(report.result.bytes_scanned == contents.size());
    assert(
        std::string(report.result.description) == "Aegis.Test.Detection"
    );

    // A non-matching file is clean only relative to the loaded signature set.
    const std::string other_contents = "A different harmless fixture";
    {
        std::ofstream output(path, std::ios::binary | std::ios::trunc);
        assert(output.is_open());
        output.write(
            other_contents.data(),
            static_cast<std::streamsize>(other_contents.size())
        );
        assert(output.good());
    }

    assert(
        aegis_scan_file_with_signatures(
            path.string().c_str(),
            4096,
            database,
            &report
        ) == 1
    );
    assert(report.result.status == AEGIS_SCAN_CLEAN);
    assert(report.result.detections == 0);

    // The existing size limit still applies to signature scans.
    assert(
        aegis_scan_file_with_signatures(
            path.string().c_str(),
            1,
            database,
            &report
        ) == 0
    );
    assert(report.result.status == AEGIS_SCAN_ERROR);

    aegis_signature_db_destroy(database);

    std::error_code cleanup_error;
    fs::remove(path, cleanup_error);
    assert(!cleanup_error);

    return 0;
}
