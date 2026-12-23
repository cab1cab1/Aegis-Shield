#include <aegis/scanner.h>

#include <aegis/file_reader.h>
#include <aegis/sha256.h>
#include <aegis/static_analysis.h>

#include <cstdint>
#include <filesystem>
#include <limits>
#include <vector>

namespace {

void set_scan_error(
    aegis_scan_report* report,
    const char* description
) {
    aegis_scan_result_set(
        &report->result,
        AEGIS_SCAN_ERROR,
        0,
        0,
        description
    );
    report->file_type = AEGIS_FILE_UNKNOWN;
    report->executable = aegis_executable_report{};
}

int scan_file_impl(
    const char* path,
    unsigned long long max_file_size,
    const aegis_signature_db* database,
    aegis_scan_report* out_report
) {
    if (!out_report) {
        return 0;
    }

    try {
    aegis_scan_result_reset(&out_report->result);
    out_report->file_type = AEGIS_FILE_UNKNOWN;
    out_report->executable = aegis_executable_report{};

    if (!path || path[0] == '\0' || max_file_size == 0) {
        set_scan_error(
            out_report,
            "Invalid path, report, or maximum file size"
        );
        return 0;
    }

    std::error_code filesystem_error;
    const std::uintmax_t file_size =
        std::filesystem::file_size(path, filesystem_error);

    if (filesystem_error) {
        set_scan_error(out_report, "Could not determine file size");
        return 0;
    }

    if (file_size > max_file_size) {
        set_scan_error(out_report, "File exceeds the configured scan limit");
        return 0;
    }

    if (file_size > std::numeric_limits<std::size_t>::max()) {
        set_scan_error(out_report, "File is too large for this process");
        return 0;
    }

    std::vector<unsigned char> contents(
        static_cast<std::size_t>(file_size)
    );

    unsigned long long bytes_read = 0;
    const aegis_file_read_status read_status = aegis_read_file(
        path,
        contents.empty() ? nullptr : contents.data(),
        static_cast<unsigned long long>(contents.size()),
        &bytes_read
    );

    if (read_status != AEGIS_READ_OK) {
        set_scan_error(
            out_report,
            aegis_file_read_status_string(read_status)
        );
        return 0;
    }

    out_report->file_type = aegis_identify_file(
        contents.empty() ? nullptr : contents.data(),
        bytes_read
    );

    if (out_report->file_type == AEGIS_FILE_PE) {
        aegis_analyze_executable(
            contents.data(),
            bytes_read,
            &out_report->executable
        );
    }

    if (!database || aegis_signature_db_count(database) == 0) {
        aegis_scan_result_set(
            &out_report->result,
            AEGIS_SCAN_UNKNOWN,
            bytes_read,
            0,
            "File read and classified; no signatures are loaded"
        );
        return 1;
    }

    unsigned char digest[AEGIS_SHA256_SIZE]{};
    if (!aegis_sha256(
        contents.empty() ? nullptr : contents.data(),
        bytes_read,
        digest
    )) {
        set_scan_error(out_report, "Could not calculate SHA-256 digest");
        return 0;
    }

    char threat_name[129]{};
    const int match = aegis_signature_db_find(
        database,
        digest,
        threat_name,
        sizeof(threat_name)
    );

    if (match < 0) {
        set_scan_error(out_report, "Signature database lookup failed");
        return 0;
    }

    if (match == 1) {
        aegis_scan_result_set(
            &out_report->result,
            AEGIS_SCAN_THREAT,
            bytes_read,
            1,
            threat_name
        );
        return 1;
    }

    aegis_scan_result_set(
        &out_report->result,
        AEGIS_SCAN_CLEAN,
        bytes_read,
        0,
        "No match in the configured SHA-256 signature database"
    );
    return 1;
    } catch (...) {
        set_scan_error(out_report, "Unexpected scanner failure");
        return 0;
    }
}

}

extern "C" {

int aegis_scan_file(
    const char* path,
    unsigned long long max_file_size,
    aegis_scan_report* out_report
) {
    return scan_file_impl(path, max_file_size, nullptr, out_report);
}

int aegis_scan_file_with_signatures(
    const char* path,
    unsigned long long max_file_size,
    const aegis_signature_db* database,
    aegis_scan_report* out_report
) {
    return scan_file_impl(path, max_file_size, database, out_report);
}

}
