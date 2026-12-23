#include <aegis/scanner.h>

#include <aegis/file_reader.h>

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
}

}

extern "C" {

int aegis_scan_file(
    const char* path,
    unsigned long long max_file_size,
    aegis_scan_report* out_report
) {
    if (!out_report) {
        return 0;
    }

    aegis_scan_result_reset(&out_report->result);
    out_report->file_type = AEGIS_FILE_UNKNOWN;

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

    if (
        file_size > std::numeric_limits<std::size_t>::max() ||
        file_size > static_cast<std::uintmax_t>(
            std::numeric_limits<unsigned long long>::max()
        )
    ) {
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

    // File-format identification is not malware detection. Until a detection
    // engine is configured, successful reads must remain UNKNOWN, not CLEAN.
    aegis_scan_result_set(
        &out_report->result,
        AEGIS_SCAN_UNKNOWN,
        bytes_read,
        0,
        "File read and classified; no detection engine is configured"
    );

    return 1;
}

}
