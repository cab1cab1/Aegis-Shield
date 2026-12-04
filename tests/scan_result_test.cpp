#include <aegis/scan_result.h>

#include <cassert>
#include <cstring>

int main() {
    aegis_scan_result result{};

    // Reset produces an unknown result.
    aegis_scan_result_reset(&result);

    assert(result.status == AEGIS_SCAN_UNKNOWN);
    assert(result.bytes_scanned == 0);
    assert(result.detections == 0);

    // Set a clean result.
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

    // A clean result cannot report detections.
    assert(
        aegis_scan_result_set(
            &result,
            AEGIS_SCAN_CLEAN,
            1024,
            1,
            "Invalid combination"
        ) == 0
    );

    // Suspicious result.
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

    // Threat result.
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

    // Invalid arguments.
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

    assert(
        aegis_scan_status_string(AEGIS_SCAN_ERROR) != nullptr
    );

    return 0;
}