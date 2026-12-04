#include <aegis/scan_result.h>

#include <cstring>

extern "C" {

void aegis_scan_result_reset(
    aegis_scan_result* result
) {
    if (!result) {
        return;
    }

    std::memset(result, 0, sizeof(*result));
    result->status = AEGIS_SCAN_UNKNOWN;
}

int aegis_scan_result_set(
    aegis_scan_result* result,
    aegis_scan_status status,
    unsigned long long bytes_scanned,
    unsigned int detections,
    const char* description
) {
    if (!result || status < AEGIS_SCAN_CLEAN ||
        status > AEGIS_SCAN_UNKNOWN) {
        return 0;
    }

    if (detections > 0 && status == AEGIS_SCAN_CLEAN) {
        return 0;
    }

    aegis_scan_result_reset(result);

    result->status = status;
    result->bytes_scanned = bytes_scanned;
    result->detections = detections;

    if (description) {
        std::strncpy(
            result->description,
            description,
            sizeof(result->description) - 1
        );

        result->description[
            sizeof(result->description) - 1
        ] = '\0';
    }

    return 1;
}

const char* aegis_scan_status_string(
    aegis_scan_status status
) {
    switch (status) {
        case AEGIS_SCAN_CLEAN:
            return "Clean";

        case AEGIS_SCAN_SUSPICIOUS:
            return "Suspicious";

        case AEGIS_SCAN_THREAT:
            return "Threat detected";

        case AEGIS_SCAN_ERROR:
            return "Scan error";

        case AEGIS_SCAN_UNKNOWN:
            return "Unknown";

        default:
            return "Invalid status";
    }
}

}