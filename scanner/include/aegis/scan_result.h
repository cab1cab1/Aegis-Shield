#ifndef AEGIS_SCAN_RESULT_H
#define AEGIS_SCAN_RESULT_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum aegis_scan_status {
    AEGIS_SCAN_CLEAN = 0,
    AEGIS_SCAN_SUSPICIOUS,
    AEGIS_SCAN_THREAT,
    AEGIS_SCAN_ERROR,
    AEGIS_SCAN_UNKNOWN
} aegis_scan_status;

typedef struct aegis_scan_result {
    aegis_scan_status status;
    unsigned long long bytes_scanned;
    unsigned int detections;
    char description[256];
} aegis_scan_result;

void aegis_scan_result_reset(
    aegis_scan_result* result
);

int aegis_scan_result_set(
    aegis_scan_result* result,
    aegis_scan_status status,
    unsigned long long bytes_scanned,
    unsigned int detections,
    const char* description
);

const char* aegis_scan_status_string(
    aegis_scan_status status
);

#ifdef __cplusplus
}
#endif

#endif