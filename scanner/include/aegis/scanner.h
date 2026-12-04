#ifndef AEGIS_SCANNER_H
#define AEGIS_SCANNER_H

#include <aegis/scan_result.h>
#include <aegis/file_type.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct aegis_scan_report {
    aegis_scan_result result;
    aegis_file_type file_type;
} aegis_scan_report;

int aegis_scan_file(
    const char* path,
    unsigned long long max_file_size,
    aegis_scan_report* out_report
);

#ifdef __cplusplus
}
#endif

#endif