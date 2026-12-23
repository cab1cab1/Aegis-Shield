#ifndef AEGIS_SCANNER_H
#define AEGIS_SCANNER_H

#include <aegis/scan_result.h>
#include <aegis/file_type.h>
#include <aegis/signature_db.h>
#include <aegis/static_analysis.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct aegis_scan_report {
    aegis_scan_result result;
    aegis_file_type file_type;
    aegis_executable_report executable;
} aegis_scan_report;

/*
 * Read and identify a file without a detection database.
 * Successful reads remain UNKNOWN; file type is not a safety verdict.
 */
int aegis_scan_file(
    const char* path,
    unsigned long long max_file_size,
    aegis_scan_report* out_report
);

/*
 * Scan a file against the supplied SHA-256 database.
 * A matching digest is THREAT. A non-matching digest is CLEAN only when
 * the database contains at least one signature, meaning "no match in this
 * database" rather than a guarantee that the file is safe. An empty or
 * absent database produces UNKNOWN.
 */
int aegis_scan_file_with_signatures(
    const char* path,
    unsigned long long max_file_size,
    const aegis_signature_db* database,
    aegis_scan_report* out_report
);

#ifdef __cplusplus
}
#endif

#endif
