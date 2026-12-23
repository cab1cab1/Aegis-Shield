#ifndef AEGIS_SIGNATURE_DB_H
#define AEGIS_SIGNATURE_DB_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct aegis_signature_db aegis_signature_db;

/* Create an empty in-memory SHA-256 signature database. */
aegis_signature_db* aegis_signature_db_create(void);
void aegis_signature_db_destroy(aegis_signature_db* database);

/*
 * Add a 64-character hexadecimal SHA-256 digest and a printable threat name.
 * Returns 1 on success and 0 for invalid input or a duplicate digest.
 */
int aegis_signature_db_add(
    aegis_signature_db* database,
    const char* sha256_hex,
    const char* threat_name
);

/*
 * Load a text database atomically. Each non-empty, non-comment line must be:
 * <64 hexadecimal SHA-256 characters><TAB><printable threat name>
 * A malformed file leaves the existing database unchanged.
 */
int aegis_signature_db_load_file(
    aegis_signature_db* database,
    const char* path
);

/*
 * Return 1 for a match, 0 when absent, and -1 for invalid arguments or
 * an output buffer that is too small. A successful match copies a
 * null-terminated threat name to out_name.
 */
int aegis_signature_db_find(
    const aegis_signature_db* database,
    const unsigned char digest[32],
    char* out_name,
    unsigned long long out_name_capacity
);

unsigned long long aegis_signature_db_count(
    const aegis_signature_db* database
);

#ifdef __cplusplus
}
#endif

#endif
