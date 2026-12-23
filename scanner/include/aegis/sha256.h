#ifndef AEGIS_SHA256_H
#define AEGIS_SHA256_H

#ifdef __cplusplus
extern "C" {
#endif

#define AEGIS_SHA256_SIZE 32

/*
 * Compute the SHA-256 digest of an in-memory byte range.
 *
 * A null data pointer is valid only when size is zero. The caller must
 * provide a 32-byte output buffer. Returns 1 on success and 0 on invalid
 * arguments or an input length that cannot be represented in SHA-256.
 */
int aegis_sha256(
    const unsigned char* data,
    unsigned long long size,
    unsigned char out_digest[AEGIS_SHA256_SIZE]
);

#ifdef __cplusplus
}
#endif

#endif
