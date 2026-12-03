#ifndef AEGIS_FILE_TYPE_H
#define AEGIS_FILE_TYPE_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum aegis_file_type {
    AEGIS_FILE_UNKNOWN = 0,
    AEGIS_FILE_PE,
    AEGIS_FILE_ELF,
    AEGIS_FILE_ZIP,
    AEGIS_FILE_PNG,
    AEGIS_FILE_JPEG,
    AEGIS_FILE_PDF
} aegis_file_type;

aegis_file_type aegis_identify_file(
    const unsigned char* data,
    unsigned long long size
);

const char* aegis_file_type_name(
    aegis_file_type type
);

#ifdef __cplusplus
}
#endif

#endif