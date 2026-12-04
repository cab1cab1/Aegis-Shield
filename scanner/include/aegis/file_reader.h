#ifndef AEGIS_FILE_READER_H
#define AEGIS_FILE_READER_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum aegis_file_read_status {
    AEGIS_READ_OK = 0,
    AEGIS_READ_INVALID_ARGUMENT,
    AEGIS_READ_OPEN_FAILED,
    AEGIS_READ_BUFFER_TOO_SMALL,
    AEGIS_READ_IO_ERROR
} aegis_file_read_status;

aegis_file_read_status aegis_read_file(
    const char* path,
    unsigned char* buffer,
    unsigned long long capacity,
    unsigned long long* out_size
);

const char* aegis_file_read_status_string(
    aegis_file_read_status status
);

#ifdef __cplusplus
}
#endif

#endif