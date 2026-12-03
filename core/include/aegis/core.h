#ifndef AEGIS_CORE_H
#define AEGIS_CORE_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum aegis_status {
    AEGIS_STATUS_OK = 0,
    AEGIS_STATUS_ALREADY_INITIALIZED,
    AEGIS_STATUS_NOT_INITIALIZED,
    AEGIS_STATUS_INVALID_ARGUMENT,
    AEGIS_STATUS_INTERNAL_ERROR
} aegis_status;

const char* aegis_core_version(void);

aegis_status aegis_core_initialize(void);

aegis_status aegis_core_shutdown(void);

int aegis_core_is_initialized(void);

const char* aegis_status_string(aegis_status status);

#ifdef __cplusplus
}
#endif

#endif
