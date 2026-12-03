#ifndef AEGIS_PLATFORM_H
#define AEGIS_PLATFORM_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum aegis_platform_os {
    AEGIS_OS_UNKNOWN = 0,
    AEGIS_OS_WINDOWS,
    AEGIS_OS_LINUX
} aegis_platform_os;

typedef enum aegis_platform_arch {
    AEGIS_ARCH_UNKNOWN = 0,
    AEGIS_ARCH_X86,
    AEGIS_ARCH_X86_64,
    AEGIS_ARCH_ARM,
    AEGIS_ARCH_ARM64
} aegis_platform_arch;

typedef struct aegis_platform_info {
    aegis_platform_os operating_system;
    aegis_platform_arch architecture;

    const char* os_name;
    const char* architecture_name;

    char path_separator;
    char path_list_separator;
} aegis_platform_info;

const aegis_platform_info* aegis_platform_get_info(void);

#ifdef __cplusplus
  
#define AEGIS_HOSTNAME_MAX 256
#define AEGIS_OS_VERSION_MAX 128

typedef struct aegis_system_info {
    char hostname[AEGIS_HOSTNAME_MAX];
    char os_version[AEGIS_OS_VERSION_MAX];

    unsigned int processor_count;

    unsigned long long total_memory_bytes;
} aegis_system_info;

int aegis_platform_get_system_info(
    aegis_system_info* out_info
);
}
#endif

#endif
