#include <aegis/platform.h>

#include <windows.h>
#include <winreg.h>
#include <cstdio>
#include <cstring>

namespace {

#if defined(_M_X64) || defined(__x86_64__)
constexpr aegis_platform_arch architecture = AEGIS_ARCH_X86_64;
constexpr const char* architecture_name = "x86_64";

#elif defined(_M_IX86) || defined(__i386__)
constexpr aegis_platform_arch architecture = AEGIS_ARCH_X86;
constexpr const char* architecture_name = "x86";

#elif defined(_M_ARM64) || defined(__aarch64__)
constexpr aegis_platform_arch architecture = AEGIS_ARCH_ARM64;
constexpr const char* architecture_name = "ARM64";

#elif defined(_M_ARM) || defined(__arm__)
constexpr aegis_platform_arch architecture = AEGIS_ARCH_ARM;
constexpr const char* architecture_name = "ARM";

#else
constexpr aegis_platform_arch architecture = AEGIS_ARCH_UNKNOWN;
constexpr const char* architecture_name = "Unknown";
#endif

const aegis_platform_info platform_info = {
    AEGIS_OS_WINDOWS,
    architecture,
    "Windows",
    architecture_name,
    '\\',
    ';'
};

}

extern "C" {

const aegis_platform_info* aegis_platform_get_info(void) {
    return &platform_info;
}

  
int aegis_platform_get_system_info(
    aegis_system_info* out_info
) {
    if (!out_info) {
        return 0;
    }

    std::memset(out_info, 0, sizeof(*out_info));

    DWORD hostname_size = AEGIS_HOSTNAME_MAX;

    if (!GetComputerNameA(
        out_info->hostname,
        &hostname_size
    )) {
        return 0;
    }

    SYSTEM_INFO system_info{};
    GetSystemInfo(&system_info);

    out_info->processor_count =
        system_info.dwNumberOfProcessors;

    MEMORYSTATUSEX memory_info{};
    memory_info.dwLength = sizeof(memory_info);

    if (GlobalMemoryStatusEx(&memory_info)) {
        out_info->total_memory_bytes =
            memory_info.ullTotalPhys;
    }

    char product_name[96]{};
    char display_version[32]{};

    DWORD product_size = sizeof(product_name);
    DWORD version_size = sizeof(display_version);

    RegGetValueA(
        HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
        "ProductName",
        RRF_RT_REG_SZ,
        nullptr,
        product_name,
        &product_size
    );

    RegGetValueA(
        HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
        "DisplayVersion",
        RRF_RT_REG_SZ,
        nullptr,
        display_version,
        &version_size
    );

    std::snprintf(
        out_info->os_version,
        sizeof(out_info->os_version),
        "%s %s",
        product_name,
        display_version
    );

    return 1;
}
}
