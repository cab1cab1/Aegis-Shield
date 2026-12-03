#include <aegis/platform.h>
#include <sys/utsname.h>
#include <sys/sysinfo.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>

namespace {

#if defined(__x86_64__)
constexpr aegis_platform_arch architecture = AEGIS_ARCH_X86_64;
constexpr const char* architecture_name = "x86_64";

#elif defined(__i386__)
constexpr aegis_platform_arch architecture = AEGIS_ARCH_X86;
constexpr const char* architecture_name = "x86";

#elif defined(__aarch64__)
constexpr aegis_platform_arch architecture = AEGIS_ARCH_ARM64;
constexpr const char* architecture_name = "ARM64";

#elif defined(__arm__)
constexpr aegis_platform_arch architecture = AEGIS_ARCH_ARM;
constexpr const char* architecture_name = "ARM";

#else
constexpr aegis_platform_arch architecture = AEGIS_ARCH_UNKNOWN;
constexpr const char* architecture_name = "Unknown";
#endif

const aegis_platform_info platform_info = {
    AEGIS_OS_LINUX,
    architecture,
    "Linux",
    architecture_name,
    '/',
    ':'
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

    if (gethostname(
        out_info->hostname,
        sizeof(out_info->hostname) - 1
    ) != 0) {
        return 0;
    }

    struct utsname system_info{};

    if (uname(&system_info) != 0) {
        return 0;
    }

    std::snprintf(
        out_info->os_version,
        sizeof(out_info->os_version),
        "%s %s",
        system_info.sysname,
        system_info.release
    );

    long processors = sysconf(_SC_NPROCESSORS_ONLN);

    if (processors > 0) {
        out_info->processor_count =
            static_cast<unsigned int>(processors);
    }

    struct sysinfo memory_info{};

    if (sysinfo(&memory_info) == 0) {
        out_info->total_memory_bytes =
            static_cast<unsigned long long>(
                memory_info.totalram
            ) * memory_info.mem_unit;
    }

    return 1;
}


}
