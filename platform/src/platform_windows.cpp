#include <aegis/platform.h>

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

}
