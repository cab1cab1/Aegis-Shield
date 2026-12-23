#ifndef AEGIS_STATIC_ANALYSIS_H
#define AEGIS_STATIC_ANALYSIS_H
#ifdef __cplusplus
extern "C" {
#endif
typedef enum aegis_executable_format { AEGIS_EXECUTABLE_NONE = 0, AEGIS_EXECUTABLE_PE, AEGIS_EXECUTABLE_ELF } aegis_executable_format;
typedef enum aegis_executable_architecture { AEGIS_EXEC_ARCH_UNKNOWN = 0, AEGIS_EXEC_ARCH_X86, AEGIS_EXEC_ARCH_X86_64, AEGIS_EXEC_ARCH_ARM, AEGIS_EXEC_ARCH_ARM64, AEGIS_EXEC_ARCH_RISCV32, AEGIS_EXEC_ARCH_RISCV64 } aegis_executable_architecture;
enum {
 AEGIS_ANALYSIS_WARNING_NONE = 0,
 AEGIS_ANALYSIS_WARNING_NO_SECTIONS = 1U << 0,
 AEGIS_ANALYSIS_WARNING_TRUNCATED_SECTION_TABLE = 1U << 1,
 AEGIS_ANALYSIS_WARNING_SECTION_OUT_OF_BOUNDS = 1U << 2,
 AEGIS_ANALYSIS_WARNING_NO_EXECUTABLE_SECTION = 1U << 3,
 AEGIS_ANALYSIS_WARNING_ENTRYPOINT_NOT_EXECUTABLE = 1U << 4,
 AEGIS_ANALYSIS_WARNING_OPTIONAL_HEADER = 1U << 5,
 AEGIS_ANALYSIS_WARNING_INVALID_HEADER = 1U << 6,
 AEGIS_ANALYSIS_WARNING_TRUNCATED_PROGRAM_TABLE = 1U << 7,
 AEGIS_ANALYSIS_WARNING_SEGMENT_OUT_OF_BOUNDS = 1U << 8
};
typedef struct aegis_executable_report {
 aegis_executable_format format;
 aegis_executable_architecture architecture;
 unsigned int bits;
 unsigned int section_count;
 unsigned int warnings;
 unsigned int heuristic_score;
 unsigned long long entry_point;
} aegis_executable_report;
int aegis_analyze_executable(const unsigned char* data, unsigned long long size, aegis_executable_report* out_report);
const char* aegis_executable_architecture_name(aegis_executable_architecture architecture);
#ifdef __cplusplus
}
#endif
#endif