#include <aegis/core.h>
#include <aegis/platform.h>
#include <aegis/file_type.h>
#include <aegis/scanner.h>

#include <cassert>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>

int main() {
    assert(std::strcmp(aegis_core_version(), "0.1.0") == 0);
    assert(aegis_core_is_initialized() == 0);

    assert(aegis_core_initialize() == AEGIS_STATUS_OK);
    assert(aegis_core_is_initialized() == 1);
    assert(
        aegis_core_initialize() == AEGIS_STATUS_ALREADY_INITIALIZED
    );

    assert(aegis_core_shutdown() == AEGIS_STATUS_OK);
    assert(aegis_core_is_initialized() == 0);
    assert(
        aegis_core_shutdown() == AEGIS_STATUS_NOT_INITIALIZED
    );

    const aegis_platform_info* platform = aegis_platform_get_info();
    assert(platform != nullptr);
    assert(platform->operating_system != AEGIS_OS_UNKNOWN);
    assert(platform->architecture != AEGIS_ARCH_UNKNOWN);
    assert(platform->os_name != nullptr);
    assert(platform->architecture_name != nullptr);

    aegis_system_info system{};
    assert(aegis_platform_get_system_info(&system) == 1);
    assert(system.hostname[0] != '\0');
    assert(system.os_version[0] != '\0');
    assert(system.processor_count > 0);
    assert(system.total_memory_bytes > 0);
    assert(aegis_platform_get_system_info(nullptr) == 0);

    const unsigned char pe_signature[] = {'M', 'Z'};
    const unsigned char elf_signature[] = {0x7F, 'E', 'L', 'F'};
    const unsigned char png_signature[] = {
        0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A
    };

    assert(
        aegis_identify_file(pe_signature, sizeof(pe_signature))
        == AEGIS_FILE_PE
    );
    assert(
        aegis_identify_file(elf_signature, sizeof(elf_signature))
        == AEGIS_FILE_ELF
    );
    assert(
        aegis_identify_file(png_signature, sizeof(png_signature))
        == AEGIS_FILE_PNG
    );
    assert(aegis_identify_file(nullptr, 0) == AEGIS_FILE_UNKNOWN);
    assert(
        std::strcmp(
            aegis_file_type_name(AEGIS_FILE_PDF),
            "PDF document"
        ) == 0
    );

    namespace fs = std::filesystem;
    const auto unique_id =
        std::chrono::steady_clock::now().time_since_epoch().count();
    const fs::path scan_path =
        fs::temp_directory_path() /
        ("aegis_core_smoke_" + std::to_string(unique_id) + ".bin");

    const std::string sample = "Aegis scanner foundation test";
    {
        std::ofstream output(scan_path, std::ios::binary);
        assert(output.is_open());
        output.write(
            sample.data(),
            static_cast<std::streamsize>(sample.size())
        );
        assert(output.good());
    }

    aegis_scan_report report{};
    assert(
        aegis_scan_file(
            scan_path.string().c_str(),
            1024,
            &report
        ) == 1
    );
    assert(report.result.status == AEGIS_SCAN_UNKNOWN);
    assert(report.result.bytes_scanned == sample.size());
    assert(report.file_type == AEGIS_FILE_UNKNOWN);

    assert(
        aegis_scan_file(
            scan_path.string().c_str(),
            1,
            &report
        ) == 0
    );
    assert(report.result.status == AEGIS_SCAN_ERROR);

    std::error_code cleanup_error;
    fs::remove(scan_path, cleanup_error);
    assert(!cleanup_error);

    return 0;
}
