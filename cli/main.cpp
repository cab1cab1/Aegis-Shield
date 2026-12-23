#include <aegis/scanner.h>
#include <aegis/signature_db.h>

#include <charconv>
#include <iostream>
#include <string>
#include <string_view>

namespace {

constexpr unsigned long long default_max_file_size =
    64ULL * 1024ULL * 1024ULL;

struct options {
    std::string database_path;
    std::string file_path;
    unsigned long long max_file_size = default_max_file_size;
    bool json = false;
};

void print_usage(std::ostream& output) {
    output
        << "Aegis Shield - defensive file scanner\n"
        << "\n"
        << "Usage:\n"
        << "  aegis scan --database <file> [options] <target-file>\n"
        << "\n"
        << "Options:\n"
        << "  --database <file>  Load a local SHA-256 signature database\n"
        << "  --max-size <bytes> Maximum target size (default: 67108864)\n"
        << "  --json             Emit a machine-readable JSON report\n"
        << "  --help             Show this help text\n"
        << "\n"
        << "A CLEAN result means no exact hash matched the loaded database;\n"
        << "it is not a guarantee that the file is safe.\n";
}

bool parse_options(int argc, char** argv, options& parsed) {
    if (argc < 2 || std::string_view(argv[1]) != "scan") {
        return false;
    }

    for (int i = 2; i < argc; ++i) {
        const std::string_view argument(argv[i]);

        if (argument == "--help") {
            print_usage(std::cout);
            return true;
        }

        if (argument == "--json") {
            parsed.json = true;
            continue;
        }

        if (argument == "--database" || argument == "--max-size") {
            if (i + 1 >= argc) {
                return false;
            }

            const std::string value(argv[++i]);
            if (argument == "--database") {
                if (!parsed.database_path.empty()) return false;
                parsed.database_path = value;
            } else {
                unsigned long long limit = 0;
                const char* begin = value.data();
                const char* end = begin + value.size();
                const auto result = std::from_chars(begin, end, limit);

                if (result.ec != std::errc{} ||
                    result.ptr != end ||
                    limit == 0) {
                    return false;
                }

                parsed.max_file_size = limit;
            }
            continue;
        }

        if (!argument.empty() && argument[0] == '-') {
            return false;
        }

        if (!parsed.file_path.empty()) {
            return false;
        }

        parsed.file_path = std::string(argument);
    }

    return !parsed.database_path.empty() && !parsed.file_path.empty();
}

std::string json_escape(std::string_view value) {
    std::string escaped;
    escaped.reserve(value.size() + 8U);

    for (unsigned char character : value) {
        switch (character) {
            case '"': escaped += "\\\""; break;
            case '\\': escaped += "\\\\"; break;
            case '\n': escaped += "\\n"; break;
            case '\r': escaped += "\\r"; break;
            case '\t': escaped += "\\t"; break;
            default:
                if (character < 0x20U) {
                    escaped += '?';
                } else {
                    escaped += static_cast<char>(character);
                }
                break;
        }
    }

    return escaped;
}

void print_report(const aegis_scan_report& report, bool json) {
    const char* status = aegis_scan_status_string(report.result.status);
    const char* file_type = aegis_file_type_name(report.file_type);
    const bool has_executable = report.executable.format == AEGIS_EXECUTABLE_PE || report.executable.format == AEGIS_EXECUTABLE_ELF;

    if (json) {
        std::cout
            << "{\n"
            << "  \"status\": \"" << json_escape(status) << "\",\n"
            << "  \"file_type\": \"" << json_escape(file_type) << "\",\n"
            << "  \"bytes_scanned\": " << report.result.bytes_scanned << ",\n"
            << "  \"detections\": " << report.result.detections << ",\n"
            << "  \"description\": \"" << json_escape(report.result.description) << "\",\n"
            << "  \"executable_analysis\": ";
        if (has_executable) {
            std::cout
                << "{\"architecture\":\""
                << aegis_executable_architecture_name(report.executable.architecture)
                << "\",\"bits\":" << report.executable.bits
                << ",\"sections\":" << report.executable.section_count
                << ",\"entry_point\":" << report.executable.entry_point
                << ",\"warning_flags\":" << report.executable.warnings
                << ",\"heuristic_score\":" << report.executable.heuristic_score
                << "}";
        } else {
            std::cout << "null";
        }
        std::cout << "\n}\n";
        return;
    }

    std::cout
        << "Status: " << status << '\n'
        << "File type: " << file_type << '\n'
        << "Bytes scanned: " << report.result.bytes_scanned << '\n'
        << "Detections: " << report.result.detections << '\n'
        << "Details: " << report.result.description << '\n';

    if (has_executable) {
        std::cout
            << "Executable architecture: "
            << aegis_executable_architecture_name(report.executable.architecture) << '\n'
            << "Executable bits: " << report.executable.bits << '\n'
            << "Sections: " << report.executable.section_count << '\n'
            << "Entry point: " << report.executable.entry_point << '\n'
            << "Structural warning flags: " << report.executable.warnings << '\n'
            << "Heuristic score: " << report.executable.heuristic_score << '\n';
    }
}

int exit_code(aegis_scan_status status) {
    switch (status) {
        case AEGIS_SCAN_CLEAN:
            return 0;
        case AEGIS_SCAN_THREAT:
        case AEGIS_SCAN_SUSPICIOUS:
            return 1;
        case AEGIS_SCAN_ERROR:
            return 2;
        case AEGIS_SCAN_UNKNOWN:
        default:
            return 3;
    }
}

}

int main(int argc, char** argv) {
    options parsed;
    if (!parse_options(argc, argv, parsed)) {
        print_usage(std::cerr);
        return 2;
    }

    if (parsed.database_path.empty() || parsed.file_path.empty()) {
        return 0; // --help was requested.
    }

    aegis_signature_db* database = aegis_signature_db_create();
    if (!database) {
        std::cerr << "Could not create signature database.\n";
        return 2;
    }

    if (!aegis_signature_db_load_file(
        database,
        parsed.database_path.c_str()
    )) {
        std::cerr << "Could not load signature database: "
                  << parsed.database_path << '\n';
        aegis_signature_db_destroy(database);
        return 2;
    }

    aegis_scan_report report{};
    const int scanned = aegis_scan_file_with_signatures(
        parsed.file_path.c_str(),
        parsed.max_file_size,
        database,
        &report
    );

    if (!scanned && report.result.status != AEGIS_SCAN_ERROR) {
        std::cerr << "Scanner failed without an error result.\n";
        aegis_signature_db_destroy(database);
        return 2;
    }

    print_report(report, parsed.json);
    const int result = exit_code(report.result.status);
    aegis_signature_db_destroy(database);
    return result;
}
