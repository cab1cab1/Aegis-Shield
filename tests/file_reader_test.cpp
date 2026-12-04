#include <aegis/file_reader.h>

#include <cassert>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>

int main() {
    namespace fs = std::filesystem;

    const auto unique_id =
        std::chrono::steady_clock::now()
            .time_since_epoch()
            .count();

    const fs::path path =
        fs::temp_directory_path() /
        ("aegis_reader_test_" +
         std::to_string(unique_id) + ".bin");

    const std::string contents = "Aegis-Shield test data";

    {
        std::ofstream output(path, std::ios::binary);

        assert(output.is_open());

        output.write(
            contents.data(),
            static_cast<std::streamsize>(contents.size())
        );

        assert(output.good());
    }

    unsigned char buffer[128]{};
    unsigned long long bytes_read = 0;

    // Successful read.
    assert(
        aegis_read_file(
            path.string().c_str(),
            buffer,
            sizeof(buffer),
            &bytes_read
        ) == AEGIS_READ_OK
    );

    assert(bytes_read == contents.size());

    assert(
        std::string(
            reinterpret_cast<char*>(buffer),
            static_cast<std::size_t>(bytes_read)
        ) == contents
    );

    // Buffer too small.
    unsigned char small_buffer[4]{};

    assert(
        aegis_read_file(
            path.string().c_str(),
            small_buffer,
            sizeof(small_buffer),
            &bytes_read
        ) == AEGIS_READ_BUFFER_TOO_SMALL
    );

    // Invalid arguments.
    assert(
        aegis_read_file(
            nullptr,
            buffer,
            sizeof(buffer),
            &bytes_read
        ) == AEGIS_READ_INVALID_ARGUMENT
    );

    assert(
        aegis_read_file(
            path.string().c_str(),
            nullptr,
            sizeof(buffer),
            &bytes_read
        ) == AEGIS_READ_INVALID_ARGUMENT
    );

    // Missing file.
    assert(
        aegis_read_file(
            "aegis_nonexistent_test_file.bin",
            buffer,
            sizeof(buffer),
            &bytes_read
        ) == AEGIS_READ_OPEN_FAILED
    );

    std::error_code error;
    fs::remove(path, error);

    assert(!error);

    return 0;
}