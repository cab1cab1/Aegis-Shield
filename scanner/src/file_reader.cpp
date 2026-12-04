#include <aegis/file_reader.h>

#include <fstream>
#include <limits>

extern "C" {

aegis_file_read_status aegis_read_file(
    const char* path,
    unsigned char* buffer,
    unsigned long long capacity,
    unsigned long long* out_size
) {
    if (out_size) {
        *out_size = 0;
    }

    if (!path || path[0] == '\0' || !out_size) {
        return AEGIS_READ_INVALID_ARGUMENT;
    }

    if (capacity > 0 && !buffer) {
        return AEGIS_READ_INVALID_ARGUMENT;
    }

    if (
        capacity >
        static_cast<unsigned long long>(
            std::numeric_limits<std::streamsize>::max()
        )
    ) {
        return AEGIS_READ_INVALID_ARGUMENT;
    }

    std::ifstream file(path, std::ios::binary);

    if (!file.is_open()) {
        return AEGIS_READ_OPEN_FAILED;
    }

    if (capacity > 0) {
        file.read(
            reinterpret_cast<char*>(buffer),
            static_cast<std::streamsize>(capacity)
        );

        *out_size =
            static_cast<unsigned long long>(file.gcount());
    }

    if (file.bad()) {
        *out_size = 0;
        return AEGIS_READ_IO_ERROR;
    }

    if (file.peek() != std::ifstream::traits_type::eof()) {
        return AEGIS_READ_BUFFER_TOO_SMALL;
    }

    if (file.bad()) {
        *out_size = 0;
        return AEGIS_READ_IO_ERROR;
    }

    return AEGIS_READ_OK;
}

const char* aegis_file_read_status_string(
    aegis_file_read_status status
) {
    switch (status) {
        case AEGIS_READ_OK:
            return "Success";

        case AEGIS_READ_INVALID_ARGUMENT:
            return "Invalid argument";

        case AEGIS_READ_OPEN_FAILED:
            return "Could not open file";

        case AEGIS_READ_BUFFER_TOO_SMALL:
            return "Buffer too small";

        case AEGIS_READ_IO_ERROR:
            return "File read error";

        default:
            return "Unknown read status";
    }
}

}