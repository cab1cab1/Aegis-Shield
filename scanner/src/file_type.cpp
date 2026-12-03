#include <aegis/file_type.h>

#include <cstring>

extern "C" {

aegis_file_type aegis_identify_file(
    const unsigned char* data,
    unsigned long long size
) {
    if (!data || size < 2) {
        return AEGIS_FILE_UNKNOWN;
    }

    // Windows PE executable
    if (
        size >= 2 &&
        data[0] == 'M' &&
        data[1] == 'Z'
    ) {
        return AEGIS_FILE_PE;
    }

    // Linux ELF executable
    if (
        size >= 4 &&
        data[0] == 0x7F &&
        data[1] == 'E' &&
        data[2] == 'L' &&
        data[3] == 'F'
    ) {
        return AEGIS_FILE_ELF;
    }

    // ZIP archive
    if (
        size >= 4 &&
        data[0] == 'P' &&
        data[1] == 'K' &&
        (
            (data[2] == 0x03 && data[3] == 0x04) ||
            (data[2] == 0x05 && data[3] == 0x06) ||
            (data[2] == 0x07 && data[3] == 0x08)
        )
    ) {
        return AEGIS_FILE_ZIP;
    }

    // PNG image
    const unsigned char png_signature[] = {
        0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A
    };

    if (
        size >= sizeof(png_signature) &&
        std::memcmp(data, png_signature, sizeof(png_signature)) == 0
    ) {
        return AEGIS_FILE_PNG;
    }

    // JPEG image
    if (
        size >= 3 &&
        data[0] == 0xFF &&
        data[1] == 0xD8 &&
        data[2] == 0xFF
    ) {
        return AEGIS_FILE_JPEG;
    }

    // PDF document
    if (
        size >= 5 &&
        data[0] == '%' &&
        data[1] == 'P' &&
        data[2] == 'D' &&
        data[3] == 'F' &&
        data[4] == '-'
    ) {
        return AEGIS_FILE_PDF;
    }

    return AEGIS_FILE_UNKNOWN;
}

const char* aegis_file_type_name(
    aegis_file_type type
) {
    switch (type) {
        case AEGIS_FILE_PE:      return "PE executable";
        case AEGIS_FILE_ELF:     return "ELF executable";
        case AEGIS_FILE_ZIP:     return "ZIP archive";
        case AEGIS_FILE_PNG:     return "PNG image";
        case AEGIS_FILE_JPEG:    return "JPEG image";
        case AEGIS_FILE_PDF:     return "PDF document";
        default:                 return "Unknown";
    }
}

}