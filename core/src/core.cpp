#include <aegis/core.h>

#include <atomic>

#ifndef AEGIS_VERSION
#define AEGIS_VERSION "0.1.0"
#endif

namespace {

std::atomic_bool initialized{false};

}

extern "C" {

const char* aegis_core_version(void) {
    return AEGIS_VERSION;
}

aegis_status aegis_core_initialize(void) {
    bool expected = false;

    if (!initialized.compare_exchange_strong(expected, true)) {
        return AEGIS_STATUS_ALREADY_INITIALIZED;
    }

    return AEGIS_STATUS_OK;
}

aegis_status aegis_core_shutdown(void) {
    bool expected = true;

    if (!initialized.compare_exchange_strong(expected, false)) {
        return AEGIS_STATUS_NOT_INITIALIZED;
    }

    return AEGIS_STATUS_OK;
}

int aegis_core_is_initialized(void) {
    return initialized.load() ? 1 : 0;
}

const char* aegis_status_string(aegis_status status) {
    switch (status) {
        case AEGIS_STATUS_OK:
            return "Success";

        case AEGIS_STATUS_ALREADY_INITIALIZED:
            return "Already initialized";

        case AEGIS_STATUS_NOT_INITIALIZED:
            return "Not initialized";

        case AEGIS_STATUS_INVALID_ARGUMENT:
            return "Invalid argument";

        case AEGIS_STATUS_INTERNAL_ERROR:
            return "Internal error";

        default:
            return "Unknown status";
    }
}

}
