#include <aegis/core.h>

#include <cassert>
#include <cstring>

int main() {
    assert(std::strcmp(
        aegis_core_version(), "0.1.0"
    ) == 0);

    assert(aegis_core_is_initialized() == 0);

    assert(
        aegis_core_initialize() == AEGIS_STATUS_OK
    );

    assert(aegis_core_is_initialized() == 1);

    assert(
        aegis_core_initialize()
        == AEGIS_STATUS_ALREADY_INITIALIZED
    );

    assert(
        aegis_core_shutdown() == AEGIS_STATUS_OK
    );

    assert(aegis_core_is_initialized() == 0);

    assert(
        aegis_core_shutdown()
        == AEGIS_STATUS_NOT_INITIALIZED
    );

    return 0;
}
