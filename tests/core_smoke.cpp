#include <aegis/core.h>
#include <aegis/platform.h>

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

  
    aegis_system_info system{};

    assert(
        aegis_platform_get_system_info(&system) == 1
    );

    assert(system.hostname[0] != '\0');
    assert(system.os_version[0] != '\0');
    assert(system.processor_count > 0);
    assert(system.total_memory_bytes > 0);

    assert(
        aegis_platform_get_system_info(nullptr) == 0
    );
```

This checks that the platform provider actually returns usable information.

## 7. Expected output

The system information should look conceptually like this:

<box border radius="lg" padding={3} gap={2}>
  **Aegis System Information**
  <divider color="subtle"/>
  <row justify="between">
    <text color="secondary" size="sm">Hostname</text>
    **Your computer**
  </row>
  <row justify="between">
    <text color="secondary" size="sm">Operating system</text>
    **Windows / Linux**
  </row>
  <row justify="between">
    <text color="secondary" size="sm">Processor count</text>
    **Detected automatically**
  </row>
  <row justify="between">
    <text color="secondary" size="sm">Physical memory</text>
    **Detected automatically**
  </row>
  <caption color="secondary">Illustrative output fields, not live readings.</caption>
</box>

## 8. Compile and test

Linux:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Windows:

```powershell
cmake -S . -B build
cmake --build build --config Debug --parallel
ctest --test-dir build -C Debug --output-on-failure
```

Remember, testing on Linux only verifies the Linux implementation. We'll need a Windows build to verify the Windows implementation.

## 9. Commit

<box border radius="lg" padding={3} gap={2}>
  **Commit 004**
  <title size="lg">Implement Aegis System Information Provider</title>
  <text color="secondary" size="xs">5 files · 4 modifications and 1 test modification</text>
  <button block variant="outline" onClick={() => GenUI.copy("004 — Implement Aegis System Information Provider")}>
    <icon name="copy" size="xs"/> Copy commit message
  </button>
</box>

---

## What's coming in Commit 005?

**Aegis Hardware & Environment Detection**

We'll expand beyond basic system information:

- CPU vendor and processor identification.
- Logical and physical processor information where available.
- Memory availability.
- OS environment detection.
- Architecture capabilities.

And eventually, Python will enter the project for auxiliary analysis and testing tools.

Let's get Commit 004 compiling first!

    return 0;
}
