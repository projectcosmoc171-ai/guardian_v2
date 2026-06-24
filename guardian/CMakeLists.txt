cmake_minimum_required(VERSION 3.14)
project(guardian LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ── Common source files (compiled on every platform) ─────────────────────────
set(COMMON_SRC
    src/main.cpp
    src/utils.cpp
    src/sha256.cpp
    src/scanner.cpp
    src/integrity.cpp
    src/remediation.cpp
)

# ── Platform-specific source ──────────────────────────────────────────────────
if(WIN32)
    list(APPEND COMMON_SRC platform/windows/checks.cpp)
    set(PLATFORM_LIBS iphlpapi ws2_32 psapi advapi32)
    add_compile_definitions(GUARDIAN_WINDOWS=1)
elseif(APPLE)
    list(APPEND COMMON_SRC platform/macos/checks.cpp)
    set(PLATFORM_LIBS)
    add_compile_definitions(GUARDIAN_MACOS=1)
else()
    list(APPEND COMMON_SRC platform/linux/checks.cpp)
    set(PLATFORM_LIBS)
    add_compile_definitions(GUARDIAN_LINUX=1)
endif()

add_executable(guardian ${COMMON_SRC})
target_include_directories(guardian PRIVATE include)
target_compile_options(guardian PRIVATE -Wall -Wextra -O2)
target_link_libraries(guardian PRIVATE ${PLATFORM_LIBS})

# Copy signatures directory next to the binary
add_custom_command(TARGET guardian POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
        "${CMAKE_SOURCE_DIR}/signatures"
        "$<TARGET_FILE_DIR:guardian>/signatures"
    COMMENT "Copying signature database..."
)
