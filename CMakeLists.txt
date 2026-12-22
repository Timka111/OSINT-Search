cmake_minimum_required(VERSION 3.20)
project(OSINT_Search VERSION 2.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
add_compile_definitions(NOMINMAX)

set(IMGUI_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/imgui")
add_library(imgui_dx11 STATIC
    "${IMGUI_DIR}/imgui.cpp"
    "${IMGUI_DIR}/imgui_draw.cpp"
    "${IMGUI_DIR}/imgui_tables.cpp"
    "${IMGUI_DIR}/imgui_widgets.cpp"
    "${IMGUI_DIR}/backends/imgui_impl_win32.cpp"
    "${IMGUI_DIR}/backends/imgui_impl_dx11.cpp"
)
target_include_directories(imgui_dx11 PUBLIC
    "${IMGUI_DIR}"
    "${IMGUI_DIR}/backends"
)

add_library(osint_core STATIC
    src/core/crypto_utils.cpp
    src/core/http_client.cpp
    src/core/report_exporter.cpp
    src/modules/phone_osint.cpp
    src/modules/username_osint.cpp
    src/modules/email_osint.cpp
    src/modules/domain_ip_osint.cpp
    src/modules/image_osint.cpp
    src/modules/telegram_osint.cpp
    src/modules/geoint_osint.cpp
    src/modules/geointel_engine.cpp
    src/modules/ctf_web.cpp
    src/modules/ctf_forensics.cpp
    src/modules/ctf_crypto.cpp
    src/modules/ctf_misc.cpp
    src/modules/name_osint.cpp
    src/modules/dataset_intel.cpp
    src/modules/entity_resolution.cpp
    src/modules/graph_analytics.cpp
)
target_include_directories(osint_core PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/json/single_include"
)
target_link_libraries(osint_core PUBLIC
    winhttp
    dnsapi
    ws2_32
    bcrypt
    comdlg32
    shell32
    gdiplus
    ole32
    windowscodecs
    uuid
)

if (MINGW)
    target_compile_options(osint_core PRIVATE -Wall -Wextra)
endif()

set(APP_RC_OBJ "")
if (MINGW)
    find_program(WINDRES_EXE windres)
    if (WINDRES_EXE)
        set(APP_RC_OBJ "${CMAKE_CURRENT_BINARY_DIR}/app_rc.o")
        add_custom_command(
            OUTPUT "${APP_RC_OBJ}"
            COMMAND "${CMAKE_COMMAND}" -E copy_directory "${CMAKE_CURRENT_SOURCE_DIR}/assets" "${CMAKE_CURRENT_BINARY_DIR}/res_tmp"
            COMMAND "${WINDRES_EXE}" res_tmp/app.rc -I res_tmp -O coff -o app_rc.o
            WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
            DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/assets/app.rc" "${CMAKE_CURRENT_SOURCE_DIR}/assets/icon.ico" "${CMAKE_CURRENT_SOURCE_DIR}/assets/app.manifest"
            COMMENT "Compiling Windows resources"
        )
    endif()
endif()

add_executable(OSINT-Search WIN32
    src/main.cpp
    src/ui/cyber_theme.cpp
    src/ui/app_gui.cpp
    src/ui/ctf_panels.cpp
    ${APP_RC_OBJ}
)
target_include_directories(OSINT-Search PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/json/single_include"
)
target_link_libraries(OSINT-Search PRIVATE
    osint_core
    imgui_dx11
    d3d11
    dxgi
    d3dcompiler
    dwmapi
    gdi32
    user32
)

if (MINGW)
    target_compile_options(OSINT-Search PRIVATE -Wall -Wextra -municode)
    target_link_options(OSINT-Search PRIVATE
        -municode
        -mwindows
        -static
        -static-libgcc
        -static-libstdc++
        $<$<CONFIG:Release>:-s>
    )
elseif (MSVC)
    set_property(TARGET OSINT-Search PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_options(OSINT-Search PRIVATE /utf-8 /W4)
endif()

enable_testing()
add_executable(osint_tests tests/unit_tests.cpp)
target_link_libraries(osint_tests PRIVATE osint_core)
if (MINGW)
    target_compile_options(osint_tests PRIVATE -Wall -Wextra)
    target_link_options(osint_tests PRIVATE -static -static-libgcc -static-libstdc++)
endif()
add_test(NAME osint_unit_tests COMMAND osint_tests)
