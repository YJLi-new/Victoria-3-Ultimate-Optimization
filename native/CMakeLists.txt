cmake_minimum_required(VERSION 3.22)
project(v3opt_native_proxy LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "v3opt_native_proxy targets Windows x86-64 (Victoria 3 v1.15.3).")
endif()

add_library(v3opt_core STATIC
    src/thread_hook.cpp
    src/shader_compile_hook.cpp
    src/rtti_ticktask_profiler.cpp
    src/avx2_pop_kernels.cpp
)
target_include_directories(v3opt_core PUBLIC include)
target_compile_definitions(v3opt_core PUBLIC
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    V3OPT_TARGET_VERSION="1.15.3"
)
if(MSVC)
    # Note: do NOT use /fp:fast on accuracy-critical scalar FP64 reference checks; keep /fp:precise
    # while AVX2 intrinsics (_mm256_fmadd_ps) explicitly emit FMA3 instructions.
    target_compile_options(v3opt_core PRIVATE /W4 /WX /O2 /arch:AVX2 /EHsc)
else()
    target_compile_options(v3opt_core PRIVATE -Wall -Wextra -Werror -O3 -mavx2 -mfma)
endif()
target_link_libraries(v3opt_core PUBLIC kernel32 user32 winmm d3dcompiler)

add_library(version SHARED
    src/version_proxy.cpp
    src/version.def
)
target_link_libraries(version PRIVATE v3opt_core)
if(MSVC)
    target_compile_options(version PRIVATE /W4 /WX /O2 /arch:AVX2 /EHsc)
else()
    target_compile_options(version PRIVATE -Wall -Wextra -Werror -O3 -mavx2 -mfma)
endif()

add_executable(v3opt_selftest
    tests/v3opt_selftest.cpp
)
target_link_libraries(v3opt_selftest PRIVATE v3opt_core)
if(MSVC)
    target_compile_options(v3opt_selftest PRIVATE /W4 /WX /O2 /arch:AVX2 /EHsc)
else()
    target_compile_options(v3opt_selftest PRIVATE -Wall -Wextra -Werror -O3 -mavx2 -mfma)
endif()

add_library(v3opt_proto SHARED
    src/v3opt_proto.cpp
)
target_link_libraries(v3opt_proto PRIVATE v3opt_core)
if(MSVC)
    target_compile_options(v3opt_proto PRIVATE /W4 /WX /O2 /arch:AVX2 /EHsc)
else()
    target_compile_options(v3opt_proto PRIVATE -Wall -Wextra -Werror -O3 -mavx2 -mfma)
endif()

add_executable(v3_mem_launcher
    src/v3_mem_launcher.cpp
)
target_compile_definitions(v3_mem_launcher PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
target_link_libraries(v3_mem_launcher PRIVATE kernel32)
if(MSVC)
    target_compile_options(v3_mem_launcher PRIVATE /W4 /WX /O2 /EHsc)
else()
    target_compile_options(v3_mem_launcher PRIVATE -Wall -Wextra -Werror -O3)
endif()

add_executable(v3opt_proto_dummy_host
    tests/v3opt_proto_dummy_host.cpp
)
if(MSVC)
    target_compile_options(v3opt_proto_dummy_host PRIVATE /W4 /WX /O2 /EHsc /GR)
else()
    target_compile_options(v3opt_proto_dummy_host PRIVATE -Wall -Wextra -Werror -O3)
endif()
