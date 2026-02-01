cmake_minimum_required(VERSION 3.10)
project(patch_kernel_sk VERSION 1.0.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# 选项：使用系统Capstone库
option(USE_SYSTEM_CAPSTONE "Use system Capstone library" OFF)

# 定义宏 - 必须在编译源文件之前设置
add_compile_definitions(ASMJIT_STATIC)
add_compile_definitions(CAPSTONE_HAS_ARM64)

# 编译选项
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -O2 -Wall -DCAPSTONE_HAS_ARM64")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -O2 -Wall -DCAPSTONE_HAS_ARM64")
set(CMAKE_CXX_FLAGS_DEBUG "${CMAKE_CXX_FLAGS_DEBUG} -g -D_DEBUG")

# AsmJit库源码
file(GLOB_RECURSE ASMJIT_SOURCES 
    "3rdparty/asmjit2-src/src/asmjit/*.cpp"
)

# Capstone库
if(USE_SYSTEM_CAPSTONE)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(CAPSTONE REQUIRED capstone)
    set(CAPSTONE_SOURCES "")
else()
    file(GLOB_RECURSE CAPSTONE_SOURCES
        "3rdparty/capstone-4.0.2/*.c"
    )
endif()

# 主程序源码
set(PATCH_SOURCES
    patch_kernel_sk.cpp
    patch_base_6_6.cpp
    patch_do_execve_6_6.cpp
    patch_avc_denied_6_6.cpp
    patch_audit_log_start_6_6.cpp
    patch_filldir64_6_6.cpp
    patch_current_avc_check_6_6.cpp
    patch_communication.cpp
    patch_hook_area.cpp
    # 奥创版Phase 2
    patch_proc_hide_6_6.cpp
    patch_selinux_6_6.cpp
    patch_anti_detect_6_6.cpp
    # 奥创版Phase 3
    patch_prctl_comm_6_6.cpp
    patch_verity_bypass_6_6.cpp
)

# analyze目录源码 - 符号解析相关
file(GLOB ANALYZE_SOURCES
    "analyze/*.cpp"
)

# 包含目录
include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/3rdparty
    ${CMAKE_CURRENT_SOURCE_DIR}/3rdparty/asmjit2-src/src
)

if(USE_SYSTEM_CAPSTONE)
    include_directories(${CAPSTONE_INCLUDE_DIRS})
else()
    include_directories(${CMAKE_CURRENT_SOURCE_DIR}/3rdparty/capstone-4.0.2/include)
endif()

# 生成可执行文件
add_executable(patch_kernel_sk 
    ${PATCH_SOURCES}
    ${ANALYZE_SOURCES}
    ${ASMJIT_SOURCES}
    ${CAPSTONE_SOURCES}
)

# 链接库
if(USE_SYSTEM_CAPSTONE)
    target_link_libraries(patch_kernel_sk
        pthread
        ${CAPSTONE_LIBRARIES}
    )
else()
    target_link_libraries(patch_kernel_sk
        pthread
    )
endif()

# 安装规则
install(TARGETS patch_kernel_sk DESTINATION bin)
