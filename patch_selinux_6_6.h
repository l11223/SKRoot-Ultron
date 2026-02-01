#pragma once
#include <iostream>
#include <vector>
#include "patch_base_6_6.h"

// 奥创版Phase 2：SELinux增强绕过
// 除了hook avc_denied，还可以直接修改selinux_enforcing变量
// 或通过CMD扩展支持动态开关SELinux

class PatchSelinux66 : public PatchBase66 {
public:
    PatchSelinux66(const PatchBase66& patch_base);
    ~PatchSelinux66();

    // 生成SELinux状态修改代码
    // 该代码在root权限提升时自动将selinux_enforcing设为0(permissive)
    // selinux_enforcing_addr: selinux_enforcing变量地址
    // 返回生成的代码大小
    size_t patch_selinux_disable(
        const SymbolRegion& hook_func_start_region,
        size_t selinux_enforcing_addr,
        std::vector<patch_bytes_data>& vec_out_patch_bytes_data);

    // 生成动态SELinux控制代码
    // 通过通信协议支持运行时开关SELinux
    // 命令格式: /key/9/<0|1> (0=permissive, 1=enforcing)
    size_t patch_selinux_toggle(
        const SymbolRegion& hook_func_start_region,
        size_t selinux_enforcing_addr,
        std::vector<patch_bytes_data>& vec_out_patch_bytes_data);
};
