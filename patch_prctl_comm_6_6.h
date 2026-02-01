#pragma once
#include <iostream>
#include <vector>
#include "patch_base_6_6.h"

// 奥创版Phase 3：prctl通信
// 通过hook prctl系统调用实现隐蔽通信
// 比execve更难被strace检测，因为prctl是常见系统调用

// 自定义prctl操作码（使用高位未定义区域）
// 0x534B0000 - 0x534BFFFF 预留给SKRoot ("SK" = 0x534B)
namespace SKPrctl {
    constexpr int32_t PR_SKROOT_BASE = 0x534B0000;
    constexpr int32_t PR_SKROOT_AUTH = PR_SKROOT_BASE + 0;      // 认证: prctl(PR_SKROOT_AUTH, key_ptr)
    constexpr int32_t PR_SKROOT_READ = PR_SKROOT_BASE + 1;      // 读内存: prctl(PR_SKROOT_READ, kaddr, size, ubuf)
    constexpr int32_t PR_SKROOT_WRITE = PR_SKROOT_BASE + 2;     // 写内存: prctl(PR_SKROOT_WRITE, kaddr, size, ubuf)
    constexpr int32_t PR_SKROOT_EXEC = PR_SKROOT_BASE + 3;      // 执行: prctl(PR_SKROOT_EXEC, code_addr, result_ptr)
    constexpr int32_t PR_SKROOT_SYMBOL = PR_SKROOT_BASE + 4;    // 符号查找: prctl(PR_SKROOT_SYMBOL, name_ptr, result_ptr)
    constexpr int32_t PR_SKROOT_HOOK = PR_SKROOT_BASE + 5;      // 安装Hook: prctl(PR_SKROOT_HOOK, target, handler, result)
    constexpr int32_t PR_SKROOT_ALLOC = PR_SKROOT_BASE + 6;     // 分配内存: prctl(PR_SKROOT_ALLOC, size, result_ptr)
    constexpr int32_t PR_SKROOT_FREE = PR_SKROOT_BASE + 7;      // 释放内存: prctl(PR_SKROOT_FREE, kaddr)
    constexpr int32_t PR_SKROOT_SELINUX = PR_SKROOT_BASE + 8;   // SELinux: prctl(PR_SKROOT_SELINUX, state, result_ptr)
    constexpr int32_t PR_SKROOT_GETROOT = PR_SKROOT_BASE + 9;   // 提权: prctl(PR_SKROOT_GETROOT)
}

class PatchPrctlComm66 : public PatchBase66 {
public:
    PatchPrctlComm66(const PatchBase66& patch_base, size_t prctl_addr);
    ~PatchPrctlComm66();

    // 生成prctl hook代码
    // prctl函数签名: long prctl(int option, unsigned long arg2, arg3, arg4, arg5)
    // 返回生成的代码大小
    size_t patch_prctl_handler(
        const SymbolRegion& hook_func_start_region,
        size_t root_key_addr,
        size_t kallsyms_lookup_name_addr,
        size_t module_alloc_addr,
        size_t module_memfree_addr,
        size_t current_avc_check_func,
        std::vector<patch_bytes_data>& vec_out_patch_bytes_data);

private:
    size_t m_prctl_addr;
    
    // 生成认证检查代码
    void emit_auth_check(asmjit::a64::Assembler* a,
                        asmjit::a64::GpX key_ptr,
                        size_t root_key_addr,
                        asmjit::Label& auth_fail);
};
