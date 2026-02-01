#pragma once
#include <iostream>
#include <vector>
#include "patch_base_6_6.h"

// execve参数信息 - 6.6固定
struct ExecveParam66 {
    uint32_t do_execve_addr = 0;
    uint8_t do_execve_filename_reg = 1;  // x1寄存器
    bool is_single_char_ptr = false;     // 6.6使用struct filename*
};

class PatchDoExecve66 : public PatchBase66 {
public:
    PatchDoExecve66(const PatchBase66& patch_base, const KernelSymbolOffset& sym);
    ~PatchDoExecve66();

    // Patch do_execve实现提权逻辑
    // hook_func_start_region: Hook代码存放区域
    // task_struct_cred_offset: task_struct->cred偏移
    // task_struct_seccomp_offset: task_struct->seccomp偏移
    // comm_handler_addr: 通信处理器地址（Pro版新增）
    size_t patch_do_execve(
        const SymbolRegion& hook_func_start_region,
        size_t task_struct_cred_offset,
        size_t task_struct_seccomp_offset,
        size_t comm_handler_addr,  // 新增：通信处理器
        std::vector<patch_bytes_data>& vec_out_patch_bytes_data);

private:
    void init_do_execve_param(const KernelSymbolOffset& sym);
    int get_need_write_cap_cnt() { return get_cap_cnt(); }

    ExecveParam66 m_doexecve_reg_param;
};
