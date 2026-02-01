#pragma once
#include <iostream>
#include <vector>
#include "patch_base_6_6.h"
#include "3rdparty/aarch64_asm_helper.h"

// 奥创版Phase 2：进程隐藏
// 通过扩展filldir64 hook实现/proc目录中的进程隐藏
// 隐藏特定进程的PID目录，使其在/proc中不可见

class PatchProcHide66 : public PatchBase66 {
public:
    PatchProcHide66(const PatchBase66& patch_base);
    ~PatchProcHide66();

    // 生成进程隐藏检查代码
    // 该代码检查当前进程是否应该被隐藏（基于特定标记）
    // hide_marker_addr: 隐藏标记存储地址（进程可通过通信协议设置）
    // 返回生成的代码大小
    size_t patch_proc_hide_check(
        const SymbolRegion& hook_func_start_region,
        size_t hide_marker_addr,
        std::vector<patch_bytes_data>& vec_out_patch_bytes_data);

    // 生成进程列表过滤代码
    // 在proc_fill_cache处检查并过滤特定进程
    size_t patch_proc_filter(
        const SymbolRegion& hook_func_start_region,
        size_t current_avc_check_func,
        std::vector<patch_bytes_data>& vec_out_patch_bytes_data);

private:
    // 生成PID字符串检查代码
    void emit_pid_check(asmjit::a64::Assembler* a, 
                        asmjit::a64::GpX name_ptr,
                        asmjit::a64::GpW namelen,
                        asmjit::Label& skip_label);
};
