#pragma once
#include <iostream>
#include <vector>
#include "patch_base_6_6.h"

class PatchCurrentAvcCheck66 : public PatchBase66 {
public:
    PatchCurrentAvcCheck66(const PatchBase66& patch_base);
    ~PatchCurrentAvcCheck66();

    // 生成检查当前进程是否为root的函数
    // 返回值通过x10: 1=是root, 0=非root
    size_t patch_current_avc_check_bl_func(
        const SymbolRegion& hook_func_start_region,
        size_t task_struct_cred_offset,
        std::vector<patch_bytes_data>& vec_out_patch_bytes_data);
};
