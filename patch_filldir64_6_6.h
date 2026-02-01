#pragma once
#include <iostream>
#include <vector>
#include "patch_base_6_6.h"

class PatchFilldir6466 : public PatchBase66 {
public:
    PatchFilldir6466(const PatchBase66& patch_base, size_t filldir64);
    ~PatchFilldir6466();

    // Patch filldir64实现目录隐藏 - 第一部分：设置root_key指针
    size_t patch_filldir64_root_key_guide(
        size_t root_key_mem_addr,
        const SymbolRegion& hook_func_start_region,
        std::vector<patch_bytes_data>& vec_out_patch_bytes_data);

    // Patch filldir64实现目录隐藏 - 第二部分：核心比较逻辑
    size_t patch_filldir64_core(
        const SymbolRegion& hook_func_start_region,
        std::vector<patch_bytes_data>& vec_out_patch_bytes_data);

private:
    size_t m_filldir64 = 0;
};
