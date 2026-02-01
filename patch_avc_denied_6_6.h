#pragma once
#include <iostream>
#include <vector>
#include "patch_base_6_6.h"

class PatchAvcDenied66 : public PatchBase66 {
public:
    PatchAvcDenied66(const PatchBase66& patch_base, const SymbolRegion& avc_denied);
    ~PatchAvcDenied66();

    // Patch avc_denied函数，对root用户返回允许
    size_t patch_avc_denied(
        const SymbolRegion& hook_func_start_region,
        size_t current_avc_check_bl_func,
        std::vector<patch_bytes_data>& vec_out_patch_bytes_data);

private:
    SymbolRegion m_avc_denied;
};
