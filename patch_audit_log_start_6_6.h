#pragma once
#include <iostream>
#include <vector>
#include "patch_base_6_6.h"

class PatchAuditLogStart66 : public PatchBase66 {
public:
    PatchAuditLogStart66(const PatchBase66& patch_base, uint64_t audit_log_start);
    ~PatchAuditLogStart66();

    // Patch audit_log_start函数，对root用户跳过审计日志
    size_t patch_audit_log_start(
        const SymbolRegion& hook_func_start_region,
        size_t current_avc_check_bl_func,
        std::vector<patch_bytes_data>& vec_out_patch_bytes_data);

private:
    uint64_t m_audit_log_start = 0;
};
