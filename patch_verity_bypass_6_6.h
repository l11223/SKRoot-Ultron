#pragma once
#include <iostream>
#include <vector>
#include "patch_base_6_6.h"

// 奥创版Phase 3：dm-verity绕过
// 绕过Android的根文件系统完整性验证
// 使SKRoot修改后的内核能够通过dm-verity检查

class PatchVerityBypass66 : public PatchBase66 {
public:
    PatchVerityBypass66(const PatchBase66& patch_base);
    ~PatchVerityBypass66();

    // 绕过dm-verity校验
    // dm-verity通过比较块设备hash来验证完整性
    // 我们通过hook验证函数使其总是返回成功
    size_t patch_verity_verify(
        const SymbolRegion& hook_func_start_region,
        size_t verity_verify_addr,
        std::vector<patch_bytes_data>& vec_out_patch_bytes_data);

    // 绕过AVB (Android Verified Boot) 校验
    // AVB在启动时验证boot.img和system分区
    size_t patch_avb_verify(
        const SymbolRegion& hook_func_start_region,
        size_t avb_verify_addr,
        std::vector<patch_bytes_data>& vec_out_patch_bytes_data);

    // 绕过fstab的verity标志
    // 通过修改fstab解析使verity标志被忽略
    size_t patch_fstab_verity(
        const SymbolRegion& hook_func_start_region,
        std::vector<patch_bytes_data>& vec_out_patch_bytes_data);
};
