#pragma once
#include <iostream>
#include <vector>
#include "patch_base_6_6.h"

// Hook跳板区大小 (64KB)
constexpr size_t HOOK_TRAMPOLINE_SIZE = 64 * 1024;

// 跳板区头部布局
// [0x0000 - 0x0008] : 跳板区起始地址 (8字节)
// [0x0008 - 0x0010] : 已使用偏移 (8字节)
// [0x0010 - ...]    : Hook handler存储区
constexpr size_t HOOK_AREA_HEADER_SIZE = 16;

// Pro版新增：Hook跳板区预留
// 在内核死代码区域预留空间，用于存放运行时动态安装的Hook handler
class PatchHookArea : public PatchBase66 {
public:
    PatchHookArea(const PatchBase66& patch_base);
    ~PatchHookArea();

    // 预留Hook跳板区空间
    // hook_func_start_region: 可用的内核空间
    // out_area_start: 输出跳板区起始地址
    // out_area_size: 输出可用空间大小
    // 返回消耗的空间大小
    size_t reserve_hook_trampoline_area(
        const SymbolRegion& hook_func_start_region,
        size_t& out_area_start,
        size_t& out_area_size,
        std::vector<patch_bytes_data>& vec_out_patch_bytes_data);
};
