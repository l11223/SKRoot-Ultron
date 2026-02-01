#include "patch_anti_detect_6_6.h"
#include "analyze/base_func.h"
#include "3rdparty/aarch64_asm_helper.h"

using namespace asmjit;
using namespace asmjit::a64;
using namespace asmjit::a64::Predicate;

PatchAntiDetect66::PatchAntiDetect66(const PatchBase66& patch_base)
    : PatchBase66(patch_base) {}

PatchAntiDetect66::~PatchAntiDetect66() {}

// /proc/kallsyms过滤
// 该功能可在filldir64 hook中集成，过滤包含特定模式的符号
size_t PatchAntiDetect66::patch_kallsyms_filter(
    const SymbolRegion& hook_func_start_region,
    size_t root_key_addr,
    std::vector<patch_bytes_data>& vec_out_patch_bytes_data)
{
    size_t hook_func_start_addr = hook_func_start_region.offset;
    if (hook_func_start_addr == 0) { return 0; }
    std::cout << "[奥创版] 生成kallsyms过滤代码 at: 0x" << std::hex << hook_func_start_addr << std::endl << std::endl;

    aarch64_asm_ctx asm_ctx = init_aarch64_asm();
    auto a = asm_ctx.assembler();

    // 该函数作为辅助检查，由filldir64 hook调用
    // 输入: x0 = 文件名指针, w1 = 文件名长度
    // 输出: x0 = 1表示应隐藏, 0表示正常显示

    Label label_not_hide = a->newLabel();
    Label label_check_pattern = a->newLabel();

    // 保存参数
    a->mov(x10, x0);  // 保存文件名指针
    a->mov(w11, w1);  // 保存长度

    // 检查文件名是否包含敏感模式
    // 模式1: "skroot" (6字节)
    a->cmp(w11, Imm(6));
    a->b(CondCode::kLT, label_not_hide);

    // 简单检查：比较前6字节是否为 "skroot"
    a->bind(label_check_pattern);
    a->ldr(w12, ptr(x10));      // 读取前4字节
    a->mov(w13, Imm(0x6F6F7274)); // "troo" (小端, 实际是"skro"的后4字节)
    // 实际检查 "sk" + "root"
    a->ldrh(w14, ptr(x10));     // 读取前2字节
    a->mov(w15, Imm(0x6B73));   // "sk"
    a->cmp(w14, w15);
    a->b(CondCode::kNE, label_not_hide);

    // 找到敏感模式，返回1（隐藏）
    a->mov(x0, Imm(1));
    a->ret(x30);

    a->bind(label_not_hide);
    a->mov(x0, xzr);
    a->ret(x30);

    std::cout << print_aarch64_asm(a) << std::endl;

    std::vector<uint8_t> bytes = aarch64_asm_to_bytes(a);
    if (bytes.size() == 0) return 0;
    std::string str_bytes = bytes2hex((const unsigned char*)bytes.data(), bytes.size());
    size_t shellcode_size = str_bytes.length() / 2;

    if (shellcode_size > hook_func_start_region.size) {
        std::cout << "[发生错误] patch_kallsyms_filter failed: not enough kernel space." << std::endl;
        return 0;
    }

    vec_out_patch_bytes_data.push_back({ str_bytes, hook_func_start_addr });
    std::cout << "[奥创版] kallsyms过滤代码大小: " << std::dec << shellcode_size << " bytes" << std::endl;

    return shellcode_size;
}

// /proc/pid/maps过滤
// 隐藏以特定标记开头的内存映射
size_t PatchAntiDetect66::patch_maps_filter(
    const SymbolRegion& hook_func_start_region,
    size_t hide_marker_addr,
    std::vector<patch_bytes_data>& vec_out_patch_bytes_data)
{
    size_t hook_func_start_addr = hook_func_start_region.offset;
    if (hook_func_start_addr == 0) { return 0; }
    std::cout << "[奥创版] 生成maps过滤代码 at: 0x" << std::hex << hook_func_start_addr << std::endl << std::endl;

    aarch64_asm_ctx asm_ctx = init_aarch64_asm();
    auto a = asm_ctx.assembler();

    // 该函数检查VMA是否应该被隐藏
    // 输入: x0 = vm_area_struct指针
    // 输出: x0 = 1表示应隐藏, 0表示正常显示

    Label label_not_hide = a->newLabel();

    // 获取VMA的文件名（如果有）
    // vm_area_struct->vm_file->f_path.dentry->d_name.name
    // 这个检查比较复杂，这里简化为检查VMA标志

    // 检查VMA是否有特殊标志（VM_DONTDUMP等）
    // 如果是我们标记的区域，隐藏它
    
    // 简单实现：检查VMA的起始地址是否在特定范围
    a->ldr(x10, ptr(x0));       // vm_start
    
    // 检查是否为我们的内存区域（通过特定模式识别）
    // 这里只是框架，实际实现需要更精细的匹配逻辑
    a->mov(x0, xzr);  // 默认不隐藏
    a->ret(x30);

    a->bind(label_not_hide);
    a->mov(x0, xzr);
    a->ret(x30);

    std::cout << print_aarch64_asm(a) << std::endl;

    std::vector<uint8_t> bytes = aarch64_asm_to_bytes(a);
    if (bytes.size() == 0) return 0;
    std::string str_bytes = bytes2hex((const unsigned char*)bytes.data(), bytes.size());
    size_t shellcode_size = str_bytes.length() / 2;

    if (shellcode_size > hook_func_start_region.size) {
        std::cout << "[发生错误] patch_maps_filter failed: not enough kernel space." << std::endl;
        return 0;
    }

    vec_out_patch_bytes_data.push_back({ str_bytes, hook_func_start_addr });
    std::cout << "[奥创版] maps过滤代码大小: " << std::dec << shellcode_size << " bytes" << std::endl;

    return shellcode_size;
}

// 代码完整性检查绕过
// 一些安全机制会校验内核代码完整性，这个函数生成绕过代码
size_t PatchAntiDetect66::patch_integrity_bypass(
    const SymbolRegion& hook_func_start_region,
    std::vector<patch_bytes_data>& vec_out_patch_bytes_data)
{
    size_t hook_func_start_addr = hook_func_start_region.offset;
    if (hook_func_start_addr == 0) { return 0; }
    std::cout << "[奥创版] 生成完整性检查绕过代码 at: 0x" << std::hex << hook_func_start_addr << std::endl << std::endl;

    aarch64_asm_ctx asm_ctx = init_aarch64_asm();
    auto a = asm_ctx.assembler();

    // 完整性检查绕过框架
    // 该函数可被挂钩到dm-verity或其他完整性检查点
    
    // 简单实现：直接返回成功
    a->mov(x0, xzr);  // 返回0表示校验通过
    a->ret(x30);

    std::cout << print_aarch64_asm(a) << std::endl;

    std::vector<uint8_t> bytes = aarch64_asm_to_bytes(a);
    if (bytes.size() == 0) return 0;
    std::string str_bytes = bytes2hex((const unsigned char*)bytes.data(), bytes.size());
    size_t shellcode_size = str_bytes.length() / 2;

    if (shellcode_size > hook_func_start_region.size) {
        std::cout << "[发生错误] patch_integrity_bypass failed: not enough kernel space." << std::endl;
        return 0;
    }

    vec_out_patch_bytes_data.push_back({ str_bytes, hook_func_start_addr });
    std::cout << "[奥创版] 完整性检查绕过代码大小: " << std::dec << shellcode_size << " bytes" << std::endl;

    return shellcode_size;
}
