#include "patch_verity_bypass_6_6.h"
#include "analyze/base_func.h"
#include "3rdparty/aarch64_asm_helper.h"

using namespace asmjit;
using namespace asmjit::a64;
using namespace asmjit::a64::Predicate;

PatchVerityBypass66::PatchVerityBypass66(const PatchBase66& patch_base)
    : PatchBase66(patch_base) {}

PatchVerityBypass66::~PatchVerityBypass66() {}

// dm-verity验证绕过
// 原理：hook dm-verity的验证函数，使其总是返回验证成功
size_t PatchVerityBypass66::patch_verity_verify(
    const SymbolRegion& hook_func_start_region,
    size_t verity_verify_addr,
    std::vector<patch_bytes_data>& vec_out_patch_bytes_data)
{
    size_t hook_func_start_addr = hook_func_start_region.offset;
    if (hook_func_start_addr == 0) { return 0; }
    
    // 如果verity_verify_addr为0，说明内核没有dm-verity支持，跳过
    if (verity_verify_addr == 0) {
        std::cout << "[奥创版] dm-verity绕过: 符号未找到，跳过" << std::endl;
        return 0;
    }

    std::cout << "[奥创版] 生成dm-verity绕过代码 at: 0x" << std::hex << hook_func_start_addr << std::endl;
    std::cout << "         verity_verify地址: 0x" << verity_verify_addr << std::endl << std::endl;

    aarch64_asm_ctx asm_ctx = init_aarch64_asm();
    auto a = asm_ctx.assembler();

    // dm-verity验证函数通常返回0表示成功
    // 我们直接hook入口，返回0跳过所有验证逻辑
    
    a->mov(x0, xzr);  // 返回0表示验证成功
    a->ret(x30);

    std::cout << print_aarch64_asm(a) << std::endl;

    std::vector<uint8_t> bytes = aarch64_asm_to_bytes(a);
    if (bytes.size() == 0) return 0;
    std::string str_bytes = bytes2hex((const unsigned char*)bytes.data(), bytes.size());
    size_t shellcode_size = str_bytes.length() / 2;

    if (shellcode_size > hook_func_start_region.size) {
        std::cout << "[发生错误] patch_verity_verify failed: not enough space." << std::endl;
        return 0;
    }

    // 直接在verity_verify入口写入返回0
    vec_out_patch_bytes_data.push_back({ str_bytes, verity_verify_addr });

    std::cout << "[奥创版] dm-verity绕过代码大小: " << std::dec << shellcode_size << " bytes" << std::endl;
    return shellcode_size;
}

// AVB验证绕过
size_t PatchVerityBypass66::patch_avb_verify(
    const SymbolRegion& hook_func_start_region,
    size_t avb_verify_addr,
    std::vector<patch_bytes_data>& vec_out_patch_bytes_data)
{
    size_t hook_func_start_addr = hook_func_start_region.offset;
    if (hook_func_start_addr == 0) { return 0; }
    
    if (avb_verify_addr == 0) {
        std::cout << "[奥创版] AVB绕过: 符号未找到，跳过" << std::endl;
        return 0;
    }

    std::cout << "[奥创版] 生成AVB绕过代码 at: 0x" << std::hex << hook_func_start_addr << std::endl;
    std::cout << "         avb_verify地址: 0x" << avb_verify_addr << std::endl << std::endl;

    aarch64_asm_ctx asm_ctx = init_aarch64_asm();
    auto a = asm_ctx.assembler();

    // AVB验证函数返回枚举值，0通常表示成功
    a->mov(x0, xzr);
    a->ret(x30);

    std::cout << print_aarch64_asm(a) << std::endl;

    std::vector<uint8_t> bytes = aarch64_asm_to_bytes(a);
    if (bytes.size() == 0) return 0;
    std::string str_bytes = bytes2hex((const unsigned char*)bytes.data(), bytes.size());
    size_t shellcode_size = str_bytes.length() / 2;

    if (shellcode_size > hook_func_start_region.size) {
        std::cout << "[发生错误] patch_avb_verify failed: not enough space." << std::endl;
        return 0;
    }

    vec_out_patch_bytes_data.push_back({ str_bytes, avb_verify_addr });

    std::cout << "[奥创版] AVB绕过代码大小: " << std::dec << shellcode_size << " bytes" << std::endl;
    return shellcode_size;
}

// fstab verity标志绕过
// 通过修改内核解析fstab时对verity标志的处理
size_t PatchVerityBypass66::patch_fstab_verity(
    const SymbolRegion& hook_func_start_region,
    std::vector<patch_bytes_data>& vec_out_patch_bytes_data)
{
    size_t hook_func_start_addr = hook_func_start_region.offset;
    if (hook_func_start_addr == 0) { 
        std::cout << "[奥创版] fstab verity绕过: 空间不足，跳过" << std::endl;
        return 0; 
    }

    std::cout << "[奥创版] 生成fstab verity绕过代码 at: 0x" << std::hex << hook_func_start_addr << std::endl << std::endl;

    aarch64_asm_ctx asm_ctx = init_aarch64_asm();
    auto a = asm_ctx.assembler();

    // 该函数作为辅助检查，可在fstab解析时调用
    // 检查verity字符串并跳过
    // 输入: x0 = 选项字符串指针
    // 输出: x0 = 0表示应忽略verity, 非0表示正常处理

    Label label_not_verity = a->newLabel();

    // 检查字符串是否以"verity"开头
    a->ldr(w10, ptr(x0));        // 读取前4字节
    a->mov(w11, Imm(0x69726576)); // "veri" (小端)
    a->cmp(w10, w11);
    a->b(CondCode::kNE, label_not_verity);

    // 检查后2字节 "ty"
    a->ldrh(w10, ptr(x0, 4));
    a->mov(w11, Imm(0x7974));    // "ty"
    a->cmp(w10, w11);
    a->b(CondCode::kNE, label_not_verity);

    // 是verity选项，返回0表示忽略
    a->mov(x0, xzr);
    a->ret(x30);

    a->bind(label_not_verity);
    // 不是verity，返回1表示正常处理
    a->mov(x0, Imm(1));
    a->ret(x30);

    std::cout << print_aarch64_asm(a) << std::endl;

    std::vector<uint8_t> bytes = aarch64_asm_to_bytes(a);
    if (bytes.size() == 0) return 0;
    std::string str_bytes = bytes2hex((const unsigned char*)bytes.data(), bytes.size());
    size_t shellcode_size = str_bytes.length() / 2;

    if (shellcode_size > hook_func_start_region.size) {
        std::cout << "[发生错误] patch_fstab_verity failed: not enough space." << std::endl;
        return 0;
    }

    vec_out_patch_bytes_data.push_back({ str_bytes, hook_func_start_addr });

    std::cout << "[奥创版] fstab verity绕过代码大小: " << std::dec << shellcode_size << " bytes" << std::endl;
    return shellcode_size;
}
