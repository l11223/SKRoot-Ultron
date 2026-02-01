#include "patch_filldir64_6_6.h"
#include "analyze/base_func.h"
#include "3rdparty/aarch64_asm_helper.h"

using namespace asmjit;
using namespace asmjit::a64;
using namespace asmjit::a64::Predicate;

PatchFilldir6466::PatchFilldir6466(const PatchBase66& patch_base, size_t filldir64)
    : PatchBase66(patch_base), m_filldir64(filldir64) {}

PatchFilldir6466::~PatchFilldir6466() {}

size_t PatchFilldir6466::patch_filldir64_root_key_guide(
    size_t root_key_mem_addr,
    const SymbolRegion& hook_func_start_region,
    std::vector<patch_bytes_data>& vec_out_patch_bytes_data) 
{
    size_t hook_func_start_addr = hook_func_start_region.offset;
    if (hook_func_start_addr == 0) { return 0; }
    std::cout << "Start patching filldir64 root_key_guide at: 0x" << std::hex << hook_func_start_addr << std::endl << std::endl;

    aarch64_asm_ctx asm_ctx = init_aarch64_asm();
    auto a = asm_ctx.assembler();

    // 将x11指向root_key
    int root_key_adr_offset = root_key_mem_addr - (hook_func_start_addr + a->offset());
    
    // 检查ADR范围
    if (root_key_adr_offset < -(1 << 20) || root_key_adr_offset > ((1 << 20) - 1)) {
        std::cout << "[警告] ADR指令偏移超出±1MB范围: " << root_key_adr_offset << std::endl;
        std::cout << "       root_key地址: 0x" << std::hex << root_key_mem_addr << std::endl;
        std::cout << "       当前地址: 0x" << std::hex << hook_func_start_addr << std::endl;
    }
    
    aarch64_asm_adr_x(a, x11, root_key_adr_offset);
    
    // 修复：guide末尾不需要显式跳转，因为代码会自然"落入"到紧随其后的core
    // 这里添加注释说明依赖关系
    // 注意：patch_filldir64_core必须紧接着guide生成，否则执行流会出错！

    std::cout << print_aarch64_asm(a) << std::endl;

    std::vector<uint8_t> bytes = aarch64_asm_to_bytes(a);
    if (bytes.size() == 0) return 0;
    std::string str_bytes = bytes2hex((const unsigned char*)bytes.data(), bytes.size());
    size_t shellcode_size = str_bytes.length() / 2;

    if (shellcode_size > hook_func_start_region.size) {
        std::cout << "[发生错误] patch_filldir64_root_key_guide failed: not enough kernel space." << std::endl;
        return 0;
    }

    vec_out_patch_bytes_data.push_back({ str_bytes, hook_func_start_addr });

    // 在filldir64入口插入跳转
    patch_jump(m_filldir64, hook_func_start_addr, vec_out_patch_bytes_data);

    return shellcode_size;
}

size_t PatchFilldir6466::patch_filldir64_core(
    const SymbolRegion& hook_func_start_region,
    std::vector<patch_bytes_data>& vec_out_patch_bytes_data) 
{
    size_t hook_func_start_addr = hook_func_start_region.offset;
    if (hook_func_start_addr == 0) { return 0; }
    std::cout << "Start patching filldir64 core at: 0x" << std::hex << hook_func_start_addr << std::endl << std::endl;

    size_t hook_jump_back_addr = m_filldir64 + 4;

    // filldir64(ctx, name, namelen, offset, ino, type)
    // x1 = name, w2 = namelen
    GpX x_name_arg = x1;
    GpW w_namelen_arg = w2;

    aarch64_asm_ctx asm_ctx = init_aarch64_asm();
    auto a = asm_ctx.assembler();

    Label label_end = a->newLabel();
    Label label_cycle_name = a->newLabel();

    // 检查namelen是否等于FOLDER_HEAD_ROOT_KEY_LEN (16字节)
    a->cmp(w_namelen_arg, Imm(FOLDER_HEAD_ROOT_KEY_LEN));
    a->b(CondCode::kNE, label_end);

    // 逐字节比较name与root_key前16字节
    a->mov(x12, Imm(0));
    a->bind(label_cycle_name);
    a->ldrb(w13, ptr(x_name_arg, x12));
    a->ldrb(w14, ptr(x11, x12));
    a->cmp(w13, w14);
    a->b(CondCode::kNE, label_end);
    a->add(x12, x12, Imm(1));
    a->cmp(x12, Imm(FOLDER_HEAD_ROOT_KEY_LEN));
    a->b(CondCode::kLT, label_cycle_name);

    // 匹配成功：6.6内核返回1跳过该目录项
    a->mov(x0, Imm(kernel_6_6::FILLDIR64_HIDE_RETURN));
    a->ret(x30);

    // 不匹配：执行原函数
    a->bind(label_end);
    a->mov(x0, x0);  // 原指令占位符
    aarch64_asm_b(a, (int32_t)(hook_jump_back_addr - (hook_func_start_addr + a->offset())));

    std::cout << print_aarch64_asm(a) << std::endl;

    std::vector<uint8_t> bytes = aarch64_asm_to_bytes(a);
    if (bytes.size() == 0) return 0;
    std::string str_bytes = bytes2hex((const unsigned char*)bytes.data(), bytes.size());
    size_t shellcode_size = str_bytes.length() / 2;

    // 替换占位符为原始指令
    char hookOrigCmd[4] = { 0 };
    memcpy(&hookOrigCmd, (void*)((size_t)&m_file_buf[0] + m_filldir64), sizeof(hookOrigCmd));
    std::string strHookOrigCmd = bytes2hex((const unsigned char*)hookOrigCmd, sizeof(hookOrigCmd));
    int end_order_len = a->offset() - 2 * 4;
    str_bytes = str_bytes.substr(0, (end_order_len) * 2) + strHookOrigCmd + str_bytes.substr((end_order_len + 4) * 2);

    if (shellcode_size > hook_func_start_region.size) {
        std::cout << "[发生错误] patch_filldir64_core failed: not enough kernel space." << std::endl;
        return 0;
    }

    vec_out_patch_bytes_data.push_back({ str_bytes, hook_func_start_addr });

    return shellcode_size;
}
