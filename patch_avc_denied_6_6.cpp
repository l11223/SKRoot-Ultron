#include "patch_avc_denied_6_6.h"
#include "analyze/base_func.h"
#include "3rdparty/aarch64_asm_helper.h"

using namespace asmjit;
using namespace asmjit::a64;
using namespace asmjit::a64::Predicate;

PatchAvcDenied66::PatchAvcDenied66(const PatchBase66& patch_base, const SymbolRegion& avc_denied)
    : PatchBase66(patch_base), m_avc_denied(avc_denied) {}

PatchAvcDenied66::~PatchAvcDenied66() {}

size_t PatchAvcDenied66::patch_avc_denied(
    const SymbolRegion& hook_func_start_region,
    size_t current_avc_check_bl_func,
    std::vector<patch_bytes_data>& vec_out_patch_bytes_data) 
{
    size_t hook_func_start_addr = hook_func_start_region.offset;
    if (hook_func_start_addr == 0) { return 0; }
    std::cout << "Start hooking avc_denied at: 0x" << std::hex << hook_func_start_addr << std::endl << std::endl;

    aarch64_asm_ctx asm_ctx = init_aarch64_asm();
    auto a = asm_ctx.assembler();

    Label label_end = a->newLabel();
    Label label_is_root = a->newLabel();

    // 调用检查函数，判断是否为root用户
    emit_safe_bl(a, hook_func_start_addr, current_avc_check_bl_func);
    
    // x10 = 0 表示非root用户，跳过root处理
    a->cbnz(x10, label_is_root);
    
    // 修复：非root用户路径 - 保持原返回值（w0未修改）直接返回
    a->b(label_end);
    
    // root用户：返回0（允许操作）
    a->bind(label_is_root);
    a->mov(w0, wzr);
    
    a->bind(label_end);
    a->ret(x30);

    std::cout << print_aarch64_asm(a) << std::endl;

    std::vector<uint8_t> bytes = aarch64_asm_to_bytes(a);
    if (bytes.size() == 0) return 0;
    std::string str_bytes = bytes2hex((const unsigned char*)bytes.data(), bytes.size());
    size_t shellcode_size = str_bytes.length() / 2;

    if (shellcode_size > hook_func_start_region.size) {
        std::cout << "[发生错误] patch_avc_denied failed: not enough kernel space." << std::endl;
        return 0;
    }

    vec_out_patch_bytes_data.push_back({ str_bytes, hook_func_start_addr });

    // 找到avc_denied所有RET指令，替换为跳转到我们的检查函数
    std::vector<size_t> avc_denied_ret_addr = find_all_aarch64_ret_offsets(m_avc_denied.offset, m_avc_denied.size);
    if (avc_denied_ret_addr.empty()) {
        std::cout << "[发生错误] patch_avc_denied failed: RET instruction not found." << std::endl;
        return 0;
    }

    for (size_t addr : avc_denied_ret_addr) {
        patch_jump(addr, hook_func_start_addr, vec_out_patch_bytes_data);
    }

    return shellcode_size;
}
