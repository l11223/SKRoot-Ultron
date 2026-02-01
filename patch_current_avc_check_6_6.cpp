#include "patch_current_avc_check_6_6.h"
#include "analyze/base_func.h"
#include "3rdparty/aarch64_asm_helper.h"

using namespace asmjit;
using namespace asmjit::a64;
using namespace asmjit::a64::Predicate;

PatchCurrentAvcCheck66::PatchCurrentAvcCheck66(const PatchBase66& patch_base)
    : PatchBase66(patch_base) {}

PatchCurrentAvcCheck66::~PatchCurrentAvcCheck66() {}

size_t PatchCurrentAvcCheck66::patch_current_avc_check_bl_func(
    const SymbolRegion& hook_func_start_region,
    size_t task_struct_cred_offset,
    std::vector<patch_bytes_data>& vec_out_patch_bytes_data) 
{
    size_t hook_func_start_addr = hook_func_start_region.offset;
    if (hook_func_start_addr == 0) { return 0; }
    std::cout << "Start patching current_avc_check at: 0x" << std::hex << hook_func_start_addr << std::endl << std::endl;

    // 6.6内核固定参数
    int atomic_usage_len = get_cred_atomic_usage_len();
    int uid_region_len = get_cred_uid_region_len();
    int cred_euid_start_pos = get_cred_euid_offset();
    int securebits_padding = get_cred_securebits_padding();
    int securebits_len = 4 + securebits_padding;
    uint64_t cap_ability_max = get_cap_ability_max();
    int cap_cnt = get_cap_cnt();

    aarch64_asm_ctx asm_ctx = init_aarch64_asm();
    auto a = asm_ctx.assembler();

    Label label_end = a->newLabel();
    Label label_check_cap = a->newLabel();

    // 默认返回值: x10 = 0 (非root)
    a->mov(x10, xzr);

    // 获取current task
    emit_get_current(a, x11);

    // 读取cred指针
    a->ldr(x11, ptr(x11, task_struct_cred_offset));

    // 检查euid是否为0
    a->ldr(w12, ptr(x11, cred_euid_start_pos));
    a->cbnz(w12, label_end);  // euid != 0, 非root

    // 检查securebits
    a->add(x11, x11, Imm(atomic_usage_len + uid_region_len));
    a->ldr(w13, ptr(x11).post(securebits_len));
    a->cbnz(w13, label_end);  // securebits != 0, 非完整root

    // 检查所有capability
    a->mov(x12, Imm(cap_ability_max));
    a->mov(x13, Imm(cap_cnt));
    
    a->bind(label_check_cap);
    a->ldr(x14, ptr(x11).post(8));
    a->cmp(x14, x12);
    a->b(CondCode::kLO, label_end);  // cap < max, 非完整root
    a->subs(x13, x13, Imm(1));
    a->b(CondCode::kNE, label_check_cap);

    // 全部检查通过，设置x10 = 1 (是root)
    a->mov(x10, Imm(1));

    a->bind(label_end);
    a->ret(x30);

    std::cout << print_aarch64_asm(a) << std::endl;

    std::vector<uint8_t> bytes = aarch64_asm_to_bytes(a);
    if (bytes.size() == 0) return 0;
    std::string str_bytes = bytes2hex((const unsigned char*)bytes.data(), bytes.size());
    size_t shellcode_size = str_bytes.length() / 2;

    if (shellcode_size > hook_func_start_region.size) {
        std::cout << "[发生错误] patch_current_avc_check failed: not enough kernel space." << std::endl;
        return 0;
    }

    vec_out_patch_bytes_data.push_back({ str_bytes, hook_func_start_addr });

    return shellcode_size;
}
