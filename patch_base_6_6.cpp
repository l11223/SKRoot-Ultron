#include "patch_base_6_6.h"
#include "3rdparty/aarch64_reg_protect_guard.h"

using namespace asmjit;
using namespace asmjit::a64;
using namespace asmjit::a64::Predicate;

PatchBase66::PatchBase66(const std::vector<char>& file_buf, size_t cred_uid_offset)
    : m_file_buf(file_buf), m_cred_uid_offset(cred_uid_offset) {}

PatchBase66::PatchBase66(const PatchBase66& other)
    : m_file_buf(other.m_file_buf), m_cred_uid_offset(other.m_cred_uid_offset) {}

PatchBase66::~PatchBase66() {}

size_t PatchBase66::patch_jump(size_t patch_addr, size_t jump_addr, std::vector<patch_bytes_data>& vec_out_patch_bytes_data) {
    aarch64_asm_ctx asm_ctx = init_aarch64_asm();
    auto a = asm_ctx.assembler();
    aarch64_asm_b(a, (int32_t)(jump_addr - patch_addr));
    std::vector<uint8_t> bytes = aarch64_asm_to_bytes(a);
    if (bytes.size() == 0) return 0;
    std::string str_bytes = bytes2hex((const unsigned char*)bytes.data(), bytes.size());
    vec_out_patch_bytes_data.push_back({ str_bytes, patch_addr });
    return bytes.size();
}

// 6.6内核简化版emit_get_current - CONFIG_THREAD_INFO_IN_TASK必定为true
void PatchBase66::emit_get_current(Assembler* a, GpX x) {
    // 在6.6内核中，current task直接通过SP_EL0获取
    // 不需要像旧内核那样通过thread_info间接获取
    uint32_t sp_el0_id = SysReg::encode(3, 0, 4, 1, 0);
    a->mrs(x, sp_el0_id);  // 读取SP_EL0获取current task
}

void PatchBase66::emit_safe_bl(Assembler* a, size_t func_base_addr, size_t target) {
    RegProtectGuard g1(a, x29, x30);
    size_t bl_addr = func_base_addr + a->offset();
    int64_t diff = (int64_t)target - (int64_t)bl_addr;
    aarch64_asm_bl_raw(a, (int32_t)diff);
}

std::vector<size_t> PatchBase66::find_all_aarch64_ret_offsets(size_t offset, size_t size) {
    std::vector<size_t> v_ret_addr;
    for (auto i = offset; i < offset + size; i += 4) {
        constexpr uint32_t kRetInstr = 0xD65F03C0;
        uint32_t instr = *reinterpret_cast<const uint32_t*>(&m_file_buf[i]);
        if (instr == kRetInstr) {
            v_ret_addr.push_back(i);
        }
    }
    return v_ret_addr;
}
