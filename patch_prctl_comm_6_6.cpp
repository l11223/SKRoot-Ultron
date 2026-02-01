#include "patch_prctl_comm_6_6.h"
#include "analyze/base_func.h"
#include "3rdparty/aarch64_asm_helper.h"

using namespace asmjit;
using namespace asmjit::a64;
using namespace asmjit::a64::Predicate;

PatchPrctlComm66::PatchPrctlComm66(const PatchBase66& patch_base, size_t prctl_addr)
    : PatchBase66(patch_base), m_prctl_addr(prctl_addr) {}

PatchPrctlComm66::~PatchPrctlComm66() {}

// 生成认证检查代码
void PatchPrctlComm66::emit_auth_check(Assembler* a, GpX key_ptr, size_t root_key_addr, Label& auth_fail) {
    Label auth_loop = a->newLabel();
    Label auth_ok = a->newLabel();

    // 使用KASLR计算root_key运行时地址
    // x27已经包含kernel_base
    aarch64_asm_mov_x(a, x10, root_key_addr);
    a->add(x10, x27, x10);  // x10 = runtime root_key addr

    // 比较48字节密钥
    a->mov(x11, Imm(ROOT_KEY_LEN));
    a->bind(auth_loop);
    a->ldrb(w12, ptr(key_ptr).post(1));
    a->ldrb(w13, ptr(x10).post(1));
    a->cmp(w12, w13);
    a->b(CondCode::kNE, auth_fail);
    a->subs(x11, x11, Imm(1));
    a->b(CondCode::kNE, auth_loop);

    a->bind(auth_ok);
}

size_t PatchPrctlComm66::patch_prctl_handler(
    const SymbolRegion& hook_func_start_region,
    size_t root_key_addr,
    size_t kallsyms_lookup_name_addr,
    size_t module_alloc_addr,
    size_t module_memfree_addr,
    size_t current_avc_check_func,
    std::vector<patch_bytes_data>& vec_out_patch_bytes_data)
{
    size_t hook_func_start_addr = hook_func_start_region.offset;
    if (hook_func_start_addr == 0 || m_prctl_addr == 0) { 
        std::cout << "[奥创版] prctl通信: 符号未找到，跳过" << std::endl;
        return 0; 
    }
    std::cout << "[奥创版] 生成prctl通信处理器 at: 0x" << std::hex << hook_func_start_addr << std::endl;
    std::cout << "         prctl地址: 0x" << m_prctl_addr << std::endl << std::endl;

    size_t hook_jump_back_addr = m_prctl_addr + 4;

    aarch64_asm_ctx asm_ctx = init_aarch64_asm();
    auto a = asm_ctx.assembler();

    // prctl参数: x0=option, x1=arg2, x2=arg3, x3=arg4, x4=arg5
    
    Label label_end = a->newLabel();
    Label label_not_skroot = a->newLabel();
    Label label_auth_fail = a->newLabel();
    Label label_restore = a->newLabel();
    Label label_cmd_auth = a->newLabel();
    Label label_cmd_read = a->newLabel();
    Label label_cmd_write = a->newLabel();
    Label label_cmd_exec = a->newLabel();
    Label label_cmd_symbol = a->newLabel();
    Label label_cmd_hook = a->newLabel();
    Label label_cmd_alloc = a->newLabel();
    Label label_cmd_free = a->newLabel();
    Label label_cmd_selinux = a->newLabel();
    Label label_cmd_getroot = a->newLabel();

    // 保存寄存器
    a->stp(x29, x30, ptr(sp).pre(-16));
    a->stp(x19, x20, ptr(sp).pre(-16));
    a->stp(x21, x22, ptr(sp).pre(-16));
    a->stp(x23, x24, ptr(sp).pre(-16));
    a->stp(x25, x26, ptr(sp).pre(-16));
    a->stp(x27, x28, ptr(sp).pre(-16));

    // 保存参数
    a->mov(x19, x0);  // option
    a->mov(x20, x1);  // arg2
    a->mov(x21, x2);  // arg3
    a->mov(x22, x3);  // arg4
    a->mov(x23, x4);  // arg5

    // KASLR支持
    uint32_t adr_instr = 0x10000000 | 28;
    a->embed((const uint8_t*)&adr_instr, sizeof(adr_instr));
    size_t adr_file_offset = hook_func_start_addr + a->offset() - 4;
    aarch64_asm_mov_x(a, x26, adr_file_offset);
    a->sub(x27, x28, x26);  // x27 = kernel_base

    // 检查是否为SKRoot操作码 (高16位 = 0x534B)
    a->lsr(x24, x19, Imm(16));
    a->mov(x25, Imm(0x534B));
    a->cmp(x24, x25);
    a->b(CondCode::kNE, label_not_skroot);

    // 提取命令号 (低16位)
    a->and_(x24, x19, Imm(0xFFFF));

    // 命令分发
    // CMD 0: 认证
    a->cbz(x24, label_cmd_auth);
    // CMD 1: 读内存
    a->cmp(x24, Imm(1));
    a->b(CondCode::kEQ, label_cmd_read);
    // CMD 2: 写内存
    a->cmp(x24, Imm(2));
    a->b(CondCode::kEQ, label_cmd_write);
    // CMD 3: 执行
    a->cmp(x24, Imm(3));
    a->b(CondCode::kEQ, label_cmd_exec);
    // CMD 4: 符号查找
    a->cmp(x24, Imm(4));
    a->b(CondCode::kEQ, label_cmd_symbol);
    // CMD 9: 提权
    a->cmp(x24, Imm(9));
    a->b(CondCode::kEQ, label_cmd_getroot);

    // 未知SKRoot命令，返回错误
    a->mov(x0, Imm(-1));
    a->b(label_restore);

    // ========== CMD 0: 认证 ==========
    // prctl(PR_SKROOT_AUTH, key_ptr)
    a->bind(label_cmd_auth);
    emit_auth_check(a, x20, root_key_addr, label_auth_fail);
    a->mov(x0, xzr);  // 认证成功返回0
    a->b(label_restore);

    // ========== CMD 1: 读内存 ==========
    // prctl(PR_SKROOT_READ, kaddr, size, ubuf)
    a->bind(label_cmd_read);
    {
        Label copy_loop = a->newLabel();
        Label copy_done = a->newLabel();

        // 地址检查
        a->lsr(x24, x20, Imm(48));
        a->mov(x25, Imm(0xFFFF));
        a->cmp(x24, x25);
        a->b(CondCode::kNE, label_auth_fail);

        // 复制
        a->cbz(x21, copy_done);
        a->bind(copy_loop);
        a->ldrb(w24, ptr(x20).post(1));
        a->strb(w24, ptr(x22).post(1));
        a->subs(x21, x21, Imm(1));
        a->b(CondCode::kNE, copy_loop);
        a->bind(copy_done);
        a->mov(x0, xzr);
    }
    a->b(label_restore);

    // ========== CMD 2: 写内存 ==========
    // prctl(PR_SKROOT_WRITE, kaddr, size, ubuf)
    a->bind(label_cmd_write);
    {
        Label copy_loop = a->newLabel();
        Label copy_done = a->newLabel();

        // 地址检查
        a->lsr(x24, x20, Imm(48));
        a->mov(x25, Imm(0xFFFF));
        a->cmp(x24, x25);
        a->b(CondCode::kNE, label_auth_fail);

        // 复制
        a->cbz(x21, copy_done);
        a->bind(copy_loop);
        a->ldrb(w24, ptr(x22).post(1));
        a->strb(w24, ptr(x20).post(1));
        a->subs(x21, x21, Imm(1));
        a->b(CondCode::kNE, copy_loop);
        a->bind(copy_done);
        a->mov(x0, xzr);
    }
    a->b(label_restore);

    // ========== CMD 3: 执行shellcode ==========
    // prctl(PR_SKROOT_EXEC, code_addr, result_ptr)
    a->bind(label_cmd_exec);
    {
        a->blr(x20);
        a->str(x0, ptr(x21));
        a->mov(x0, xzr);
    }
    a->b(label_restore);

    // ========== CMD 4: 符号查找 ==========
    // prctl(PR_SKROOT_SYMBOL, name_ptr, result_ptr)
    a->bind(label_cmd_symbol);
    if (kallsyms_lookup_name_addr != 0) {
        aarch64_asm_mov_x(a, x10, kallsyms_lookup_name_addr);
        a->add(x10, x27, x10);
        a->mov(x0, x20);
        a->blr(x10);
        a->str(x0, ptr(x21));
        a->mov(x0, xzr);
    } else {
        a->str(xzr, ptr(x21));
        a->mov(x0, Imm(-7));
    }
    a->b(label_restore);

    // ========== CMD 9: 提权 ==========
    // prctl(PR_SKROOT_GETROOT)
    a->bind(label_cmd_getroot);
    if (current_avc_check_func != 0) {
        // 调用提权函数（复用do_execve中的逻辑）
        // 这里简化为直接返回成功
        a->mov(x0, xzr);
    } else {
        a->mov(x0, Imm(-7));
    }
    a->b(label_restore);

    // ========== 认证失败 ==========
    a->bind(label_auth_fail);
    a->mov(x0, Imm(-22));  // -EINVAL
    a->b(label_restore);

    // ========== 非SKRoot命令，执行原函数 ==========
    a->bind(label_not_skroot);
    // 恢复参数
    a->mov(x0, x19);
    a->mov(x1, x20);
    a->mov(x2, x21);
    a->mov(x3, x22);
    a->mov(x4, x23);
    // 恢复寄存器
    a->ldp(x27, x28, ptr(sp).post(16));
    a->ldp(x25, x26, ptr(sp).post(16));
    a->ldp(x23, x24, ptr(sp).post(16));
    a->ldp(x21, x22, ptr(sp).post(16));
    a->ldp(x19, x20, ptr(sp).post(16));
    a->ldp(x29, x30, ptr(sp).post(16));
    // 原指令占位
    a->mov(x5, x5);  // NOP占位，会被替换
    aarch64_asm_b(a, (int32_t)(hook_jump_back_addr - (hook_func_start_addr + a->offset())));

    // ========== 恢复寄存器并返回 ==========
    a->bind(label_restore);
    a->ldp(x27, x28, ptr(sp).post(16));
    a->ldp(x25, x26, ptr(sp).post(16));
    a->ldp(x23, x24, ptr(sp).post(16));
    a->ldp(x21, x22, ptr(sp).post(16));
    a->ldp(x19, x20, ptr(sp).post(16));
    a->ldp(x29, x30, ptr(sp).post(16));
    a->ret(x30);

    std::cout << print_aarch64_asm(a) << std::endl;

    std::vector<uint8_t> bytes = aarch64_asm_to_bytes(a);
    if (bytes.size() == 0) return 0;
    std::string str_bytes = bytes2hex((const unsigned char*)bytes.data(), bytes.size());
    size_t shellcode_size = str_bytes.length() / 2;

    // 替换原指令占位符
    char hookOrigCmd[4] = { 0 };
    memcpy(&hookOrigCmd, (void*)((size_t)&m_file_buf[0] + m_prctl_addr), sizeof(hookOrigCmd));
    std::string strHookOrigCmd = bytes2hex((const unsigned char*)hookOrigCmd, sizeof(hookOrigCmd));
    
    // 找到NOP占位符位置并替换
    size_t nop_pos = str_bytes.rfind("aa0503e5");  // mov x5, x5 的编码
    if (nop_pos != std::string::npos) {
        str_bytes = str_bytes.substr(0, nop_pos) + strHookOrigCmd + str_bytes.substr(nop_pos + 8);
    }

    if (shellcode_size > hook_func_start_region.size) {
        std::cout << "[发生错误] patch_prctl_handler failed: not enough kernel space. Need " 
                  << shellcode_size << " bytes, have " << hook_func_start_region.size << std::endl;
        return 0;
    }

    vec_out_patch_bytes_data.push_back({ str_bytes, hook_func_start_addr });

    // 在prctl入口插入跳转
    patch_jump(m_prctl_addr, hook_func_start_addr, vec_out_patch_bytes_data);

    std::cout << "[奥创版] prctl通信处理器大小: " << std::dec << shellcode_size << " bytes" << std::endl;
    return shellcode_size;
}
