#include "patch_proc_hide_6_6.h"
#include "analyze/base_func.h"
#include "3rdparty/aarch64_asm_helper.h"

using namespace asmjit;
using namespace asmjit::a64;
using namespace asmjit::a64::Predicate;

PatchProcHide66::PatchProcHide66(const PatchBase66& patch_base)
    : PatchBase66(patch_base) {}

PatchProcHide66::~PatchProcHide66() {}

// 奥创版：进程隐藏检查代码
// 检查filldir64的name参数，如果以hide_marker开头则隐藏
// 这允许用户通过创建特定前缀的进程名来触发隐藏
size_t PatchProcHide66::patch_proc_hide_check(
    const SymbolRegion& hook_func_start_region,
    size_t hide_marker_addr,
    std::vector<patch_bytes_data>& vec_out_patch_bytes_data)
{
    size_t hook_func_start_addr = hook_func_start_region.offset;
    if (hook_func_start_addr == 0) { return 0; }
    std::cout << "[奥创版] 生成进程隐藏检查代码 at: 0x" << std::hex << hook_func_start_addr << std::endl << std::endl;

    aarch64_asm_ctx asm_ctx = init_aarch64_asm();
    auto a = asm_ctx.assembler();

    // 输入: x1 = name, w2 = namelen, x11 = root_key (由guide设置)
    // 输出: 如果匹配则返回1(隐藏)，否则继续执行filldir64

    Label label_not_match = a->newLabel();
    Label label_check_marker = a->newLabel();

    // 首先检查是否为纯数字（PID目录）
    // 如果是纯数字目录且长度<7，可能是PID，跳过（让正常流程处理）
    // 这里我们只隐藏以特定前缀开头的条目

    // 检查名称长度是否足够（至少4字节匹配前缀）
    a->cmp(w2, Imm(4));
    a->b(CondCode::kLT, label_not_match);

    // 奥创版隐藏标记: ".sk_" 前缀 (0x2E736B5F)
    // 以此前缀开头的文件/目录/进程将被隐藏
    a->bind(label_check_marker);
    
    // 读取前4字节
    a->ldr(w12, ptr(x1));
    
    // 比较隐藏标记 ".sk_" = 0x5F6B732E (小端)
    a->mov(w13, Imm(0x5F6B732E));
    a->cmp(w12, w13);
    a->b(CondCode::kNE, label_not_match);

    // 匹配成功：返回1隐藏该条目
    a->mov(x0, Imm(kernel_6_6::FILLDIR64_HIDE_RETURN));
    a->ret(x30);

    // 不匹配：继续（这里只是设置标志，实际返回由调用者处理）
    a->bind(label_not_match);
    // 设置x10 = 0表示不隐藏
    a->mov(x10, xzr);

    std::cout << print_aarch64_asm(a) << std::endl;

    std::vector<uint8_t> bytes = aarch64_asm_to_bytes(a);
    if (bytes.size() == 0) return 0;
    std::string str_bytes = bytes2hex((const unsigned char*)bytes.data(), bytes.size());
    size_t shellcode_size = str_bytes.length() / 2;

    if (shellcode_size > hook_func_start_region.size) {
        std::cout << "[发生错误] patch_proc_hide_check failed: not enough kernel space." << std::endl;
        return 0;
    }

    vec_out_patch_bytes_data.push_back({ str_bytes, hook_func_start_addr });
    std::cout << "[奥创版] 进程隐藏检查代码大小: " << std::dec << shellcode_size << " bytes" << std::endl;

    return shellcode_size;
}

// 生成进程列表过滤代码
// 在扩展的filldir64 hook中调用，过滤root用户的进程
size_t PatchProcHide66::patch_proc_filter(
    const SymbolRegion& hook_func_start_region,
    size_t current_avc_check_func,
    std::vector<patch_bytes_data>& vec_out_patch_bytes_data)
{
    size_t hook_func_start_addr = hook_func_start_region.offset;
    if (hook_func_start_addr == 0 || current_avc_check_func == 0) { return 0; }
    std::cout << "[奥创版] 生成进程过滤代码 at: 0x" << std::hex << hook_func_start_addr << std::endl << std::endl;

    aarch64_asm_ctx asm_ctx = init_aarch64_asm();
    auto a = asm_ctx.assembler();

    // 该函数被filldir64 hook调用
    // 检查当前是否为root用户，且目标是否应该被隐藏
    
    Label label_not_root = a->newLabel();
    Label label_check_hide = a->newLabel();

    // 保存参数
    a->stp(x0, x1, ptr(sp).pre(-16));
    a->stp(x2, x3, ptr(sp).pre(-16));
    a->str(x30, ptr(sp).pre(-16));

    // 调用root检查函数
    emit_safe_bl(a, hook_func_start_addr, current_avc_check_func);

    // x10 = 1 表示是root用户
    a->cbz(x10, label_not_root);

    // 是root用户，检查名称是否以数字开头（可能是PID）
    a->bind(label_check_hide);
    // 恢复x1 (name)
    a->ldr(x30, ptr(sp).post(16));
    a->ldp(x2, x3, ptr(sp).post(16));
    a->ldp(x0, x1, ptr(sp).post(16));
    
    // 读取第一个字符
    a->ldrb(w12, ptr(x1));
    
    // 检查是否为数字 '0'-'9' (0x30-0x39)
    a->sub(w12, w12, Imm('0'));
    a->cmp(w12, Imm(9));
    
    // 如果是数字开头，设置x10=1表示可能需要检查
    a->cset(x10, CondCode::kLS);
    a->ret(x30);

    // 非root用户，直接返回
    a->bind(label_not_root);
    a->ldr(x30, ptr(sp).post(16));
    a->ldp(x2, x3, ptr(sp).post(16));
    a->ldp(x0, x1, ptr(sp).post(16));
    a->mov(x10, xzr);
    a->ret(x30);

    std::cout << print_aarch64_asm(a) << std::endl;

    std::vector<uint8_t> bytes = aarch64_asm_to_bytes(a);
    if (bytes.size() == 0) return 0;
    std::string str_bytes = bytes2hex((const unsigned char*)bytes.data(), bytes.size());
    size_t shellcode_size = str_bytes.length() / 2;

    if (shellcode_size > hook_func_start_region.size) {
        std::cout << "[发生错误] patch_proc_filter failed: not enough kernel space." << std::endl;
        return 0;
    }

    vec_out_patch_bytes_data.push_back({ str_bytes, hook_func_start_addr });
    std::cout << "[奥创版] 进程过滤代码大小: " << std::dec << shellcode_size << " bytes" << std::endl;

    return shellcode_size;
}

void PatchProcHide66::emit_pid_check(Assembler* a, GpX name_ptr, GpW namelen, Label& skip_label) {
    // 检查name是否全为数字（PID目录）
    Label loop_start = a->newLabel();
    Label is_pid = a->newLabel();

    // 检查长度 (PID最多7位数字 + null)
    a->cmp(namelen, Imm(7));
    a->b(CondCode::kGT, skip_label);

    // 逐字符检查
    a->mov(x14, xzr);  // 索引
    a->bind(loop_start);
    a->cmp(w14, namelen);
    a->b(CondCode::kGE, is_pid);  // 全部检查完毕，确实是PID

    a->ldrb(w15, ptr(name_ptr, x14));
    a->sub(w15, w15, Imm('0'));
    a->cmp(w15, Imm(9));
    a->b(CondCode::kGT, skip_label);  // 不是数字，跳过

    a->add(x14, x14, Imm(1));
    a->b(loop_start);

    a->bind(is_pid);
    // 是PID目录，设置标志
    a->mov(x10, Imm(1));
}
