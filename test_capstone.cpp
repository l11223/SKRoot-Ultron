#include <stdio.h>
#include <capstone/capstone.h>

int main() {
    printf("Testing Capstone ARM64 support...\n");
    printf("CS_ARCH_ARM64 = %d\n", CS_ARCH_ARM64);
    printf("CS_MODE_LITTLE_ENDIAN = %d\n", CS_MODE_LITTLE_ENDIAN);
    
    csh handle;
    cs_err err = cs_open(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, &handle);
    printf("cs_open result: %d (%s)\n", err, cs_strerror(err));
    
    if (err == CS_ERR_OK) {
        printf("Capstone ARM64 initialized successfully!\n");
        cs_close(&handle);
        return 0;
    }
    
    // 尝试打印更多调试信息
    printf("Trying different modes...\n");
    err = cs_open(CS_ARCH_ARM64, (cs_mode)0, &handle);
    printf("Mode 0: %d (%s)\n", err, cs_strerror(err));
    
    err = cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &handle);
    printf("Mode ARM: %d (%s)\n", err, cs_strerror(err));
    
    // 检查支持的架构
    printf("\nSupported architectures:\n");
    printf("ARM: %s\n", cs_support(CS_ARCH_ARM) ? "yes" : "no");
    printf("ARM64: %s\n", cs_support(CS_ARCH_ARM64) ? "yes" : "no");
    printf("X86: %s\n", cs_support(CS_ARCH_X86) ? "yes" : "no");
    printf("MIPS: %s\n", cs_support(CS_ARCH_MIPS) ? "yes" : "no");
    
    return 1;
}
