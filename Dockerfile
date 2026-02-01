FROM ubuntu:22.04

# 安装编译工具和capstone
RUN apt-get update && apt-get install -y \
    build-essential \
    cmake \
    pkg-config \
    libcapstone-dev \
    && rm -rf /var/lib/apt/lists/*

# 设置工作目录
WORKDIR /build

# 复制源代码
COPY . /build/

# 测试系统capstone
RUN echo "=== Testing system Capstone ===" && \
    echo '#include <stdio.h>' > test_cs.c && \
    echo '#include <capstone/capstone.h>' >> test_cs.c && \
    echo 'int main() {' >> test_cs.c && \
    echo '    printf("ARM64 support: %s\\n", cs_support(CS_ARCH_ARM64) ? "yes" : "no");' >> test_cs.c && \
    echo '    csh h; cs_err e = cs_open(CS_ARCH_ARM64, 0, &h);' >> test_cs.c && \
    echo '    printf("cs_open: %d (%s)\\n", e, cs_strerror(e));' >> test_cs.c && \
    echo '    if(e==0) cs_close(&h);' >> test_cs.c && \
    echo '    return e; }' >> test_cs.c && \
    gcc test_cs.c -lcapstone -o test_cs && \
    ./test_cs

# 编译主程序 - 使用系统capstone库
RUN mkdir -p build && cd build && cmake -DUSE_SYSTEM_CAPSTONE=ON .. && make -j$(nproc)

# 入口点
ENTRYPOINT ["/build/build/patch_kernel_sk"]
