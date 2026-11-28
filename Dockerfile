# =============================================================================
# docker_ue_sim —— 4G PHY-less 测试 UE（S1AP + NAS + S1-U）
#
# 镜像名保持 `docker_ue_sim`：工装脚本（tools/4g-*.sh、soak-doctor.sh 等）
# 都按这个名字跑，迁移目录不应该改变它们。
#
#   docker build -t docker_ue_sim ltesim/
#
# 为什么分两段：
#   编译需要 open5gs 的源码与生成头（asn1c 的 S1AP/NAS 定义）；
#   运行只需要 .so 加一个 36 KB 的二进制。两段之间只拷 [二进制 + 依赖 .so]。
#
# 为什么复用 open5gs 的 ASN.1 库：
#   S1AP 和 NAS 的 PER 编码不是「看起来对就行」的东西 —— 一个 IE 的顺序
#   或长度字段错一位，MME 会静默丢弃或不回响应，而日志里什么都看不到。
#   这正好是产品自己用的同一份代码，所以协议行为天然一致。
#
# 关于 BUILDER：
#   默认用本仓库的 builder 阶段（base/Dockerfile 的第一段）：
#       docker build --target builder -f base/Dockerfile base/ \
#           -t docker_open5gs-builder:latest
#   如果手头是另一个名字，用 --build-arg BUILDER=... 覆盖。
# =============================================================================
ARG BUILDER=docker_open5gs-builder:latest
FROM ${BUILDER} AS build

COPY src/ /usrc/

RUN set -e; \
    LIBDIR=/open5gs/install/lib/x86_64-linux-gnu; \
    cd /src/open5gs/build; \
    gcc -O2 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare \
        -o /ue_sim \
        /usrc/ue.c /usrc/gtpu.c /usrc/tun.c /usrc/bearer.c \
        /usrc/session.c /usrc/uplane.c \
        -I/usrc -I. -Ilib -I.. -I../lib -I../lib/core -I../lib/s1ap \
        -I../lib/asn1c/s1ap -I../lib/asn1c/common -I../lib/asn1c/util \
        -I../lib/nas -I../lib/nas/eps -I../lib/nas/common \
        -I../lib/crypt -I../lib/sctp -I../lib/proto \
        -L$LIBDIR -Wl,-rpath-link,$LIBDIR -Wl,-rpath,/usr/local/lib \
        -logss1ap -logsnas-eps -logsnas-common -logsasn1c-s1ap \
        -logsasn1c-util -logsasn1c-common -logsproto -logscrypt \
        -logssctp -logscore -lpthread -lsctp; \
    mkdir -p /out/lib; \
    for l in ogss1ap ogsnas-eps ogsnas-common ogsasn1c-s1ap \
             ogsasn1c-util ogsasn1c-common ogsproto ogscrypt ogssctp \
             ogsapp ogscore; do \
        cp -a $LIBDIR/lib$l.so* /out/lib/; \
    done; \
    echo "--- 产物 ---"; ls -la /ue_sim; du -sh /out/lib

FROM ubuntu:jammy

RUN set -e; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        libsctp1 libtalloc2 libyaml-0-2 ca-certificates \
        iproute2 iputils-ping; \
    rm -rf /var/lib/apt/lists/*

COPY --from=build /out/lib/ /usr/local/lib/
COPY --from=build /ue_sim /usr/local/bin/ue_sim

# 依赖闭合自检：任何 "not found" 都让构建失败（不要留着运行时才炸）
RUN set -e; \
    ldconfig; \
    missing=$(ldd /usr/local/bin/ue_sim | grep "not found" || true); \
    if [ -n "$missing" ]; then echo "缺失依赖:"; echo "$missing"; exit 1; fi; \
    echo "依赖闭合 OK"

# iproute2 / iputils-ping 只为**现场排查**（ip -s link show ltesim0、
# ping -I ltesim0 ...）。实现代码不依赖它们 —— tun 的创建和配置全部走
# ioctl，理由见 src/tun.h 的文件头。
#
# 用户面需要一个 tun。默认命令可以纯信令跑；要用户面就加
#   --device /dev/net/tun  （或 --privileged）
ENTRYPOINT ["/usr/local/bin/ue_sim"]
CMD ["-n", "100", "-m", "172.22.0.9", "-p", "36412"]
