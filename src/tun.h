/*
 * tun.h —— tun 设备管理（创建 / 配置地址 / up），纯 ioctl 实现
 *
 * 为什么不用 `ip` 命令：
 *   运行环境（docker_ue_sim 镜像，ubuntu:jammy 最小安装）里**没有
 *   iproute2**。实测：
 *       $ docker run --rm --entrypoint sh docker_ue_sim:latest \
 *             -c 'command -v ip || echo 无'
 *       无
 *   依赖外部命令还会让错误处理变成「解析 stderr 文本」，而 ioctl 直接返回
 *   errno。对一个要跑 100~1000 个 tun 的工具，后者可诊断得多。
 *
 * 为什么只实现 IPv4 地址设置：
 *   IPv4 用 SIOCSIFADDR / SIOCSIFNETMASK 两个 ioctl 就能设完；
 *   IPv6 地址**必须走 netlink**（ioctl 没有对应项，/proc/net/if_inet6 是只读的）。
 *   引入 netlink 会让这个模块大一圈，而当前 4G 测试用的是 IPv4 内层地址
 *   （SMF 的 10.66/10.67 池）。IPv6 内层标记为未实现，见 tun_set_ipv6。
 *
 * 部署要求：容器必须能访问 /dev/net/tun（--device /dev/net/tun 或 --privileged）。
 *   实测：不加这一项时 /dev/net/tun 在容器里根本不存在，
 *   open("/dev/net/tun") 返回 ENOENT —— 报错发生在创建第一个 tun 时，
 *   不会静默。
 */

#ifndef LTESIM_TUN_H
#define LTESIM_TUN_H

#include <stdbool.h>
#include <stdint.h>

/*
 * 创建一个 tun 设备并返回 fd。
 *
 * @param name  期望的设备名（如 "ltesim0"）；内核可能截断到 IFNAMSIZ-1。
 *              调用后可读取实际名字（见 tun_name）。
 * @param actual 输出：实际设备名，至少 IFNAMSIZ 字节
 * @return fd；失败返回 -1 并设置 errno
 *
 * 设备创建后是 DOWN 的，地址也需要另外设置。
 */
int tun_create(const char *name, char *actual);

/*
 * 给已存在的接口设 IPv4 地址与掩码，并置 UP。
 *
 * @param name       设备名
 * @param addr_be    地址（网络字节序，4 字节，如 struct in_addr.s_addr）
 * @param prefix_len 前缀长度（0~32）
 * @return 0 成功；-1 失败并设置 errno
 *
 * ⚠ 只设 IPv4。见文件头「为什么只实现 IPv4」。
 */
int tun_set_ipv4(const char *name, uint32_t addr_be, int prefix_len);

/*
 * 设置 MTU。4G 默认承载的常见值是 1400~1500；
 * 我们的工装用 1400（为 GTP-U + UDP + IP 外层留余量，防 PMTUD 黑洞）。
 */
int tun_set_mtu(const char *name, int mtu);

/*
 * 把接口置 UP（不改地址）。
 */
int tun_up(const char *name);

/*
 * 读接口当前名（创建后内核可能改名/截断）。
 */
int tun_name(const char *name, char *out);

/*
 * 给一个 UE 装策略路由：源地址 = addr_be 的包，查 table_id 这张独立表，
 * 表里 default 指向 tun_name。
 *
 * 为什么必须有：只建 tun 不配路由，UE 一个包都发不出去 —— 内核按**目的**
 * 选路，10.20.0.1 落在直连网段里，包从物理网卡就走了，根本不进 tun。
 *
 * 为什么是策略路由而不是全局 default：在 --network host 下全局路由表是
 * 全主机共享的。uplane 自己也要 sendto(SGW-U:2152)，一旦那条目的地址被
 * 路由回 tun，GTP-U 包会被自己读回来再封装一层 —— 实测一分钟 1.58 GB 的
 * 无限封装环。策略路由按**源地址**匹配，宿主自己的包不受影响。
 *
 * @param addr_be    UE 的 IPv4 地址（网络字节序）
 * @param tun_name   承载 UE 的 tun
 * @param table_id   路由表号（>0，调用方保证互不冲突）
 * @param priority   ip rule 的优先级（>0）
 * @return 0 成功；-1 失败（errno = 内核错误码；EEXIST 视为成功）
 */
int tun_route_add_ue(uint32_t addr_be, const char *tun_name,
                     int table_id, int priority);

/*
 * 撤销 tun_route_add_ue 装的两条规则。不存在也算成功（幂等）。
 * 顺序上先删路由再删 rule —— 反过来会让 rule 短暂指向空表，
 * 那段时间 UE 的包被内核判 unreachable。
 */
int tun_route_del_ue(uint32_t addr_be, const char *tun_name,
                     int table_id, int priority);

/*
 * 启动时清掉本实例上辈子留下的规则。
 *
 * 为什么需要：`docker rm -f` / 断电发的是 SIGKILL，进程没机会执行
 * tun_route_del_ue。残留的 rule 指向一个已经消失的 tun，而 UE 地址被
 * 重新分配时，旧 rule 会先匹配上 —— 那个 UE 的包会被判 unreachable。
 * 实测：停掉容器后 `ip rule` 里仍留着 from 10.66.4.90。
 *
 * 所有权判据：table 号的高 16 位等于 host_tag（= --local-ip 的末字节），
 * 且 table >= 10000（避开系统表 254/255 与 UERANSIM 的 1000/1001）。
 * host_tag 为 0 时拒绝执行 —— 那种前缀会和系统小表号重叠。
 *
 * @return 0 成功；-1 失败（errno）
 */
int tun_route_cleanup(uint8_t host_tag);

/* 清理时是否打印每条删除失败的详情（默认静默）。 */
void tun_route_verbose(int on);

/*
 * 在接口上关闭 IPv6（写 /proc/sys/net/ipv6/conf/<name>/disable_ipv6）。
 *
 * 为什么需要：把一个 tun 置 UP 时，只要 IPv6 没被禁用，内核会立刻发
 * IPv6 路由器请求（RS，目的 ff02::2）和多播侦听报告（MLD）。在 4G 场景
 * 里这条承载可能**只有 IPv4 地址** —— 那些 RS/MLD 会被我们原样封装成
 * 上行 GTP-U 送进核心网，成为纯粹的噪声（实测：每次承载建立多 1~3 个包，
 * 且在 SGW-U 看来来自一个没有 IPv6 会话的 UE）。
 *
 * 等到真的分配了 IPv6 地址（tun_set_ipv6）再打开。当前该函数未实现，
 * 所以这里默认关——不对称要比「悄悄发不该发的包」好。
 *
 * @return 0 成功；-1 失败（errno；ENOENT = 内核没编 IPv6，视为无事可做）
 */
int tun_disable_ipv6(const char *name);

/*
 * IPv6 地址 —— **未实现**。
 *
 * 需要 netlink（RTM_NEWADDR with AF_INET6）。当前返回 -1 并设 errno=ENOSYS，
 * 调用方应据此报「内层 IPv6 未实现」而不是静默跳过 ——
 * 静默跳过的后果是 UE 拿不到 v6 地址但没人知道为什么。
 */
int tun_set_ipv6(const char *name, const uint8_t addr16[16], int prefix_len);

#endif /* LTESIM_TUN_H */
