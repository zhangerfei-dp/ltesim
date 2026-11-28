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
