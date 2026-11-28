/*
 * uplane.h —— S1-U 用户面数据通路（一个线程、一个 UDP 端口）
 *
 * 拓扑（DESIGN §3）：
 *
 *   上行  tun(fd) --read--> 加 GTP-U 头 --> UDP --> SGW-U:2152
 *   下行  SGW-U:2152 --GTP-U--> 拆头 --按 TEID 查表--> tun(fd)
 *
 * 为什么一个 UDP socket：
 *   TEID 已经能区分隧道。1000 个 UE 开 1000 个 socket 只会多烧 1000 个
 *   fd 和内核表项，换不到任何东西。
 *
 * 为什么上行也走同一张表：
 *   tun fd 在 epoll 事件里带着 TEID（epoll data），所以上行不需要反查。
 *   表只在「控制面通知」和「下行拆包」时用。
 *
 * 线程模型：
 *   控制面（S1AP 线程）只调 add/del/stats，不碰 fd、不碰表。
 *   add/del 进的是环形队列 + eventfd 唤醒；所有 epoll_ctl 与 close(fd)
 *   都在数据面线程里做 —— close 与 epoll_wait 并发是经典的
 *   use-after-close 竞态（fd 号被回收后读到别人的包），这里从结构上避开。
 *
 * 未实现（会显式报错，不静默）：
 *   · GTP-U 的 Echo / Error Indication（本模拟器不需要路径管理）
 *   · 分片重组（内层包超过 MTU 时由内层 IP 自己分片，S1-U 不二次分片）
 */

#ifndef LTESIM_UPLANE_H
#define LTESIM_UPLANE_H

#include <stdint.h>

#include "session.h"

typedef struct {
    uint64_t tx_pkts;          /* 上行：写进 GTP-U 的包 */
    uint64_t tx_bytes;         /* 上行：内层字节 */
    uint64_t tx_errors;        /* 上行：sendto/encap 失败 */
    uint64_t rx_pkts;          /* 下行：成功送进 tun 的包 */
    uint64_t rx_bytes;
    uint64_t rx_unknown_teid;  /* 下行：TEID 不在表里（陈旧包/串包） */
    uint64_t rx_malformed;     /* 下行：头不合法 */
    uint64_t rx_tun_full;      /* 下行：tun 队列满（EAGAIN） */
    uint64_t tx_read_errors;   /* 上行：tun read 错误 */
} ltesim_uplane_stats_t;

/*
 * 启动数据面线程。
 *
 * @param bind_ip 本地绑定地址。**必须是我们通告给 SGW-U 的那个地址** ——
 *                SGW-U 会往 <transportLayerAddress>:2152 发下行，绑错地址
 *                的下场是上行正常、下行一个包都收不到（这个坑实际踩过：
 *                绑 0.0.0.0:2153 而通告 10.20.0.242，下行全丢）。
 *                传 NULL 表示 INADDR_ANY（仅在单实例调试时可用）。
 * @param port    本地 UDP 端口（SGW-U 往这里发下行 GTP-U，通常 2152）
 * @return 0 成功；-1 失败（errno 有值：EADDRINUSE 最常见）
 *
 * IPv6 侧永远绑 ::（同一个端口），因为通告的 v6 地址可能有多个。
 */
int ltesim_uplane_start(const ltesim_ip_t *bind_ip, uint16_t port);

/* 停止线程并关闭所有承载的 tun（幂等）。 */
void ltesim_uplane_stop(void);

/*
 * 新增承载。bearer->tun_fd 的所有权移交数据面线程
 * （包括失败时：调用方不应再 close）。
 *
 * @return 0 已入队；-1 队列满/EINVAL
 */
int ltesim_uplane_add_bearer(const ltesim_bearer_t *b);

/*
 * 删除承载（按 TEID）。tun fd 由数据面线程关闭。
 * @return 0 已入队；-1 队列满
 */
int ltesim_uplane_del_bearer(uint32_t teid);

/* 快照统计（任意线程可调）。 */
void ltesim_uplane_get_stats(ltesim_uplane_stats_t *out);

#endif /* LTESIM_UPLANE_H */
