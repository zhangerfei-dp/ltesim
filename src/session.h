/*
 * session.h —— S1-U 承载表：TEID → 承载（tun 设备 + 对端）
 *
 * 为什么需要这张表：
 *   下行 GTP-U 只带一个 TEID。要把它送回正确的 tun，就必须有
 *   TEID → tun fd 的映射；上行则要反查「这个 tun 该封哪个 TEID、发给谁」。
 *
 * 为什么 TEID 不回收（DESIGN §4）：
 *   复用 TEID 会让「陈旧下行包」落进另一个 UE 的 tun —— 一个跨 UE 的
 *   静默串包，看起来像路由 bug。代价只是一个 32 位计数器。
 *
 * 并发模型（重要）：
 *   表的**所有读写都在数据面线程**（uplane）里。控制面（S1AP）线程通过
 *   ltesim_uplane_add_bearer()/del_bearer() 投递请求，不直接碰表。
 *   因此这里没有锁 —— 也没有「拿到指针后表项被别的线程删掉」的悬垂问题。
 *   唯一的例外是 TEID 计数器：它是原子的，任何线程都可以取。
 */

#ifndef LTESIM_SESSION_H
#define LTESIM_SESSION_H

#include <stddef.h>
#include <stdint.h>

#include "bearer.h"

typedef struct {
    uint32_t    teid;        /* **我们的**下行 TEID（在 E-RAB Setup Response 里通告） */
    uint32_t    peer_teid;   /* SGW-U 的下行 TEID，上行封装用它 */
    ltesim_ip_t peer;        /* SGW-U 的传输地址 */
    uint16_t    peer_port;   /* 通常 2152 */

    int         tun_fd;      /* 本承载的 tun（非阻塞） */
    int         erab_id;
    int         ue_idx;      /* 便于日志定位；-1 = 未标记 */
    char        tun_name[16];
} ltesim_bearer_t;

/* 建表/拆表。必须在数据面线程启动前调用 init。 */
void ltesim_session_init(void);
void ltesim_session_fini(void);

/*
 * 取下一个 TEID（进程内唯一，从 1 开始，跳过 0）。
 * 线程安全（原子自增）。
 */
uint32_t ltesim_teid_alloc(void);

/*
 * 加入一条承载。
 * @return 0 成功；-1 失败（重复 TEID / 内存不足），errno 有值
 */
int ltesim_session_add(const ltesim_bearer_t *b);

/*
 * 按 TEID 查表。
 * @return 表项指针；不存在返回 NULL。
 * ⚠ 返回的指针只在「下一次 add/del 之前」有效，且只能由数据面线程使用。
 */
const ltesim_bearer_t *ltesim_session_get(uint32_t teid);

/*
 * 删除一条承载，并把内容拷给调用方（由调用方负责 close(tun_fd)）。
 * @return 0 成功；-1 不存在
 */
int ltesim_session_del(uint32_t teid, ltesim_bearer_t *out);

/*
 * 删除一条承载，并在**它是这个 tun_fd 的最后一条**时才交还 fd。
 *
 * 为什么不能直接把 tun_fd 交给调用方 close（2026-11-28 实测的缺陷）：
 *   同一个 UE 的多个 E-RAB 共用一个 tun。如果每条承载被删时都 close 一次，
 *   第二次 close 的是**已经被内核回收、又被别的 UE 拿到的 fd 号** ——
 *   那个 UE 的 tun 就此消失，而它仍然 attached。
 *   实测现象：10 个 UE 全部 attached、10 条规则都在，但只有 9 个 tun，
 *   其中 1 个 UE 的 ping 稳定 100% 丢。
 *
 * @param out_fd 最后一条时写入 fd；否则写 -1
 * @return 0 成功；-1 不存在
 */
int ltesim_session_del_ref(uint32_t teid, int *out_fd);

/* 该 tun_fd 还有几条承载在用它。 */
int ltesim_session_fd_refs(int tun_fd);

/*
 * 该 tun_fd 的**主承载** TEID（erab_id 最小的那条，通常是默认承载）。
 *
 * 为什么需要：同一 UE 的多个 E-RAB 共用一个 tun，而上行一个包里只能带
 * 一个 TEID。epoll 对同一个 fd 只能注册一次、只携带一个 tag —— 所以
 * 必须知道「这个 tun 的上行该用哪个 TEID」。
 *
 * 选 erab_id 最小而不是「先注册的」：E-RAB 的建立顺序不保证，但
 * QCI 5 信令承载 / 默认承载的 erab_id 总是最小的（实测 ICSR 先给 5，
 * 专用承载随后给 6/7/8）。用最小 id 是确定性的。
 *
 * @return TEID；该 fd 没有承载时返回 0
 */
uint32_t ltesim_session_primary_teid(int tun_fd);

size_t ltesim_session_count(void);

/*
 * 遍历所有承载（只读）。用于停机时统一关闭 tun fd。
 * 回调里**不得**增删表项。
 */
void ltesim_session_foreach(void (*cb)(const ltesim_bearer_t *b, void *arg),
                            void *arg);

#endif /* LTESIM_SESSION_H */
