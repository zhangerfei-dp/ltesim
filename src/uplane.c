/*
 * uplane.c —— 见 uplane.h
 *
 * 两个方向都在这个线程里完成，没有每包的内存分配：
 *   · 缓冲在栈上（2 KB + 8 字节头）
 *   · 承载状态在 session 表里，add/del 走队列
 */

#define _GNU_SOURCE

#include "uplane.h"

#include "gtpu.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#define OP_QUEUE_LEN 4096
#define PKT_BUF      2048      /* 内层包上限；4G 默认承载 MTU 1400~1500 */

/*
 * epoll 的 data.u64 用「特殊值 = 固定 fd」的编码：
 * TEID 是 32 位，永远碰不到 0xFFFF_FFFF_FFFF_FFFD 以上，
 * 所以不需要额外的映射表，也不会与真实 TEID 冲突。
 */
#define EV_WAKE UINT64_C(0xFFFFFFFFFFFFFFFF)
#define EV_UDP4 UINT64_C(0xFFFFFFFFFFFFFFFE)
#define EV_UDP6 UINT64_C(0xFFFFFFFFFFFFFFFD)

/*
 * ⚠ tun 的 epoll tag 是 **fd**，不是 TEID（2026-11-28 改）。
 *
 * 原来用 TEID 做 tag。但同一 UE 的多个 E-RAB 共用同一个 tun fd：
 *   · 第一个承载注册成功（tag = TEID_1）
 *   · 第二个承载对**同一个 fd** 再 ADD ⇒ EEXIST
 *   · 错误处理把 tun 关掉 ⇒ 整个 UE 的用户面消失
 * 而 epoll 对同一个 fd 只能有一个 tag，所以「一个承载一个 tag」在
 * 结构上就不可能 —— 上行必须按 fd 反查用哪个 TEID。
 *
 * 实测（IMS APN，两个承载）：
 *   [uplane] TEID=2 的 tun 加入 epoll 失败: File exists
 *   [uplane] TEID=5 的 tun 加入 epoll 失败: File exists
 *   ⇒ 那个 UE 的 tun 被销毁，信令全绿而数据全丢
 */

typedef struct {
    int             is_del;   /* 0 = add, 1 = del（只用到 b.teid） */
    ltesim_bearer_t b;
} uplane_op_t;

static struct {
    int        epoll_fd;
    int        wake_fd;
    int        udp4_fd;
    int        udp6_fd;
    pthread_t  tid;
    int        started;
    atomic_int running;

    pthread_mutex_t lock;
    uplane_op_t     queue[OP_QUEUE_LEN];
    unsigned        head;
    unsigned        tail;

    ltesim_uplane_stats_t st;
} U = {
    .epoll_fd = -1,
    .wake_fd  = -1,
    .udp4_fd  = -1,
    .udp6_fd  = -1,
    .lock     = PTHREAD_MUTEX_INITIALIZER,
};

/* ── 队列 ─────────────────────────────────────────────────────────── */

static int queue_push(const uplane_op_t *op)
{
    int rv = 0;

    pthread_mutex_lock(&U.lock);
    if (U.tail - U.head >= OP_QUEUE_LEN) {
        rv = -1;
        errno = EAGAIN;
    } else {
        U.queue[U.tail % OP_QUEUE_LEN] = *op;
        U.tail++;
    }
    pthread_mutex_unlock(&U.lock);

    if (rv == 0) {
        uint64_t one = 1;
        ssize_t n = write(U.wake_fd, &one, sizeof(one));
        (void)n;   /* eventfd 计数溢出只可能是没人读，不必处理 */
    }
    return rv;
}

static int queue_pop(uplane_op_t *out)
{
    int rv = -1;

    pthread_mutex_lock(&U.lock);
    if (U.head != U.tail) {
        *out = U.queue[U.head % OP_QUEUE_LEN];
        U.head++;
        rv = 0;
    }
    pthread_mutex_unlock(&U.lock);

    return rv;
}

/* ── socket 工具 ──────────────────────────────────────────────────── */

static int set_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);

    if (fl < 0)
        return -1;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static int bind_udp(int af, const ltesim_ip_t *bind_ip, uint16_t port)
{
    int fd, one = 1;

    fd = socket(af, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;

    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (af == AF_INET6)
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));

    if (af == AF_INET) {
        struct sockaddr_in sin;

        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        if (bind_ip && bind_ip->af == AF_INET)
            memcpy(&sin.sin_addr, bind_ip->addr, 4);
        else
            sin.sin_addr.s_addr = htonl(INADDR_ANY);
        sin.sin_port = htons(port);
        if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
            close(fd);
            return -1;
        }
    } else {
        struct sockaddr_in6 sin6;

        memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_family = AF_INET6;
        sin6.sin6_addr = in6addr_any;
        sin6.sin6_port = htons(port);
        if (bind(fd, (struct sockaddr *)&sin6, sizeof(sin6)) < 0) {
            close(fd);
            return -1;
        }
    }

    if (set_nonblock(fd) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int epoll_add(int epfd, int fd, uint64_t tag)
{
    struct epoll_event ev;

    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u64 = tag;
    return epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);
}

/* ── 下行：SGW-U → 按 TEID 送进 tun ───────────────────────────────── */

static void handle_downlink(int fd)
{
    for (;;) {
        uint8_t buf[PKT_BUF];
        struct sockaddr_storage from;
        socklen_t from_len = sizeof(from);
        ssize_t n;
        int hlen;
        uint32_t teid;
        const ltesim_bearer_t *b;

        n = recvfrom(fd, buf, sizeof(buf), 0,
                     (struct sockaddr *)&from, &from_len);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;
            if (errno == EINTR)
                continue;
            break;
        }

        hlen = gtpu_header_len(buf, (size_t)n);
        if (hlen < 0 || buf[1] != GTPU_MSG_G_PDU) {
            U.st.rx_malformed++;
            continue;
        }
        if ((size_t)n <= (size_t)hlen) {
            U.st.rx_malformed++;   /* 只有头没有载荷 */
            continue;
        }

        teid = gtpu_get_teid(buf);
        b = ltesim_session_get(teid);
        if (!b) {
            /* 陈旧包或串包：计数，不送到任何 tun */
            U.st.rx_unknown_teid++;
            continue;
        }

        if (write(b->tun_fd, buf + hlen, (size_t)n - (size_t)hlen) < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                U.st.rx_tun_full++;
            continue;
        }
        U.st.rx_pkts++;
        U.st.rx_bytes += (uint64_t)((size_t)n - (size_t)hlen);
    }
}

/* ── 上行：tun → GTP-U → SGW-U ────────────────────────────────────── */

static int send_to_peer(const ltesim_bearer_t *b, const uint8_t *pkt,
                        size_t len)
{
    if (b->peer.af == AF_INET && U.udp4_fd >= 0) {
        struct sockaddr_in sin;

        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_port = htons(b->peer_port);
        memcpy(&sin.sin_addr, b->peer.addr, 4);
        return (int)sendto(U.udp4_fd, pkt, len, 0,
                           (struct sockaddr *)&sin, sizeof(sin));
    }
    if (b->peer.af == AF_INET6 && U.udp6_fd >= 0) {
        struct sockaddr_in6 sin6;

        memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = htons(b->peer_port);
        memcpy(&sin6.sin6_addr, b->peer.addr, 16);
        return (int)sendto(U.udp6_fd, pkt, len, 0,
                           (struct sockaddr *)&sin6, sizeof(sin6));
    }

    errno = EAFNOSUPPORT;
    return -1;
}

static void handle_uplink(int tun_fd)
{
    /*
     * 上行只能带一个 TEID。用**主承载**（erab_id 最小 ≈ 默认承载）。
     *
     * 为什么不是「最后注册的那条」：E-RAB 的建立顺序不保证；而且默认承载
     * 是 QCI 5（信令）/ QCI 9（数据），专用承载才是 QCI 1（语音）。
     * 把语音包从信令承载发出去，核心网侧的 SDF 仍然按五元组分类，
     * 转发不受影响，但语义上应该走默认承载。
     */
    uint32_t teid = ltesim_session_primary_teid(tun_fd);
    const ltesim_bearer_t *b;

    if (teid == 0)
        return;    /* 表项已被删，事件是批处理里的陈旧项 */

    b = ltesim_session_get(teid);
    if (!b)
        return;

    for (;;) {
        uint8_t in[PKT_BUF];
        uint8_t out[PKT_BUF + GTPU_HDR_MIN_LEN];
        ssize_t n;
        int olen;

        n = read(b->tun_fd, in, sizeof(in));
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;
            if (errno == EINTR)
                continue;
            U.st.tx_read_errors++;
            break;
        }
        if (n == 0)
            break;     /* IFF_NO_PI 下不该出现；出现就当作空 */

        olen = gtpu_encap(out, sizeof(out), b->peer_teid,
                          in, (size_t)n);
        if (olen < 0) {
            U.st.tx_errors++;
            continue;
        }
        if (send_to_peer(b, out, (size_t)olen) < 0) {
            U.st.tx_errors++;
            continue;
        }
        U.st.tx_pkts++;
        U.st.tx_bytes += (uint64_t)n;
    }
}

/* ── 队列处理 ─────────────────────────────────────────────────────── */

static void apply_op(const uplane_op_t *op)
{
    if (op->is_del) {
        int fd = -1;

        /* DEL 与 close 都在数据面线程里做：同一个线程既在 epoll_wait
         * 又在关 fd，就不存在「fd 号被回收后读到别人的包」的竞态。
         *
         * ⚠ 只在**最后一条**用到这个 fd 的承载被删时才 close：
         *   同一 UE 的多个 E-RAB 共用同一个 tun（见 session.h 的说明）。
         *   每条承载都 close 一次的话，第二次关掉的是已经被内核回收、
         *   又被别的 UE 拿到的 fd 号 —— 那个 UE 的 tun 会凭空消失。 */
        if (ltesim_session_del_ref(op->b.teid, &fd) == 0 && fd >= 0) {
            /* del_ref 只在「最后一条引用」时交还 fd，所以这里 DEL+close 安全 */
            epoll_ctl(U.epoll_fd, EPOLL_CTL_DEL, fd, NULL);
            close(fd);
        }
        return;
    }

    if (ltesim_session_add(&op->b) < 0) {
        /*
         * **不要 close 这个 fd。**
         *
         * 它属于这个 UE 的 tun，同 UE 的其它承载（以及后续重试）还在用它。
         * 一关就把整个 tun 销毁 —— 那个 UE 会静默丢所有包，而它仍然
         * attached、所有控制面判据全绿。实测踩过：TEID 重复导致第二个 UE
         * 的 tun 被这里关掉。
         * fd 的释放只发生在「最后一条引用它的承载被删」（session_del_ref）。
         */
        fprintf(stderr, "[uplane] 承载 TEID=%u 入表失败: %s（保留 tun fd=%d，"
                "交给重试）\n", op->b.teid, strerror(errno), op->b.tun_fd);
        return;
    }
    /*
     * 只有这个 fd **第一次**出现时才 ADD。
     *
     * EEXIST 不代表出错 —— 它说明这个 tun 上已经有别的承载注册过了
     * （同一 UE 的第二个 E-RAB）。这时候什么都不用做：epoll 的 tag 是
     * fd，事件已经会送到 handle_uplink，那里按主承载取 TEID。
     *
     * 关键是**不能在失败时 close(fd)**：那会把整个 UE 的 tun 销毁，
     * 而它仍然 attached —— 一个「控制面全绿、数据全丢」的静默故障。
     */
    if (epoll_add(U.epoll_fd, op->b.tun_fd, (uint64_t)op->b.tun_fd) < 0) {
        if (errno == EEXIST)
            return;     /* 同一 tun 的第二条承载，正常 */

        {
            ltesim_bearer_t tmp;

            fprintf(stderr, "[uplane] TEID=%u 的 tun(fd=%d) 加入 epoll 失败: "
                    "%s（保留 fd，交给重试）\n",
                    op->b.teid, op->b.tun_fd, strerror(errno));
            ltesim_session_del(op->b.teid, &tmp);
        }
    }
}

static void drain_queue(void)
{
    uplane_op_t op;

    while (queue_pop(&op) == 0)
        apply_op(&op);
}

static void drain_wake(void)
{
    uint64_t v;

    while (read(U.wake_fd, &v, sizeof(v)) > 0)
        ;
}

/* ── 线程 ─────────────────────────────────────────────────────────── */

static void *uplane_main(void *arg)
{
    struct epoll_event evs[64];

    (void)arg;

    while (atomic_load(&U.running)) {
        int n, i;

        n = epoll_wait(U.epoll_fd, evs, 64, -1);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        for (i = 0; i < n; i++) {
            uint64_t tag = evs[i].data.u64;

            if (tag == EV_WAKE) {
                drain_wake();
                drain_queue();
            } else if (tag == EV_UDP4) {
                handle_downlink(U.udp4_fd);
            } else if (tag == EV_UDP6) {
                handle_downlink(U.udp6_fd);
            } else {
                handle_uplink((int)tag);
            }
        }
    }

    return NULL;
}

/* ── 对外接口 ─────────────────────────────────────────────────────── */

int ltesim_uplane_start(const ltesim_ip_t *bind_ip, uint16_t port)
{
    int e;

    if (U.started) {
        errno = EALREADY;
        return -1;
    }

    memset(&U.st, 0, sizeof(U.st));
    ltesim_session_init();
    U.head = U.tail = 0;

    U.epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (U.epoll_fd < 0)
        goto fail;

    U.wake_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (U.wake_fd < 0)
        goto fail;
    if (epoll_add(U.epoll_fd, U.wake_fd, EV_WAKE) < 0)
        goto fail;

    U.udp4_fd = bind_udp(AF_INET, bind_ip, port);
    if (U.udp4_fd >= 0 &&
            epoll_add(U.epoll_fd, U.udp4_fd, EV_UDP4) < 0)
        goto fail;

    U.udp6_fd = bind_udp(AF_INET6, NULL, port);
    if (U.udp6_fd >= 0 &&
            epoll_add(U.epoll_fd, U.udp6_fd, EV_UDP6) < 0)
        goto fail;

    if (U.udp4_fd < 0 && U.udp6_fd < 0) {
        errno = EADDRINUSE;
        goto fail;
    }
    if (U.udp4_fd < 0)
        fprintf(stderr, "[uplane] 端口 %u 的 IPv4 socket 不可用: %s\n",
                port, strerror(errno));
    if (U.udp6_fd < 0)
        fprintf(stderr, "[uplane] 端口 %u 的 IPv6 socket 不可用: %s\n",
                port, strerror(errno));

    atomic_store(&U.running, 1);
    if (pthread_create(&U.tid, NULL, uplane_main, NULL) != 0)
        goto fail;
    pthread_setname_np(U.tid, "ltesim-up");
    U.started = 1;

    return 0;

fail:
    e = errno;
    if (U.udp6_fd >= 0) { close(U.udp6_fd); U.udp6_fd = -1; }
    if (U.udp4_fd >= 0) { close(U.udp4_fd); U.udp4_fd = -1; }
    if (U.wake_fd >= 0) { close(U.wake_fd); U.wake_fd = -1; }
    if (U.epoll_fd >= 0) { close(U.epoll_fd); U.epoll_fd = -1; }
    errno = e;
    return -1;
}

static void close_tun(const ltesim_bearer_t *b, void *arg)
{
    (void)arg;
    close(b->tun_fd);
}

void ltesim_uplane_stop(void)
{
    if (!U.started)
        return;

    atomic_store(&U.running, 0);
    {
        uint64_t one = 1;
        ssize_t n = write(U.wake_fd, &one, sizeof(one));
        (void)n;
    }
    pthread_join(U.tid, NULL);

    ltesim_session_foreach(close_tun, NULL);
    ltesim_session_fini();

    if (U.udp6_fd >= 0) close(U.udp6_fd);
    if (U.udp4_fd >= 0) close(U.udp4_fd);
    if (U.wake_fd >= 0) close(U.wake_fd);
    if (U.epoll_fd >= 0) close(U.epoll_fd);
    U.udp6_fd = U.udp4_fd = U.wake_fd = U.epoll_fd = -1;
    U.started = 0;
}

int ltesim_uplane_add_bearer(const ltesim_bearer_t *b)
{
    uplane_op_t op;

    if (!b || b->tun_fd < 0 || b->teid == 0) {
        errno = EINVAL;
        return -1;
    }

    memset(&op, 0, sizeof(op));
    op.is_del = 0;
    op.b = *b;
    return queue_push(&op);
}

int ltesim_uplane_del_bearer(uint32_t teid)
{
    uplane_op_t op;

    if (teid == 0) {
        errno = EINVAL;
        return -1;
    }

    memset(&op, 0, sizeof(op));
    op.is_del = 1;
    op.b.teid = teid;
    return queue_push(&op);
}

void ltesim_uplane_get_stats(ltesim_uplane_stats_t *out)
{
    if (!out)
        return;
    *out = U.st;
}
