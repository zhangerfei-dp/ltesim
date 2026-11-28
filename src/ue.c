/*
 * ue_sim.c —— 4G 信令专用 UE 模拟器（单进程 = 1 个 eNB + N 个 UE）
 *
 * ============================================================================
 * 为什么需要它
 *
 *   原来的 4G 工装是 srsENB + srsUE（srsLTE），每对容器实测
 *     约 1.75 GB 内存、1.1 个核 —— 大头全在**物理层**：
 *     ZMQ 虚拟射频 + OFDM 调制解调 + 调度器。
 *   但测核心网的信令容量根本不需要无线电：MME 只认 S1AP(SCTP) 和 NAS。
 *   一个 UE 附着，对 MME 而言就是几条 S1AP 消息 + 几条 NAS 消息。
 *
 *   于是这里直接实现「高层」：
 *     SCTP ── S1AP(ASN.1 PER) ── NAS(EMM/ESM)
 *   编解码全部复用 open5gs 自己的库（libogss1ap / libogsnas-eps），
 *   不手写 ASN.1 —— 那是这个文件里最不该自己发明的东西。
 *
 * ============================================================================
 * 为什么不用密码学
 *
 *   MME 的 mme.yaml 是
 *       integrity_order : [ EIA2, EIA1, EIA0 ]
 *       ciphering_order : [ EEA0, EEA1, EEA2 ]
 *   本模拟器在 UE Network Capability 里**只声明 EEA0 + EIA0**，
 *   于是 MME 必然选空算法。open5gs 侧有一段：
 *       if (mme_ue->selected_enc_algorithm == 0) ciphered = 0;
 *       if (mme_ue->selected_int_algorithm == 0) integrity_protected = 0;
 *   所以 NAS 是明文，MAC 不校验 —— 不需要实现 Snow3G/AES/ZUC，
 *   但**鉴权**仍然真做（Milenage 算 RES），否则 MME 不会放行。
 *   这也意味着：这个模拟器验证的是真实的信令流程，只是没有加密开销。
 *
 * ============================================================================
 * 用法
 *
 *   ue_sim -n 500 -m 172.22.0.9 -p 36412 \
 *          --imsi-base 001010000080000 --apn internet \
 *          [--churn 300] [--rate 100] [--timeout 20] [-v]
 *
 *   一个进程就是一个 eNB。所有 UE 复用同一条 SCTP 关联
 *   （S1AP 本来就是这样复用的：靠 eNB-UE-S1AP-ID 区分）。
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <unistd.h>
#include <getopt.h>
#include <signal.h>
#include <time.h>
#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <arpa/inet.h>          /* inet_pton —— S1-U 端点跟随 --local-ip 用 */
#include <netinet/in.h>

#include "ogs-core.h"
#include "ogs-sctp.h"
#include "ogs-s1ap.h"
#include "ogs-nas-eps.h"
#include "ogs-crypt.h"

/*
 * 用户面模块（ltesim 的 src/）。
 *
 * 这四个文件**不依赖 open5gs**：GTP-U 编解码、tun、承载表、数据面线程
 * 都能在任意一台有 gcc 的机器上单独编译和测试（见 ltesim/Makefile 的
 * make check）。这样做的原因很实际：这些代码错了会**静默丢包**，
 * 必须能在不搭核心网的前提下逐字节验证。
 */
#include "bearer.h"
#include "gtpu.h"
#include "session.h"
#include "tun.h"
#include "uplane.h"

#define MAX_UE 20000

/* ── 状态机 ─────────────────────────────────────────────────────────── */
typedef enum {
    UE_IDLE = 0,      /* 尚未发 Attach Request */
    UE_WAIT_AUTH,     /* 已发 Attach Request，等 Authentication Request */
    UE_WAIT_SMC,      /* 已回 Authentication Response，等 Security Mode Command */
    UE_ATTACHED,      /* 已回 Attach Complete */
    UE_DETACHING,     /* 已发 Detach Request */
    UE_DEAD
} ue_state_t;

static const char *state_name[] = {
    "idle", "wait-auth", "wait-smc", "attached", "detaching", "dead"
};

typedef struct sim_ue_s {
    struct sim_ue_s *next;

    int                 idx;
    uint32_t            enb_id;       /* eNB-UE-S1AP-ID（我们自己的） */
    uint32_t            mme_id;       /* MME-UE-S1AP-ID（MME 分的） */
    uint32_t            mme_id_set;

    char                imsi_bcd[16];
    uint8_t             imsi[OGS_MAX_IMSI_LEN];
    int                 imsi_len;
    uint8_t             k[16];
    uint8_t             opc[16];

    /* 鉴权之后派生出的密钥（TS 33.401） */
    uint8_t             kasme[32];
    uint8_t             knas_int[16];
    int                 int_alg;      /* 0=EEA0 空完整性（不可用）2=EIA2 */
    int                 enc_alg;      /* 0=EEA0 空加密 */

    ue_state_t          state;
    uint64_t            deadline_ms;
    int                 attempts;
    uint32_t            ul_count;
    uint32_t            dl_count;
    int                 attach_complete_sent;
    int                 mac_check_ok;

    /* InitialContextSetupRequest 里要回复的 E-RAB */
    int                 rab_n;
    uint8_t             rab_id[OGS_MAX_NUM_OF_BEARER];

    /* ── 用户面（S1-U） ───────────────────────────────────────────── */
    ltesim_ip_t         ue_ip;        /* 来自 Attach Accept 的 PAA */
    int                 ue_ip_known;
    int                 tun_fd;       /* -1 = 尚未创建；每个 UE 一个 tun */
    char                tun_name[16];
    int                 n_up_bearer;
    struct {
        int         used;
        int         erab_id;
        uint32_t    teid;         /* **我们**通告给 SGW-U 的下行 TEID */
        uint32_t    peer_teid;    /* 上行封装用的 SGW-U TEID */
        ltesim_ip_t peer;         /* SGW-U 地址 */
        int         registered;   /* 已在数据面注册 */
    } up_bearer[OGS_MAX_NUM_OF_BEARER];
} sim_ue_t;

/* ── 全局 ───────────────────────────────────────────────────────────── */
static ogs_sock_t     *g_sock;
static ogs_sockaddr_t *g_mme_addr;
static ogs_hash_t     *g_by_enb_id;

static sim_ue_t       *g_ues;            /* 数组 */
static int             g_n_ue;
static int             g_n_attached;
static int             g_n_attaching;
static int             g_n_failed;
static int             g_n_detached;   /* 当前处于 IDLE 但曾经附着过的 */

static uint64_t        g_attached_total;
static uint64_t        g_failed_total;

static ogs_pkbuf_t    *g_setup_req;      /* S1SetupRequest，重发用 */

/* 配置 */
static const char     *opt_mme_ip   = "172.22.0.9";
static int             opt_mme_port = 36412;
static int             opt_n_ue     = 10;
static const char     *opt_imsi_base = "001010000080000";
static const char     *opt_apn      = "internet";
static int             opt_churn    = 0;      /* 秒；0 = 不 churn（旧语义，保留） */
static int             opt_churn_batch = 1;   /* 每个间隔 detach 几个 UE */
/*
 * 连续 churn（2026-11-18）：把 UE 分成两段
 *   前 (total - pool) 个 = **稳定池**，永远保持附着，绝不 detach
 *   后 pool 个          = **churn 池**，每秒匀速滚动 detach → 重新附着
 *
 * 这样两个约束同时成立：
 *   · 在线数恒 >= total - pool（稳定池满员 + churn 池多数在线）
 *   · 任何一秒都有 UE 在 detach/attach（churn 池滚动）
 *
 * 旧实现是「每 S 秒 detach 1 个」，在 1000 个 UE 里等于看不见
 * （实测 Session Birth/Death 只有 0.098/s），不算有效的 churn 压力。
 */
static int             opt_churn_rate = 0;    /* 每秒 detach 几个（连续模式） */
static int             opt_churn_pool = 0;    /* 只有最后 N 个 UE 参与 churn */
static unsigned long long g_churn_cycles;     /* 累计 detach 次数 */
static double          g_churn_tokens;        /* 连续模式的令牌桶 */
static int             opt_rate     = 100;    /* 每秒最多发起多少个附着 */
static int             opt_timeout  = 20;     /* 单个 UE 附着超时（秒） */
static int             opt_verbose  = 0;
static const char     *opt_local_ip = NULL;   /* 绑定的源地址（= eNB 的 IP） */
static int             opt_s1u_port = 2152;   /* S1-U 本地 UDP 端口；0 = 关闭用户面 */
                                              /* ⚠ 端口必须与 SGW-U 的发往端口一致：
                                               * 协议固定 2152，改它必然下行全丢 */
static int             g_uplane_started;      /* 数据面线程已起 */
static int             g_uplane_broken;       /* 起不来时只警告一次，不逐 UE 刷屏 */
static int             g_tun_warned;          /* 同上：缺 UE 地址时只警告一次 */
static ltesim_ip_t     g_s1u_bind;            /* 数据面绑定的地址（= 通告给 SGW-U 的） */
static int             g_s1u_bind_set;
static volatile int    g_stop;
static int             g_link_dead;    /* SCTP 关联已断（用于退出码与日志） */

/* PLMN / TAI / CGI（与 DUT 的 mme.yaml 一致：MCC 001 / MNC 01 / TAC 1） */
static uint8_t  g_plmn_id[OGS_PLMN_ID_LEN] = { 0x00, 0xf1, 0x10 };
static uint16_t g_tac = 1;
static uint32_t g_cell_id = 0x1079baf0;
static uint32_t g_enb_id_value = 0x19B;

/*
 * 自带日志，不用 ogs_info/ogs_warn 宏。
 *
 * 那两个宏里的 OGS_LOG_DOMAIN 被硬编码成 1，而域 1 只有
 * ogs_app_initialize()（完整的 NF 才调）才会注册。本程序只调
 * ogs_core_initialize()，用它们会直接触发
 *   FATAL: ogs_log_vprintf: should not be reached
 * 一个压测工具不该为了打一行日志去初始化整个 app 框架。
 */
static void sim_log(const char *lvl, const char *fmt, ...)
{
    struct timespec ts;
    va_list ap;

    clock_gettime(CLOCK_REALTIME, &ts);
    fprintf(stderr, "%02d:%02d:%02d.%03ld %s ",
            (int)((ts.tv_sec / 3600) % 24), (int)((ts.tv_sec / 60) % 60),
            (int)(ts.tv_sec % 60), ts.tv_nsec / 1000000, lvl);

    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);

    fputc('\n', stderr);
}

#define LOGI(...) sim_log("INFO ", __VA_ARGS__)
#define LOGW(...) sim_log("WARN ", __VA_ARGS__)
#define LOGE(...) sim_log("ERROR", __VA_ARGS__)

static void ue_mark_attached(sim_ue_t *ue, const char *why);
/* [2026-11-21] 前向声明：新增的 handle_e_rab_setup_request() 出现在定义之前。
 *   原来没声明也能编（隐式 int），但一旦先用到它的是个返回指针的函数，
 *   隐式声明与真实定义冲突就变成硬错误。补上本来就该有的声明。 */
static sim_ue_t *ue_find_by_enb_id(uint32_t id);
static void handle_e_rab_setup_request(S1AP_E_RABSetupRequest_t *req);
static int ue_route_table(const sim_ue_t *ue);
static int ue_route_pref(const sim_ue_t *ue);

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ══════════════════════════════════════════════════════════════════════
 * 用户面（S1-U）
 *
 * 原来的模拟器在 E-RAB 响应里回一个**编造的** GTP-TEID：MME/SGW 会照着它
 * 把下行 GTP-U 发过来，但没有进程收、地址也不存在，包在 ARP 阶段就没了
 * （tools/sxa-egress-check.sh 记录过这件事）。现在补上真实的一条：
 *
 *   上行：tun → GTP-U(TEID=SGW-U 给的) → SGW-U:2152
 *   下行：GTP-U(TEID=我们给的) → 按 TEID 查表 → tun
 *
 * 每个 UE 一个 tun（ltesim<idx>），地址来自 Attach Accept 里的 PAA。
 * 同一 UE 的多个承载（默认 + 专用）**共用一个 tun**：
 *   · 下行按 TEID 分派，多个 TEID 都能落到同一个 fd（承载表按 fd 引用
 *     计数，最后一个承载删除时才 close）
 *   · 上行走**默认承载**的 TEID。真实 UE 按 QoS 把包分到不同承载；
 *     这里不做 QoS 分类（DESIGN §6 已声明）。核心网侧的上行 PDR 仍然按
 *     五元组匹配，所以 RTP 依旧会被分到语音承载的 FAR —— 缺的只是无线电
 *     侧的 QoS，而这一层本来就不存在。
 * ══════════════════════════════════════════════════════════════════════ */

static uint32_t ue_up_teid(sim_ue_t *ue, int erab_id)
{
    int i;

    for (i = 0; i < OGS_MAX_NUM_OF_BEARER; i++)
        if (ue->up_bearer[i].used && ue->up_bearer[i].erab_id == erab_id)
            return ue->up_bearer[i].teid;
    return 0;
}

static void ue_up_reset(sim_ue_t *ue)
{
    int i;

    /* 先撤策略路由 —— 它需要 ue_ip 和 tun_name，后面会被清掉。
     * 不撤的话 rule 会一直留着（tun 消失后指向空表），churn 几百次之后
     * 主机的 rule 列表会变得很长，而且那些 UE 地址被重新分配时会命中旧表。 */
    if (ue->ue_ip_known && ue->ue_ip.af == AF_INET && ue->tun_name[0]) {
        uint32_t a4;
        int tbl = ue_route_table(ue);
        memcpy(&a4, ue->ue_ip.addr, 4);
        (void)tun_route_del_ue(a4, ue->tun_name, tbl, ue_route_pref(ue));
    }

    {
        int any_registered = 0;

        for (i = 0; i < OGS_MAX_NUM_OF_BEARER; i++) {
            if (ue->up_bearer[i].used && ue->up_bearer[i].registered) {
                ltesim_uplane_del_bearer(ue->up_bearer[i].teid);
                any_registered = 1;
            }
            memset(&ue->up_bearer[i], 0, sizeof(ue->up_bearer[i]));
        }

        /*
         * fd 的所有权：
         *   · 有承载注册过 → 已移交数据面，最后一个引用删除时由它 close
         *   · 一条都没注册成功 → 还在我们手上，必须自己关（否则泄漏 fd；
         *     泄漏到耗尽后 tun_create 全失败，症状是「后面所有 UE 没用户面」）
         */
        if (!any_registered && ue->tun_fd >= 0)
            close(ue->tun_fd);
    }
    ue->n_up_bearer = 0;
    ue->tun_fd = -1;
    ue->tun_name[0] = '\0';
    ue->ue_ip_known = 0;
    memset(&ue->ue_ip, 0, sizeof(ue->ue_ip));
}

/*
 * 策略路由规则的**优先级**（ip rule 的 pref）。
 *
 * ⚠ 必须 < 32766，否则规则排在 main 表（32766）之后，永远不生效。
 *
 * 2026-11-28 实测的坑：原来直接用表号当 pref（15869712）。
 * `ip rule show` 里规则是存在的、`ip route show table` 也有 default，
 * 但 `ip route get 10.20.0.1 from 10.67.0.104` 返回的是 `dev eno1` ——
 * main 表里的直连网段先命中，我的规则根本没被查到。
 *
 * 症状是最坏的一种：**判据绿了但没干活**。当时 ping 是通的（走物理网卡
 * 直连到 DUT 的地址），而 STATS-UP 的 tx/rx 全是 0 —— 一个包都没进 tun。
 *
 * 区间选 10000~29999：
 *   · 避开 0（UERANSIM）、900、5206~5230（PacketRusher）、32766/32767（系统表）
 *   · 仍远低于 32766
 * 多个实例共用这段 pref 是安全的：规则按 `from <UE 地址>` 精确匹配，
 * 地址不同就不会互相劫持。
 */
static int ue_route_pref(const sim_ue_t *ue)
{
    return 10000 + (ue->idx % 20000);
}

/*
 * 这个 UE 的策略路由表号。
 *
 * 必须**全局唯一**：两个 ltesim 实例都用 --local-ip 的不同地址，
 * 各自的 idx 都从 0 开始 —— 只用 idx 会让两个实例抢同一张表，
 * 后果是 A 实例的 UE 发出去的包按 B 实例的 default 路由走。
 *
 * 组合方式：本地地址末字节 << 16 | idx。末字节不同 ⇒ 区间不重叠。
 */
static int ue_route_table(const sim_ue_t *ue)
{
    uint8_t last = 0;

    if (opt_local_ip) {
        struct in_addr a;

        if (inet_pton(AF_INET, opt_local_ip, &a) == 1)
            last = ((const uint8_t *)&a)[3];
    }
    return 10000 + ((int)last << 16) + (ue->idx & 0xFFFF);
}

static int ue_up_ensure_tun(sim_ue_t *ue)
{
    char want[16], actual[16];
    char ipstr[64];
    uint32_t addr_be;
    int fd;

    if (ue->tun_fd >= 0) {
        /* fd 可能已经被关掉了（承载被删 / 别处的 close）。
         * F_GETFD 是唯一可靠的「这个 fd 还有效吗」判断 —— 直接信任
         * ue->tun_fd >= 0 会在 fd 失效后把新承载注册到一个死 fd 上。 */
        if (fcntl(ue->tun_fd, F_GETFD) >= 0)
            return 0;

        ue->tun_fd = -1;
        ue->tun_name[0] = '\0';
        ue->n_up_bearer = 0;
        /* 本 UE 的承载都指向那个死 tun —— 全部标记为未注册，随后重建 */
        {
            int k;
            for (k = 0; k < OGS_MAX_NUM_OF_BEARER; k++) {
                if (ue->up_bearer[k].used) {
                    if (ue->up_bearer[k].registered)
                        ltesim_uplane_del_bearer(ue->up_bearer[k].teid);
                    ue->up_bearer[k].registered = 0;
                }
            }
        }
        LOGW("[%s] tun 的 fd 已失效，重建", ue->imsi_bcd);
    }

    if (!ue->ue_ip_known || ue->ue_ip.af != AF_INET) {
        if (!g_tun_warned) {
            LOGW("用户面：还没有 UE 的 IPv4 地址（等 Attach Accept 的 PAA），"
                 "暂不建 tun");
            g_tun_warned = 1;
        }
        return -1;
    }

    snprintf(want, sizeof(want), "ltesim%d", ue->idx);
    fd = tun_create(want, actual);
    if (fd < 0) {
        if (!g_uplane_broken) {
            LOGW("用户面：建 tun 失败（%s）——需要 /dev/net/tun 与 "
                 "CAP_NET_ADMIN；信令不受影响，但只有控制面",
                 strerror(errno));
            g_uplane_broken = 1;
        }
        return -1;
    }

    /* 先关 IPv6 再 UP：否则内核会发 RS/MLD，它们会被当作上行 GTP-U
     * 送进核心网（实测每个承载 1~3 个包，且来自一个没有 IPv6 会话的 UE）。 */
    if (tun_disable_ipv6(actual) < 0 && errno != ENOENT)
        LOGW("[%s] 关闭 %s 的 IPv6 失败：%s", ue->imsi_bcd, actual,
                strerror(errno));

    memcpy(&addr_be, ue->ue_ip.addr, 4);
    if (tun_set_ipv4(actual, addr_be, 32) < 0) {
        LOGE("[%s] 给 %s 配地址失败：%s", ue->imsi_bcd, actual,
                strerror(errno));
        close(fd);
        return -1;
    }
    if (tun_set_mtu(actual, 1400) < 0 && opt_verbose)
        LOGW("[%s] 设置 %s 的 MTU 失败：%s", ue->imsi_bcd, actual,
                strerror(errno));
    if (tun_up(actual) < 0) {
        LOGE("[%s] 拉起 %s 失败：%s", ue->imsi_bcd, actual, strerror(errno));
        close(fd);
        return -1;
    }

    /* 策略路由：只让「源地址 = 这个 UE」的包走 tun。
     *
     * 必须在 tun_up **之后**装：设备 DOWN 时内核拒绝 default dev 路由，
     * 返回 ENETDOWN（实测）。而不装的话 UE 的包会按目的地址选路、从
     * 物理网卡直接出去 —— 一个包都到不了 tun（实测 ping 100% 丢，
     * 而 eUPF 侧计数一动不动）。 */
    {
        int tbl = ue_route_table(ue);

        if (tun_route_add_ue(addr_be, actual, tbl, ue_route_pref(ue)) < 0) {
            LOGW("[%s] 装策略路由失败（%s）：这个 UE 能收下行，但主动发包"
                 "会从物理网卡出去。table=%d",
                    ue->imsi_bcd, strerror(errno), tbl);
        } else if (opt_verbose) {
            LOGI("[%s] 策略路由：from %s lookup %d pref %d, default dev %s",
                    ue->imsi_bcd,
                    ltesim_ip_to_str(&ue->ue_ip, ipstr, sizeof(ipstr)),
                    tbl, ue_route_pref(ue), actual);
        }
    }

    ue->tun_fd = fd;
    snprintf(ue->tun_name, sizeof(ue->tun_name), "%s", actual);
    LOGI("[%s] 用户面就绪：tun %s（%s/32）", ue->imsi_bcd, actual,
            ltesim_ip_to_str(&ue->ue_ip, ipstr, sizeof(ipstr)));
    return 0;
}

/*
 * 为一个 E-RAB 预留承载：解析出的对端参数先记下，TEID 立刻分配
 * （E-RAB 响应里要用），tun 和数据面注册等 UE 地址到手后再做。
 */
static uint32_t ue_up_reserve(sim_ue_t *ue, int erab_id,
        const ltesim_ip_t *peer, uint32_t peer_teid)
{
    int i, slot = -1;

    if (opt_s1u_port == 0)
        return 0;

    for (i = 0; i < OGS_MAX_NUM_OF_BEARER; i++) {
        if (ue->up_bearer[i].used && ue->up_bearer[i].erab_id == erab_id) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        for (i = 0; i < OGS_MAX_NUM_OF_BEARER; i++) {
            if (!ue->up_bearer[i].used) {
                slot = i;
                break;
            }
        }
    }
    if (slot < 0) {
        LOGW("[%s] 承载数超过 %d，E-RAB %d 的用户面被丢弃",
                ue->imsi_bcd, OGS_MAX_NUM_OF_BEARER, erab_id);
        return 0;
    }

    /*
     * 同一个 E-RAB 被下发两次（MME 在 InitialContextSetupRequest 和
     * 随后的 E-RABSetupRequest 里都可能带默认承载 E-RAB 5）时，必须**幂等**。
     *
     * 早期实现在这里先 del_bearer 再重新分配 TEID。后果是：
     *   · del_bearer 关掉了这个 UE 的 tun（承载是 tun 的最后引用）
     *   · ue->tun_fd 仍是旧值，ue_up_ensure_tun 的 `>= 0` 判断认为 tun 还在
     *   · 新承载被注册到一个**已经关闭的 fd** 上
     * 实测症状：10 个 UE 全部 attached，但只有 9 个 tun、9 条承载，
     * 缺的那个 UE ping 稳定 100% 丢。
     *
     * 正确做法：保留原 TEID 与注册状态，只刷新对端参数。
     * TEID 复用在这里是安全的 —— 它就是同一个 E-RAB。
     */
    if (ue->up_bearer[slot].used) {
        ue->up_bearer[slot].peer = *peer;
        ue->up_bearer[slot].peer_teid = peer_teid;
        return ue->up_bearer[slot].teid;
    }

    memset(&ue->up_bearer[slot], 0, sizeof(ue->up_bearer[slot]));
    ue->up_bearer[slot].used = 1;
    ue->up_bearer[slot].erab_id = erab_id;
    ue->up_bearer[slot].teid = ltesim_teid_alloc();
    ue->up_bearer[slot].peer = *peer;
    ue->up_bearer[slot].peer_teid = peer_teid;
    ue->n_up_bearer++;

    return ue->up_bearer[slot].teid;
}

/* 把已预留、但还没注册的承载真正接入数据面（需要 UE 地址已知） */
static void ue_up_activate_pending(sim_ue_t *ue)
{
    int i;

    if (opt_s1u_port == 0)
        return;

    for (i = 0; i < OGS_MAX_NUM_OF_BEARER; i++) {
        ltesim_bearer_t b;

        if (!ue->up_bearer[i].used || ue->up_bearer[i].registered)
            continue;
        if (ue_up_ensure_tun(ue) < 0)
            continue;

        if (!g_uplane_started) {
            if (ltesim_uplane_start(g_s1u_bind_set ? &g_s1u_bind : NULL,
                        (uint16_t)opt_s1u_port) < 0) {
                if (!g_uplane_broken) {
                    LOGW("用户面：UDP %d 起不来（%s）——只有控制面",
                            opt_s1u_port, strerror(errno));
                    g_uplane_broken = 1;
                }
                continue;
            }
            g_uplane_started = 1;
        }

        memset(&b, 0, sizeof(b));
        b.teid = ue->up_bearer[i].teid;
        b.peer_teid = ue->up_bearer[i].peer_teid;
        b.peer = ue->up_bearer[i].peer;
        b.peer_port = GTPU_PORT;
        b.tun_fd = ue->tun_fd;
        b.erab_id = ue->up_bearer[i].erab_id;
        b.ue_idx = ue->idx;
        snprintf(b.tun_name, sizeof(b.tun_name), "%s", ue->tun_name);

        if (ltesim_uplane_add_bearer(&b) < 0) {
            LOGW("[%s] 承载 E-RAB %d 注册失败（%s）", ue->imsi_bcd,
                    ue->up_bearer[i].erab_id, strerror(errno));
            continue;
        }
        ue->up_bearer[i].registered = 1;

        if (opt_verbose) {
            char ipstr[64];
            LOGI("[%s] S1-U 承载 E-RAB %d：下行 TEID 0x%08x，上行 TEID "
                 "0x%08x → %s:%d", ue->imsi_bcd, ue->up_bearer[i].erab_id,
                 ue->up_bearer[i].teid, ue->up_bearer[i].peer_teid,
                 ltesim_ip_to_str(&ue->up_bearer[i].peer, ipstr, sizeof(ipstr)),
                 GTPU_PORT);
        }
    }
}

/*
 * 从 Attach Accept 的 ESM 容器里学 UE 的 PDN 地址。
 *
 * 容器里是 open5gs MME 用 plain_encode 打的 Activate Default EPS Bearer
 * Context Request（见 src/mme/esm-build.c）。open5gs 的 libnas-eps 有它的
 * 解码器，所以直接复用 —— 自己按字节找 PDN Address IE 是没必要的风险。
 */
static void ue_learn_pdn_address(sim_ue_t *ue, void *buf, uint16_t len)
{
    ogs_pkbuf_t *pkbuf;
    ogs_nas_eps_message_t m;

    if (!ue || !buf || len == 0)
        return;

    pkbuf = ogs_pkbuf_alloc(NULL, len + 128);
    if (!pkbuf)
        return;
    ogs_pkbuf_reserve(pkbuf, 128);
    ogs_pkbuf_put_data(pkbuf, buf, len);

    memset(&m, 0, sizeof(m));
    if (ogs_nas_esm_decode(&m, pkbuf) == OGS_OK &&
            m.esm.h.message_type ==
                OGS_NAS_EPS_ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REQUEST) {
        ogs_nas_pdn_address_t *pa =
            &m.esm.activate_default_eps_bearer_context_request.pdn_address;
        char ipstr[64];

        memset(&ue->ue_ip, 0, sizeof(ue->ue_ip));
        ue->ue_ip_known = 0;

        if (pa->pdn_type == OGS_PDU_SESSION_TYPE_IPV4) {
            ue->ue_ip.af = AF_INET;
            memcpy(ue->ue_ip.addr, &pa->addr, 4);
            ue->ue_ip_known = 1;
        } else if (pa->pdn_type == OGS_PDU_SESSION_TYPE_IPV4V6) {
            ue->ue_ip.af = AF_INET;
            memcpy(ue->ue_ip.addr, &pa->both.addr, 4);
            ue->ue_ip_known = 1;
            LOGW("[%s] PAA 是 IPv4v6：当前只启用 IPv4。tun 的 IPv6 地址"
                 "需要 RA 提供前缀（未实现），所以 v6 侧既不发也不收",
                 ue->imsi_bcd);
        } else if (pa->pdn_type == OGS_PDU_SESSION_TYPE_IPV6) {
            LOGW("[%s] PAA 只有 IPv6：用户面未实现 IPv6 tun 地址"
                 "（见 tun.h），该 UE 的数据面关闭", ue->imsi_bcd);
        } else {
            LOGW("[%s] PAA 的 PDN type %d 不认识，用户面关闭",
                    ue->imsi_bcd, pa->pdn_type);
        }

        if (ue->ue_ip_known)
            LOGI("[%s] PDN 地址 %s", ue->imsi_bcd,
                    ltesim_ip_to_str(&ue->ue_ip, ipstr, sizeof(ipstr)));
    } else if (opt_verbose) {
        LOGI("[%s] ESM 容器无法解析（或不是 Activate Default Bearer）",
                ue->imsi_bcd);
    }

    ogs_pkbuf_free(pkbuf);
}

/*
 * 从 S1AP 的 E-RAB item 里取出 (SGW-U 地址, SGW-U TEID)。
 *
 * transportLayerAddress 是 BIT STRING。⚠ 线缆上的编码首字节是「未用位数」，
 * 而 asn1c 已经把它剥到 bits_unused 里了 —— 谁要是按「首字节是 0x20」
 * 去跳一个字节，IPv4 就只剩 3 字节、地址整体错位。这里用 open5gs 的
 * ogs_asn_BIT_STRING_to_ip() 做转换，正是为了不手工处理这个区别。
 */
static int s1u_from_rab_ies(S1AP_TransportLayerAddress_t *tla,
        S1AP_GTP_TEID_t *teid, ltesim_ip_t *peer, uint32_t *peer_teid)
{
    ogs_ip_t ip;

    if (!tla || !teid || !peer || !peer_teid)
        return -1;
    if (ogs_asn_BIT_STRING_to_ip(tla, &ip) != OGS_OK)
        return -1;

    memset(peer, 0, sizeof(*peer));
    if (ip.ipv4) {
        peer->af = AF_INET;
        memcpy(peer->addr, &ip.addr, 4);
    } else if (ip.ipv6) {
        peer->af = AF_INET6;
        memcpy(peer->addr, &ip.addr6, 16);
    } else {
        return -1;
    }

    return ltesim_parse_gtp_teid(teid->buf, teid->size, peer_teid);
}

/* ══════════════════════════════════════════════════════════════════════
 * SCTP
 * ══════════════════════════════════════════════════════════════════════ */
static int sim_send(ogs_pkbuf_t *pkbuf)
{
    int rv;

    ogs_assert(pkbuf);

    rv = ogs_sctp_sendmsg(g_sock, pkbuf->data, pkbuf->len,
            g_mme_addr, OGS_SCTP_S1AP_PPID, 0);
    ogs_pkbuf_free(pkbuf);

    if (rv < 0) {
        static int logged;

        /*
         * 区分「关联已断」与「瞬态失败」。关联断了必须**大声退出**：
         * 否则已附着的 UE 会一直停在 ATTACHED，attached=1000 一直打印，
         * 而实际上一个包都发不出去 —— 12 小时浸泡可能全程都在空转，
         * 却产出一份漂亮的数据。这是这类工具最危险的失效方式。
         */
        if (errno == ENOTCONN || errno == ECONNRESET || errno == EPIPE ||
                errno == EADDRNOTAVAIL) {
            if (!g_link_dead) {
                LOGE("SCTP 关联已断（%s）—— 停止并退出非 0",
                        strerror(errno));
                g_link_dead = 1;
                g_stop = 1;
            }
            return OGS_ERROR;
        }

        if (!logged) {
            LOGE("SCTP send failed: %s（瞬态，继续）", strerror(errno));
            logged = 1;
        }
        return OGS_ERROR;
    }
    return OGS_OK;
}

static int sctp_connect_to_mme(void)
{
    int rv;
    ogs_sockaddr_t *addr = NULL;
    ogs_sock_t *sock = NULL;

    rv = ogs_getaddrinfo(&addr, AF_UNSPEC, opt_mme_ip, opt_mme_port, 0);
    if (rv != OGS_OK || !addr) {
        LOGE("cannot resolve %s:%d", opt_mme_ip, opt_mme_port);
        return OGS_ERROR;
    }

    sock = ogs_sctp_socket(addr->ogs_sa_family, SOCK_STREAM);
    if (!sock) {
        LOGE("ogs_sctp_socket() failed");
        return OGS_ERROR;
    }

    /* S1AP 靠多条 SCTP stream 复用；一次握手协商 30 条够用 */
    {
        ogs_sockopt_t option;
        memset(&option, 0, sizeof(option));
        option.sctp.sinit_num_ostreams = 30;
        option.sctp.sinit_max_instreams = 30;
        ogs_sctp_initmsg(sock, &option);
    }

    /*
     * 大缓冲：一次附着风暴里 MME 会瞬间下发上千条 DownlinkNASTransport /
     * InitialContextSetupRequest。默认 rcvbuf 会溢出，内核丢包后 SCTP 重传，
     * 重传次数耗尽就 ABORT 整条关联 —— 实测千级 UE 时关联会在
     * ~360~500 个 UE 处直接断掉，之后所有 send 都返回 EADDRNOTAVAIL。
     */
    {
        int sz = 8 * 1024 * 1024;
        ogs_sockopt_t opt;

        memset(&opt, 0, sizeof(opt));
        setsockopt(sock->fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
        setsockopt(sock->fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
        opt.sctp.srto_initial = 1000;
        opt.sctp.srto_min = 500;
        opt.sctp.srto_max = 5000;
        opt.sctp.sinit_max_attempts = 6;
        ogs_sctp_rto_info(sock, &opt);
    }

    /*
     * 绑一个**专属源地址**。
     *
     * MME 用「eNB 的 IP」作为 eNB 的身份。如果上一个模拟器进程刚退出、
     * 而 MME 里的 eNB 上下文还没超时，同一个源地址再连会冲突 ——
     * 实测现象是 S1Setup 刚成功就被 ABORT（"connection refused"），
     * 之后一条 InitialUEMessage 都发不出去。srsENB 每套用独立 IP
     * （10.20.0.203+）也是同一个原因。
     */
    if (opt_local_ip) {
        ogs_sockaddr_t *local = NULL;

        rv = ogs_getaddrinfo(&local, AF_UNSPEC, opt_local_ip, 0, 0);
        if (rv != OGS_OK || !local) {
            LOGE("cannot resolve local ip %s", opt_local_ip);
            return OGS_ERROR;
        }
        rv = ogs_sock_bind(sock, local);
        if (rv != OGS_OK) {
            LOGE("bind %s failed: %s", opt_local_ip, strerror(errno));
            return OGS_ERROR;
        }
        ogs_freeaddrinfo(local);
    }

    rv = ogs_sctp_connect(sock, addr);
    if (rv != OGS_OK) {
        LOGE("connect %s:%d failed: %s",
                opt_mme_ip, opt_mme_port, strerror(errno));
        return OGS_ERROR;
    }

    /*
     * 非阻塞：主循环用 poll 判断可读，但「排空」时会在读完最后一条后再
     * recv 一次 —— 阻塞 socket 会就此永久挂住（实测 CPU 0%、一条消息都不处理）。
     */
    {
        int fl = fcntl(sock->fd, F_GETFL, 0);
        if (fl >= 0)
            fcntl(sock->fd, F_SETFL, fl | O_NONBLOCK);
    }

    g_sock = sock;
    g_mme_addr = addr;

    LOGI("SCTP connected to MME %s:%d", opt_mme_ip, opt_mme_port);
    return OGS_OK;
}

/* IMSI 在 NAS 里是**位域**结构（digit1..digit15），不是字节数组。
 * 照 open5gs tests/common/context.c 的 test_ue_set_mobile_identity_imsi()
 * 逐位填 —— 首字节还混着 odd_even 与 type，memcpy 会错。
 * 放在这里（S1AP 段之前）是有意的：这段不会被单独重写。 */
static void set_mobile_identity_imsi(
        ogs_nas_mobile_identity_imsi_t *id, const char *bcd)
{
    uint8_t d[15] = { 0 };
    int i, n = strlen(bcd);

    ogs_assert(id);
    ogs_assert(n == 15);

    for (i = 0; i < 15; i++)
        d[i] = bcd[i] - '0';

    id->odd_even = OGS_NAS_MOBILE_IDENTITY_ODD;
    id->type = OGS_NAS_EPS_MOBILE_IDENTITY_IMSI;

    id->digit1  = d[0];  id->digit2  = d[1];  id->digit3  = d[2];
    id->digit4  = d[3];  id->digit5  = d[4];  id->digit6  = d[5];
    id->digit7  = d[6];  id->digit8  = d[7];  id->digit9  = d[8];
    id->digit10 = d[9];  id->digit11 = d[10]; id->digit12 = d[11];
    id->digit13 = d[12]; id->digit14 = d[13]; id->digit15 = d[14];
}

/* ══════════════════════════════════════════════════════════════════════
 * S1AP 构造
 * ══════════════════════════════════════════════════════════════════════ */
/*
 * S1AP 的 IE 类型是**逐消息**定义的（S1AP_S1SetupRequestIEs_t、
 * S1AP_InitialUEMessage_IEs_t ...），没有统一的 ProtocolIE_Field 类型。
 * 用宏在调用点把类型带上，比 void* 安全，也省掉每个消息一份复制粘贴。
 */
#define NEXT_IE(TYPE, list, ie_id, crit) \
    do { \
        TYPE *ie__ = CALLOC(1, sizeof(TYPE)); \
        ogs_assert(ie__); \
        ie__->id = (ie_id); \
        ie__->criticality = (crit); \
        ASN_SEQUENCE_ADD((list), ie__); \
        ie = ie__; \
    } while (0)

static ogs_pkbuf_t *build_s1_setup_request(void)
{
    S1AP_S1AP_PDU_t pdu;
    S1AP_InitiatingMessage_t *im = NULL;
    S1AP_S1SetupRequest_t *req = NULL;
    S1AP_S1SetupRequestIEs_t *ie = NULL;
    S1AP_Global_ENB_ID_t *enb_id = NULL;
    S1AP_SupportedTAs_t *tas = NULL;
    S1AP_SupportedTAs_Item_t *item = NULL;
    S1AP_PLMNidentity_t *plmn = NULL;
    S1AP_PagingDRX_t *drx = NULL;

    memset(&pdu, 0, sizeof(pdu));
    pdu.present = S1AP_S1AP_PDU_PR_initiatingMessage;
    pdu.choice.initiatingMessage = CALLOC(1, sizeof(*im));
    im = pdu.choice.initiatingMessage;
    ogs_assert(im);
    im->procedureCode = S1AP_ProcedureCode_id_S1Setup;
    im->criticality = S1AP_Criticality_reject;
    im->value.present = S1AP_InitiatingMessage__value_PR_S1SetupRequest;

    im->value.choice.S1SetupRequest = CALLOC(1, sizeof(*req));
    req = im->value.choice.S1SetupRequest;
    ogs_assert(req);
    req->protocolIEs = ogs_asn_calloc_protocol_ies(&asn_DEF_S1AP_S1SetupRequest);
    ogs_assert(req->protocolIEs);

    /* Global-ENB-ID */
    NEXT_IE(S1AP_S1SetupRequestIEs_t, req->protocolIEs,
            S1AP_ProtocolIE_ID_id_Global_ENB_ID, S1AP_Criticality_reject);
    ie->value.present = S1AP_S1SetupRequestIEs__value_PR_Global_ENB_ID;
    ie->value.choice.Global_ENB_ID = CALLOC(1, sizeof(*enb_id));
    enb_id = ie->value.choice.Global_ENB_ID;
    ogs_assert(enb_id);
    enb_id->eNB_ID = CALLOC(1, sizeof(*enb_id->eNB_ID));
    ogs_assert(enb_id->eNB_ID);
    ogs_s1ap_uint32_to_ENB_ID(S1AP_ENB_ID_PR_macroENB_ID,
            g_enb_id_value, enb_id->eNB_ID);
    ogs_s1ap_buffer_to_OCTET_STRING(g_plmn_id, OGS_PLMN_ID_LEN,
            &enb_id->pLMNidentity);

    /* SupportedTAs */
    NEXT_IE(S1AP_S1SetupRequestIEs_t, req->protocolIEs,
            S1AP_ProtocolIE_ID_id_SupportedTAs, S1AP_Criticality_reject);
    ie->value.present = S1AP_S1SetupRequestIEs__value_PR_SupportedTAs;
    ie->value.choice.SupportedTAs = CALLOC(1, sizeof(*tas));
    tas = ie->value.choice.SupportedTAs;
    ogs_assert(tas);

    item = CALLOC(1, sizeof(*item));
    ogs_assert(item);
    ogs_asn_uint16_to_OCTET_STRING(g_tac, &item->tAC);
    plmn = CALLOC(1, sizeof(*plmn));
    ogs_assert(plmn);
    ogs_s1ap_buffer_to_OCTET_STRING(g_plmn_id, OGS_PLMN_ID_LEN, plmn);
    item->broadcastPLMNs = CALLOC(1, sizeof(*item->broadcastPLMNs));
    ogs_assert(item->broadcastPLMNs);
    ASN_SEQUENCE_ADD(item->broadcastPLMNs, plmn);
    ASN_SEQUENCE_ADD(tas, item);

    /* DefaultPagingDRX */
    NEXT_IE(S1AP_S1SetupRequestIEs_t, req->protocolIEs,
            S1AP_ProtocolIE_ID_id_DefaultPagingDRX, S1AP_Criticality_ignore);
    ie->value.present = S1AP_S1SetupRequestIEs__value_PR_PagingDRX;
    ie->value.choice.PagingDRX = CALLOC(1, sizeof(*drx));
    ogs_assert(ie->value.choice.PagingDRX);
    *ie->value.choice.PagingDRX = S1AP_PagingDRX_v64;

    return ogs_s1ap_encode(&pdu);
}

static ogs_pkbuf_t *build_initial_ue_message(sim_ue_t *ue, ogs_pkbuf_t *nas)
{
    S1AP_S1AP_PDU_t pdu;
    S1AP_InitiatingMessage_t *im = NULL;
    S1AP_InitialUEMessage_t *m = NULL;
    S1AP_InitialUEMessage_IEs_t *ie = NULL;
    S1AP_TAI_t *tai = NULL;
    S1AP_EUTRAN_CGI_t *cgi = NULL;
    S1AP_RRC_Establishment_Cause_t *cause = NULL;
    S1AP_NAS_PDU_t *nas_pdu = NULL;

    memset(&pdu, 0, sizeof(pdu));
    pdu.present = S1AP_S1AP_PDU_PR_initiatingMessage;
    pdu.choice.initiatingMessage = CALLOC(1, sizeof(*im));
    im = pdu.choice.initiatingMessage;
    ogs_assert(im);
    im->procedureCode = S1AP_ProcedureCode_id_initialUEMessage;
    im->criticality = S1AP_Criticality_ignore;
    im->value.present = S1AP_InitiatingMessage__value_PR_InitialUEMessage;

    im->value.choice.InitialUEMessage = CALLOC(1, sizeof(*m));
    m = im->value.choice.InitialUEMessage;
    ogs_assert(m);
    m->protocolIEs =
        ogs_asn_calloc_protocol_ies(&asn_DEF_S1AP_InitialUEMessage);
    ogs_assert(m->protocolIEs);

    NEXT_IE(S1AP_InitialUEMessage_IEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID, S1AP_Criticality_reject);
    ie->value.present = S1AP_InitialUEMessage_IEs__value_PR_ENB_UE_S1AP_ID;
    ie->value.choice.ENB_UE_S1AP_ID = CALLOC(1, sizeof(S1AP_ENB_UE_S1AP_ID_t));
    ogs_assert(ie->value.choice.ENB_UE_S1AP_ID);
    *ie->value.choice.ENB_UE_S1AP_ID = ue->enb_id;

    NEXT_IE(S1AP_InitialUEMessage_IEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_NAS_PDU, S1AP_Criticality_reject);
    ie->value.present = S1AP_InitialUEMessage_IEs__value_PR_NAS_PDU;
    ie->value.choice.NAS_PDU = CALLOC(1, sizeof(*nas_pdu));
    nas_pdu = ie->value.choice.NAS_PDU;
    ogs_assert(nas_pdu);
    nas_pdu->size = nas->len;
    nas_pdu->buf = CALLOC(nas_pdu->size, sizeof(uint8_t));
    ogs_assert(nas_pdu->buf);
    memcpy(nas_pdu->buf, nas->data, nas_pdu->size);
    ogs_pkbuf_free(nas);

    NEXT_IE(S1AP_InitialUEMessage_IEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_TAI, S1AP_Criticality_reject);
    ie->value.present = S1AP_InitialUEMessage_IEs__value_PR_TAI;
    ie->value.choice.TAI = CALLOC(1, sizeof(*tai));
    tai = ie->value.choice.TAI;
    ogs_assert(tai);
    ogs_s1ap_buffer_to_OCTET_STRING(g_plmn_id, OGS_PLMN_ID_LEN,
            &tai->pLMNidentity);
    ogs_asn_uint16_to_OCTET_STRING(g_tac, &tai->tAC);

    NEXT_IE(S1AP_InitialUEMessage_IEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_EUTRAN_CGI, S1AP_Criticality_ignore);
    ie->value.present = S1AP_InitialUEMessage_IEs__value_PR_EUTRAN_CGI;
    ie->value.choice.EUTRAN_CGI = CALLOC(1, sizeof(*cgi));
    cgi = ie->value.choice.EUTRAN_CGI;
    ogs_assert(cgi);
    ogs_s1ap_buffer_to_OCTET_STRING(g_plmn_id, OGS_PLMN_ID_LEN,
            &cgi->pLMNidentity);
    cgi->cell_ID.buf = CALLOC(4, sizeof(uint8_t));
    ogs_assert(cgi->cell_ID.buf);
    cgi->cell_ID.size = 4;
    cgi->cell_ID.bits_unused = 4;
    cgi->cell_ID.buf[0] = (g_cell_id >> 24) & 0xff;
    cgi->cell_ID.buf[1] = (g_cell_id >> 16) & 0xff;
    cgi->cell_ID.buf[2] = (g_cell_id >> 8) & 0xff;
    cgi->cell_ID.buf[3] = g_cell_id & 0xf0;

    NEXT_IE(S1AP_InitialUEMessage_IEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_RRC_Establishment_Cause,
            S1AP_Criticality_ignore);
    ie->value.present =
        S1AP_InitialUEMessage_IEs__value_PR_RRC_Establishment_Cause;
    ie->value.choice.RRC_Establishment_Cause = CALLOC(1, sizeof(*cause));
    ogs_assert(ie->value.choice.RRC_Establishment_Cause);
    *ie->value.choice.RRC_Establishment_Cause =
        S1AP_RRC_Establishment_Cause_mo_Signalling;

    return ogs_s1ap_encode(&pdu);
}

static ogs_pkbuf_t *build_uplink_nas(sim_ue_t *ue, ogs_pkbuf_t *nas)
{
    S1AP_S1AP_PDU_t pdu;
    S1AP_InitiatingMessage_t *im = NULL;
    S1AP_UplinkNASTransport_t *m = NULL;
    S1AP_UplinkNASTransport_IEs_t *ie = NULL;
    S1AP_NAS_PDU_t *nas_pdu = NULL;

    memset(&pdu, 0, sizeof(pdu));
    pdu.present = S1AP_S1AP_PDU_PR_initiatingMessage;
    pdu.choice.initiatingMessage = CALLOC(1, sizeof(*im));
    im = pdu.choice.initiatingMessage;
    ogs_assert(im);
    im->procedureCode = S1AP_ProcedureCode_id_uplinkNASTransport;
    im->criticality = S1AP_Criticality_ignore;
    im->value.present = S1AP_InitiatingMessage__value_PR_UplinkNASTransport;

    im->value.choice.UplinkNASTransport = CALLOC(1, sizeof(*m));
    m = im->value.choice.UplinkNASTransport;
    ogs_assert(m);
    m->protocolIEs =
        ogs_asn_calloc_protocol_ies(&asn_DEF_S1AP_UplinkNASTransport);
    ogs_assert(m->protocolIEs);

    NEXT_IE(S1AP_UplinkNASTransport_IEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID, S1AP_Criticality_reject);
    ie->value.present = S1AP_UplinkNASTransport_IEs__value_PR_MME_UE_S1AP_ID;
    ie->value.choice.MME_UE_S1AP_ID =
        CALLOC(1, sizeof(S1AP_MME_UE_S1AP_ID_t));
    ogs_assert(ie->value.choice.MME_UE_S1AP_ID);
    *ie->value.choice.MME_UE_S1AP_ID = ue->mme_id;

    NEXT_IE(S1AP_UplinkNASTransport_IEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID, S1AP_Criticality_reject);
    ie->value.present = S1AP_UplinkNASTransport_IEs__value_PR_ENB_UE_S1AP_ID;
    ie->value.choice.ENB_UE_S1AP_ID =
        CALLOC(1, sizeof(S1AP_ENB_UE_S1AP_ID_t));
    ogs_assert(ie->value.choice.ENB_UE_S1AP_ID);
    *ie->value.choice.ENB_UE_S1AP_ID = ue->enb_id;

    NEXT_IE(S1AP_UplinkNASTransport_IEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_NAS_PDU, S1AP_Criticality_reject);
    ie->value.present = S1AP_UplinkNASTransport_IEs__value_PR_NAS_PDU;
    ie->value.choice.NAS_PDU = CALLOC(1, sizeof(*nas_pdu));
    nas_pdu = ie->value.choice.NAS_PDU;
    ogs_assert(nas_pdu);
    nas_pdu->size = nas->len;
    nas_pdu->buf = CALLOC(nas_pdu->size, sizeof(uint8_t));
    ogs_assert(nas_pdu->buf);
    memcpy(nas_pdu->buf, nas->data, nas_pdu->size);
    ogs_pkbuf_free(nas);

    /*
     * TAI 与 EUTRAN-CGI 在 UplinkNASTransport 里**必须带**。
     * open5gs 的 s1ap_handle_uplink_nas_transport() 对两者都做非空校验，
     * 缺一个就回 ErrorIndication（semantic error）并丢弃这条 NAS ——
     * 表现为 MME 收到鉴权响应却永不回 Security Mode Command，静默卡死。
     * 实测（2026-11-18）：MME 日志里只有一行 "ERROR: No EUTRAN_CGI"。
     */
    NEXT_IE(S1AP_UplinkNASTransport_IEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_TAI, S1AP_Criticality_reject);
    ie->value.present = S1AP_UplinkNASTransport_IEs__value_PR_TAI;
    ie->value.choice.TAI = CALLOC(1, sizeof(S1AP_TAI_t));
    ogs_assert(ie->value.choice.TAI);
    ogs_s1ap_buffer_to_OCTET_STRING(g_plmn_id, OGS_PLMN_ID_LEN,
            &ie->value.choice.TAI->pLMNidentity);
    ogs_asn_uint16_to_OCTET_STRING(g_tac, &ie->value.choice.TAI->tAC);

    NEXT_IE(S1AP_UplinkNASTransport_IEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_EUTRAN_CGI, S1AP_Criticality_ignore);
    ie->value.present = S1AP_UplinkNASTransport_IEs__value_PR_EUTRAN_CGI;
    ie->value.choice.EUTRAN_CGI = CALLOC(1, sizeof(S1AP_EUTRAN_CGI_t));
    ogs_assert(ie->value.choice.EUTRAN_CGI);
    ogs_s1ap_buffer_to_OCTET_STRING(g_plmn_id, OGS_PLMN_ID_LEN,
            &ie->value.choice.EUTRAN_CGI->pLMNidentity);
    ie->value.choice.EUTRAN_CGI->cell_ID.buf = CALLOC(4, sizeof(uint8_t));
    ogs_assert(ie->value.choice.EUTRAN_CGI->cell_ID.buf);
    ie->value.choice.EUTRAN_CGI->cell_ID.size = 4;
    ie->value.choice.EUTRAN_CGI->cell_ID.bits_unused = 4;
    ie->value.choice.EUTRAN_CGI->cell_ID.buf[0] = (g_cell_id >> 24) & 0xff;
    ie->value.choice.EUTRAN_CGI->cell_ID.buf[1] = (g_cell_id >> 16) & 0xff;
    ie->value.choice.EUTRAN_CGI->cell_ID.buf[2] = (g_cell_id >> 8) & 0xff;
    ie->value.choice.EUTRAN_CGI->cell_ID.buf[3] = g_cell_id & 0xf0;

    return ogs_s1ap_encode(&pdu);
}

/*
 * InitialContextSetupResponse
 *
 * ⚠ E-RAB 列表的元素是 **IE 容器**（S1AP_E_RABSetupItemCtxtSUResIEs_t =
 * {id, criticality, value}），不是扁平的 S1AP_E_RABSetupItemCtxtSURes_t。
 * 按扁平结构去写 item->e_RAB_ID 会写进容器头部的 id/criticality 上，
 * 把堆写坏 —— 症状是**编码到这步就 SIGSEGV**，而日志看起来一切正常
 * （消息内容还没发出去）。照 open5gs 自己的
 * tests/common/s1ap-build.c 的结构写。
 */
static ogs_pkbuf_t *build_initial_context_setup_response(sim_ue_t *ue)
{
    S1AP_S1AP_PDU_t pdu;
    S1AP_SuccessfulOutcome_t *so = NULL;
    S1AP_InitialContextSetupResponse_t *m = NULL;
    S1AP_InitialContextSetupResponseIEs_t *ie = NULL;
    S1AP_E_RABSetupListCtxtSURes_t *list = NULL;
    S1AP_E_RABSetupItemCtxtSUResIEs_t *item = NULL;
    S1AP_E_RABSetupItemCtxtSURes_t *rab = NULL;
    int i;

    memset(&pdu, 0, sizeof(pdu));
    pdu.present = S1AP_S1AP_PDU_PR_successfulOutcome;
    pdu.choice.successfulOutcome = CALLOC(1, sizeof(*so));
    so = pdu.choice.successfulOutcome;
    ogs_assert(so);
    so->procedureCode = S1AP_ProcedureCode_id_InitialContextSetup;
    so->criticality = S1AP_Criticality_reject;
    so->value.present =
        S1AP_SuccessfulOutcome__value_PR_InitialContextSetupResponse;

    so->value.choice.InitialContextSetupResponse = CALLOC(1, sizeof(*m));
    m = so->value.choice.InitialContextSetupResponse;
    ogs_assert(m);
    m->protocolIEs = ogs_asn_calloc_protocol_ies(
            &asn_DEF_S1AP_InitialContextSetupResponse);
    ogs_assert(m->protocolIEs);

    NEXT_IE(S1AP_InitialContextSetupResponseIEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID, S1AP_Criticality_ignore);
    ie->value.present =
        S1AP_InitialContextSetupResponseIEs__value_PR_MME_UE_S1AP_ID;
    ie->value.choice.MME_UE_S1AP_ID =
        CALLOC(1, sizeof(S1AP_MME_UE_S1AP_ID_t));
    ogs_assert(ie->value.choice.MME_UE_S1AP_ID);
    *ie->value.choice.MME_UE_S1AP_ID = ue->mme_id;

    NEXT_IE(S1AP_InitialContextSetupResponseIEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID, S1AP_Criticality_ignore);
    ie->value.present =
        S1AP_InitialContextSetupResponseIEs__value_PR_ENB_UE_S1AP_ID;
    ie->value.choice.ENB_UE_S1AP_ID =
        CALLOC(1, sizeof(S1AP_ENB_UE_S1AP_ID_t));
    ogs_assert(ie->value.choice.ENB_UE_S1AP_ID);
    *ie->value.choice.ENB_UE_S1AP_ID = ue->enb_id;

    NEXT_IE(S1AP_InitialContextSetupResponseIEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_E_RABSetupListCtxtSURes,
            S1AP_Criticality_ignore);
    ie->value.present =
        S1AP_InitialContextSetupResponseIEs__value_PR_E_RABSetupListCtxtSURes;
    ie->value.choice.E_RABSetupListCtxtSURes = CALLOC(1, sizeof(*list));
    list = ie->value.choice.E_RABSetupListCtxtSURes;
    ogs_assert(list);

    for (i = 0; i < ue->rab_n; i++) {
        item = CALLOC(1, sizeof(*item));
        ogs_assert(item);
        ASN_SEQUENCE_ADD(list, item);

        item->id = S1AP_ProtocolIE_ID_id_E_RABSetupItemCtxtSURes;
        item->criticality = S1AP_Criticality_ignore;
        item->value.present =
            S1AP_E_RABSetupItemCtxtSUResIEs__value_PR_E_RABSetupItemCtxtSURes;

        item->value.choice.E_RABSetupItemCtxtSURes =
            CALLOC(1, sizeof(*rab));
        rab = item->value.choice.E_RABSetupItemCtxtSURes;
        ogs_assert(rab);

        rab->e_RAB_ID = ue->rab_id[i];

        /* S1-U 的 eNB 侧端点。本模拟器不发用户面数据，但**这个地址必须存在** ——
         * MME 会把它转给 SGW-C 建 Sxa 承载，而 eUPF 的 Sxa 下行 FAR 会
         * 把 GTP-U 封装后发往这个地址。
         *
         * [2026-11-23] 原来写死 {10,20,0,203}，注释还说「必须存在」——
         * 而 10.20.0.203 在宿主上**根本不存在**。实测：
         *     DUT:  ip neigh show 10.20.0.203  →  INCOMPLETE（无人应答）
         *     ⇒ 1198 个 4G 承载的下行 GTP-U 在 ARP 阶段全丢，
         *       而所有判据都是绿的（TRex 的 4G 流是单向的、本模拟器不发数据）。
         * 详见 HANDOFF ⑲ 与 tools/sxa-egress-check.sh。
         *
         * 现在跟随 --local-ip（工装里 eNB 的地址就是它，s24 上真实存在）：
         * 下行至少能到线、语义正确。没传 --local-ip 时退回旧值（行为不变）。
         */
        {
            uint8_t addr[4] = { 10, 20, 0, 203 };   /* 兜底：未传 --local-ip 时 */
            ogs_ip_t ip;

            if (opt_local_ip) {
                struct in_addr a4;
                if (inet_pton(AF_INET, opt_local_ip, &a4) == 1) {
                    memcpy(addr, &a4, 4);
                } else {
                    LOGE("S1-U endpoint: cannot parse --local-ip '%s', "
                         "keeping fallback 10.20.0.203 (downlink will be lost)",
                         opt_local_ip);
                }
            }
            memset(&ip, 0, sizeof(ip));
            ip.ipv4 = 1;
            ip.len = OGS_IPV4_LEN;
            memcpy(&ip.addr, addr, 4);
            ogs_asn_ip_to_BIT_STRING(&ip, &rab->transportLayerAddress);
        }
        {
            /* 有用户面就回真实的下行 TEID；没有（--s1u-port 0 / 建 tun 失败）
             * 就退回原来的编造值，至少保证 S1AP 编码合法。 */
            uint32_t t = ue_up_teid(ue, (int)rab->e_RAB_ID);
            ogs_asn_uint32_to_OCTET_STRING(
                    t ? t : (0x10000000 | ue->enb_id), &rab->gTP_TEID);
        }
    }

    /* ASN.1 约束 SIZE(1..)：没有 E-RAB 也至少给一项，避免编码失败 */
    if (ue->rab_n == 0) {
        item = CALLOC(1, sizeof(*item));
        ogs_assert(item);
        ASN_SEQUENCE_ADD(list, item);
        item->id = S1AP_ProtocolIE_ID_id_E_RABSetupItemCtxtSURes;
        item->criticality = S1AP_Criticality_ignore;
        item->value.present =
            S1AP_E_RABSetupItemCtxtSUResIEs__value_PR_E_RABSetupItemCtxtSURes;
        item->value.choice.E_RABSetupItemCtxtSURes = CALLOC(1, sizeof(*rab));
        rab = item->value.choice.E_RABSetupItemCtxtSURes;
        ogs_assert(rab);
        rab->e_RAB_ID = 5;
        {
            uint8_t addr[4] = { 10, 20, 0, 203 };
            ogs_ip_t ip;
            memset(&ip, 0, sizeof(ip));
            ip.ipv4 = 1;
            ip.len = OGS_IPV4_LEN;
            memcpy(&ip.addr, addr, 4);
            ogs_asn_ip_to_BIT_STRING(&ip, &rab->transportLayerAddress);
        }
        ogs_asn_uint32_to_OCTET_STRING(1, &rab->gTP_TEID);
    }

    return ogs_s1ap_encode(&pdu);
}

/*
 * E-RABSetupResponse —— **专用承载**（dedicated bearer）的确认。
 *
 * 为什么需要它（2026-11-21）：
 *   这个模拟器原来只处理 InitialContextSetupRequest（默认承载）和
 *   UEContextReleaseCommand（detach）。而 4G IMS（VoLTE）的订阅里带两条
 *   PCC 规则（QCI 5 + QCI 1），PGW-C/PCRF 会在 PDN 建立后立刻发起
 *   **Create Bearer** → MME 用 **E-RABSetupRequest**（不是 ICSR）下发。
 *   模拟器不认这条 ⇒ 不回 E-RABSetupResponse ⇒ MME 等到 T3411 超时 ⇒
 *   SGW-C 与 SMF 各记一条 "No Create Bearer Response"。
 *
 *   实测（2026-11-21 13:00，100 个 APN=ims 的 UE）：
 *     15 分钟内 SMF 514 条 + SGW-C 316 条 = 844 条 ERROR，
 *     而会话本身是好的（默认承载在），只是专用承载永远建不完。
 *   补上这条之后：QCI 5/QCI 1 两条专用承载能真正走完，
 *   **VoLTE 的语音承载（QCI 1）才算被测到** —— 之前「EBI 分配了」
 *   只是 MME 本地记了账，UE 从未确认过。
 *
 * 结构对照 build_initial_context_setup_response：E-RAB 列表元素同样是
 * IE 容器（S1AP_E_RABSetupItemBearerSUResIEs_t），不是扁平 item。
 */
static ogs_pkbuf_t *build_e_rab_setup_response(
        sim_ue_t *ue, const uint8_t *rab_ids, int n)
{
    S1AP_S1AP_PDU_t pdu;
    S1AP_SuccessfulOutcome_t *so = NULL;
    S1AP_E_RABSetupResponse_t *m = NULL;
    S1AP_E_RABSetupResponseIEs_t *ie = NULL;
    S1AP_E_RABSetupListBearerSURes_t *list = NULL;
    S1AP_E_RABSetupItemBearerSUResIEs_t *item = NULL;
    S1AP_E_RABSetupItemBearerSURes_t *rab = NULL;
    int i;

    ogs_assert(ue);

    memset(&pdu, 0, sizeof(pdu));
    pdu.present = S1AP_S1AP_PDU_PR_successfulOutcome;
    pdu.choice.successfulOutcome = CALLOC(1, sizeof(*so));
    so = pdu.choice.successfulOutcome;
    ogs_assert(so);
    so->procedureCode = S1AP_ProcedureCode_id_E_RABSetup;
    so->criticality = S1AP_Criticality_reject;
    so->value.present = S1AP_SuccessfulOutcome__value_PR_E_RABSetupResponse;

    so->value.choice.E_RABSetupResponse = CALLOC(1, sizeof(*m));
    m = so->value.choice.E_RABSetupResponse;
    ogs_assert(m);
    m->protocolIEs = ogs_asn_calloc_protocol_ies(
            &asn_DEF_S1AP_E_RABSetupResponse);
    ogs_assert(m->protocolIEs);

    NEXT_IE(S1AP_E_RABSetupResponseIEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID, S1AP_Criticality_ignore);
    ie->value.present = S1AP_E_RABSetupResponseIEs__value_PR_MME_UE_S1AP_ID;
    ie->value.choice.MME_UE_S1AP_ID = CALLOC(1, sizeof(S1AP_MME_UE_S1AP_ID_t));
    ogs_assert(ie->value.choice.MME_UE_S1AP_ID);
    *ie->value.choice.MME_UE_S1AP_ID = ue->mme_id;

    NEXT_IE(S1AP_E_RABSetupResponseIEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID, S1AP_Criticality_ignore);
    ie->value.present = S1AP_E_RABSetupResponseIEs__value_PR_ENB_UE_S1AP_ID;
    ie->value.choice.ENB_UE_S1AP_ID = CALLOC(1, sizeof(S1AP_ENB_UE_S1AP_ID_t));
    ogs_assert(ie->value.choice.ENB_UE_S1AP_ID);
    *ie->value.choice.ENB_UE_S1AP_ID = ue->enb_id;

    NEXT_IE(S1AP_E_RABSetupResponseIEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_E_RABSetupListBearerSURes,
            S1AP_Criticality_ignore);
    ie->value.present =
        S1AP_E_RABSetupResponseIEs__value_PR_E_RABSetupListBearerSURes;
    ie->value.choice.E_RABSetupListBearerSURes = CALLOC(1, sizeof(*list));
    list = ie->value.choice.E_RABSetupListBearerSURes;
    ogs_assert(list);

    for (i = 0; i < n; i++) {
        item = CALLOC(1, sizeof(*item));
        ogs_assert(item);
        ASN_SEQUENCE_ADD(list, item);

        item->id = S1AP_ProtocolIE_ID_id_E_RABSetupItemBearerSURes;
        item->criticality = S1AP_Criticality_ignore;
        item->value.present =
            S1AP_E_RABSetupItemBearerSUResIEs__value_PR_E_RABSetupItemBearerSURes;

        item->value.choice.E_RABSetupItemBearerSURes =
            CALLOC(1, sizeof(*rab));
        rab = item->value.choice.E_RABSetupItemBearerSURes;
        ogs_assert(rab);

        rab->e_RAB_ID = rab_ids[i];

        /* S1-U 端点：本模拟器不发用户面，取值只需合法且唯一
         * （TEID 里带 eNB id + E-RAB id，避免多个承载撞同一个 TEID）。 */
        {
            uint8_t addr[4] = { 10, 20, 0, 203 };
            ogs_ip_t ip;

            memset(&ip, 0, sizeof(ip));
            ip.ipv4 = 1;
            ip.len = OGS_IPV4_LEN;
            memcpy(&ip.addr, addr, 4);
            ogs_asn_ip_to_BIT_STRING(&ip, &rab->transportLayerAddress);
        }
        {
            uint32_t t = ue_up_teid(ue, rab_ids[i]);
            ogs_asn_uint32_to_OCTET_STRING(
                    t ? t : (0x20000000 | ((ue->enb_id & 0xFFFF) << 8) |
                             (rab_ids[i] & 0xFF)), &rab->gTP_TEID);
        }
    }

    /* ASN.1 约束 SIZE(1..)：请求里一个 RAB 都没解析出来时也要给一项 */
    if (n == 0) {
        item = CALLOC(1, sizeof(*item));
        ogs_assert(item);
        ASN_SEQUENCE_ADD(list, item);
        item->id = S1AP_ProtocolIE_ID_id_E_RABSetupItemBearerSURes;
        item->criticality = S1AP_Criticality_ignore;
        item->value.present =
            S1AP_E_RABSetupItemBearerSUResIEs__value_PR_E_RABSetupItemBearerSURes;
        item->value.choice.E_RABSetupItemBearerSURes =
            CALLOC(1, sizeof(*rab));
        rab = item->value.choice.E_RABSetupItemBearerSURes;
        ogs_assert(rab);
        rab->e_RAB_ID = 5;
        {
            uint8_t addr[4] = { 10, 20, 0, 203 };
            ogs_ip_t ip;
            memset(&ip, 0, sizeof(ip));
            ip.ipv4 = 1;
            ip.len = OGS_IPV4_LEN;
            memcpy(&ip.addr, addr, 4);
            ogs_asn_ip_to_BIT_STRING(&ip, &rab->transportLayerAddress);
        }
        ogs_asn_uint32_to_OCTET_STRING(1, &rab->gTP_TEID);
    }

    if (opt_verbose)
        LOGI("[%s] E-RABSetupResponse: %d 条专用承载", ue->imsi_bcd, n ? n : 1);

    return ogs_s1ap_encode(&pdu);
}

/*
 * 处理 E-RABSetupRequest：解析 E-RAB 列表 → 回 E-RABSetupResponse。
 *
 * 注意：请求里每条 E-RAB 都带一个 nAS_PDU，那是 **Activate Dedicated EPS
 * Bearer Context Request**。真实 UE 要先回 NAS Accept 再回 S1AP Response；
 * 这里只回 S1AP 层 —— 目的就是让 MME 能向 SGW-C 发 Create Bearer Response，
 * 把「专用承载建立」这条链走完。NAS 层的 accept 缺失不影响承载在核心网侧成立。
 */
static void handle_e_rab_setup_request(S1AP_E_RABSetupRequest_t *req)
{
    S1AP_E_RABSetupRequestIEs_t *ie = NULL;
    uint32_t enb_id = 0, mme_id = 0;
    sim_ue_t *ue = NULL;
    uint8_t rab_ids[OGS_MAX_NUM_OF_BEARER];
    int n = 0, i, j;
    ogs_pkbuf_t *pkbuf = NULL;

    ogs_assert(req);

    for (i = 0; i < OGS_ASN_LIST_COUNT(req->protocolIEs); i++) {
        ie = OGS_ASN_LIST_GET(req->protocolIEs, i);
        if (ie->id == S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID &&
                ie->value.choice.ENB_UE_S1AP_ID)
            enb_id = *ie->value.choice.ENB_UE_S1AP_ID;
        if (ie->id == S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID &&
                ie->value.choice.MME_UE_S1AP_ID)
            mme_id = *ie->value.choice.MME_UE_S1AP_ID;
    }

    ue = ue_find_by_enb_id(enb_id);
    if (!ue) {
        LOGW("E-RABSetupRequest for unknown eNB-UE-S1AP-ID %u", enb_id);
        return;
    }
    if (mme_id && ue->mme_id != mme_id) {
        LOGW("[%s] E-RABSetupRequest MME-UE-S1AP-ID %u 与记录的 %u 不符，按报文里的走",
                ue->imsi_bcd, mme_id, ue->mme_id);
        ue->mme_id = mme_id;
    }

    for (i = 0; i < OGS_ASN_LIST_COUNT(req->protocolIEs); i++) {
        S1AP_E_RABToBeSetupListBearerSUReq_t *list = NULL;

        ie = OGS_ASN_LIST_GET(req->protocolIEs, i);
        if (ie->id != S1AP_ProtocolIE_ID_id_E_RABToBeSetupListBearerSUReq)
            continue;
        list = ie->value.choice.E_RABToBeSetupListBearerSUReq;
        if (!list)
            continue;

        for (j = 0; j < OGS_ASN_LIST_COUNT(list); j++) {
            S1AP_E_RABToBeSetupItemBearerSUReqIEs_t *ci =
                OGS_ASN_LIST_GET(list, j);
            S1AP_E_RABToBeSetupItemBearerSUReq_t *rab = NULL;

            if (!ci)
                continue;
            rab = ci->value.choice.E_RABToBeSetupItemBearerSUReq;
            if (!rab)
                continue;
            if (n < OGS_MAX_NUM_OF_BEARER)
                rab_ids[n++] = rab->e_RAB_ID;

            {
                ltesim_ip_t peer;
                uint32_t peer_teid = 0;

                if (s1u_from_rab_ies(&rab->transportLayerAddress,
                            &rab->gTP_TEID, &peer, &peer_teid) == 0)
                    ue_up_reserve(ue, (int)rab->e_RAB_ID, &peer, peer_teid);
                else if (opt_verbose)
                    LOGW("[%s] E-RAB %d 的 S1-U 参数解析失败（用户面跳过）",
                            ue->imsi_bcd, (int)rab->e_RAB_ID);
            }
        }
    }

    pkbuf = build_e_rab_setup_response(ue, rab_ids, n);
    if (pkbuf)
        sim_send(pkbuf);

    /* Attach Accept 早就到了，UE 地址已知 → 这里立刻接通用户面 */
    ue_up_activate_pending(ue);
}

static ogs_pkbuf_t *build_ue_context_release_complete(sim_ue_t *ue)
{
    S1AP_S1AP_PDU_t pdu;
    S1AP_SuccessfulOutcome_t *so = NULL;
    S1AP_UEContextReleaseComplete_t *m = NULL;
    S1AP_UEContextReleaseComplete_IEs_t *ie = NULL;

    memset(&pdu, 0, sizeof(pdu));
    pdu.present = S1AP_S1AP_PDU_PR_successfulOutcome;
    pdu.choice.successfulOutcome = CALLOC(1, sizeof(*so));
    so = pdu.choice.successfulOutcome;
    ogs_assert(so);
    so->procedureCode = S1AP_ProcedureCode_id_UEContextRelease;
    so->criticality = S1AP_Criticality_reject;
    so->value.present =
        S1AP_SuccessfulOutcome__value_PR_UEContextReleaseComplete;

    so->value.choice.UEContextReleaseComplete = CALLOC(1, sizeof(*m));
    m = so->value.choice.UEContextReleaseComplete;
    ogs_assert(m);
    m->protocolIEs = ogs_asn_calloc_protocol_ies(
            &asn_DEF_S1AP_UEContextReleaseComplete);
    ogs_assert(m->protocolIEs);

    NEXT_IE(S1AP_UEContextReleaseComplete_IEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID, S1AP_Criticality_reject);
    ie->value.present =
        S1AP_UEContextReleaseComplete_IEs__value_PR_MME_UE_S1AP_ID;
    ie->value.choice.MME_UE_S1AP_ID =
        CALLOC(1, sizeof(S1AP_MME_UE_S1AP_ID_t));
    ogs_assert(ie->value.choice.MME_UE_S1AP_ID);
    *ie->value.choice.MME_UE_S1AP_ID = ue->mme_id;

    NEXT_IE(S1AP_UEContextReleaseComplete_IEs_t, m->protocolIEs,
            S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID, S1AP_Criticality_reject);
    ie->value.present =
        S1AP_UEContextReleaseComplete_IEs__value_PR_ENB_UE_S1AP_ID;
    ie->value.choice.ENB_UE_S1AP_ID =
        CALLOC(1, sizeof(S1AP_ENB_UE_S1AP_ID_t));
    ogs_assert(ie->value.choice.ENB_UE_S1AP_ID);
    *ie->value.choice.ENB_UE_S1AP_ID = ue->enb_id;

    return ogs_s1ap_encode(&pdu);
}

/* ══════════════════════════════════════════════════════════════════════
 * NAS 构造
 * ══════════════════════════════════════════════════════════════════════ */

/*
 * 把明文 NAS 包成「安全保护」格式（TS 24.301 §4.4.3）。
 *
 * EPC 的 NAS 安全头是 **6 字节**，不是 7：
 *     octet 1 : security header type(4) | protocol discriminator(4)
 *     octet 2-5: message authentication code（4 字节）
 *     octet 6 : sequence number
 *
 * 完整性保护覆盖的是 **[sequence number][明文 NAS]**，不含头本身。
 *
 * 为什么必须真算 MAC：open5gs 的 MME 在
 *     mme_selected_int_algorithm() == EIA0
 * 时直接回 Attach Reject（cause = UE security capabilities mismatch，
 * 见 src/mme/emm-handler.c:240）。也就是说 EIA0 在本产品上不可用 ——
 * 所以要声明并实现 EIA2（AES-CMAC，复用 open5gs 的 ogs_nas_mac_calculate）。
 * 加密仍用 EEA0（空），所以不需要实现任何密码算法，只是多算一个 4 字节 MAC。
 */
/*
 * 给一段**已经编好的明文 NAS** 套上安全头（6 字节）并算 MAC。
 * 分离出来是为了能绕过 open5gs 编码器的坑（见 build_nas_detach_request）。
 */
static ogs_pkbuf_t *nas_wrap_plain(sim_ue_t *ue, const uint8_t *plain, int len,
        uint8_t sht)
{
    ogs_pkbuf_t *out = NULL;
    uint8_t mac[4] = { 0, 0, 0, 0 };
    uint8_t hdr[5];
    uint8_t pd = (uint8_t)OGS_NAS_PROTOCOL_DISCRIMINATOR_EMM;

    /*
     * ⚠ 必须自己分配带头部余量的缓冲区：ogs_nas_mac_calculate() 内部要
     * push 8 字节。release 构建里 ogs_assert 被编译掉，ogs_pkbuf_push
     * 越界不报错而是写坏内存 —— 崩溃是延迟的，极难定位。
     */
    out = ogs_pkbuf_alloc(NULL, len + 32);
    if (!out)
        return NULL;
    ogs_pkbuf_reserve(out, 32);
    ogs_pkbuf_put_data(out, plain, len);

    /* 1) 序列号：完整性保护覆盖 [seq][明文 NAS]（TS 24.301 §4.4.3.1） */
    *(uint8_t *)ogs_pkbuf_push(out, 1) = (uint8_t)(ue->ul_count & 0xff);

    /* 2) MAC（EIA2 = AES-CMAC） */
    if (ue->int_alg != 0) {
        ogs_nas_mac_calculate(ue->int_alg, ue->knas_int, ue->ul_count,
                0 /* bearer */, OGS_NAS_SECURITY_UPLINK_DIRECTION,
                out, mac);
    }

    /* 3) 5 字节头：[sht(高4位)|pd(低4位)][MAC×4]，seq 紧跟其后 */
    hdr[0] = (uint8_t)((sht << 4) | (pd & 0x0f));
    memcpy(&hdr[1], mac, sizeof(mac));
    memcpy(ogs_pkbuf_push(out, sizeof(hdr)), hdr, sizeof(hdr));

    ue->ul_count = (ue->ul_count + 1) & 0xffffff;

    return out;
}

static ogs_pkbuf_t *nas_secure_encode(sim_ue_t *ue,
        ogs_nas_eps_message_t *message)
{
    ogs_pkbuf_t *plain = NULL;
    ogs_pkbuf_t *out = NULL;
    uint8_t sht;

    plain = ogs_nas_eps_plain_encode(message);
    if (!plain) {
        LOGE("[%s] NAS encode failed", ue ? ue->imsi_bcd : "setup");
        return NULL;
    }

    if (!ue)
        return plain;

    sht = message->h.security_header_type !=
            OGS_NAS_SECURITY_HEADER_PLAIN_NAS_MESSAGE ?
          (uint8_t)message->h.security_header_type :
          (uint8_t)OGS_NAS_SECURITY_HEADER_INTEGRITY_PROTECTED;

    out = nas_wrap_plain(ue, plain->data, plain->len, sht);
    ogs_pkbuf_free(plain);
    return out;
}

static ogs_pkbuf_t *build_nas_pdn_connectivity_request(const char *apn)
{
    ogs_nas_eps_message_t message;
    ogs_nas_eps_pdn_connectivity_request_t *req =
        &message.esm.pdn_connectivity_request;

    memset(&message, 0, sizeof(message));
    message.esm.h.protocol_discriminator = OGS_NAS_PROTOCOL_DISCRIMINATOR_ESM;
    /* PTI 在初次请求里没有意义，但要有一个非 0 值 */
    message.esm.h.procedure_transaction_identity = 1;
    message.esm.h.message_type = OGS_NAS_EPS_PDN_CONNECTIVITY_REQUEST;

    req->request_type.type = 1;    /* PDN type = IPv4 */
    req->request_type.value = 1;   /* Request type = initial request */

    /*
     * APN 长度必须先校验再拷贝：apn[] 只有 OGS_MAX_APN_LEN 字节，而
     * length 是 uint8_t。之前用 ogs_min(strlen, MAX)+1 拷、却用完整 strlen
     * 设 length —— 长 APN 会让编码器越界读相邻内存，把垃圾编进 NAS。
     */
    if (strlen(apn) == 0 || strlen(apn) > OGS_MAX_APN_LEN) {
        LOGE("APN 长度非法（%zu，上限 %d）", strlen(apn), OGS_MAX_APN_LEN);
        return NULL;
    }

    req->presencemask |=
        OGS_NAS_EPS_PDN_CONNECTIVITY_REQUEST_ACCESS_POINT_NAME_PRESENT;
    ogs_cpystrn(req->access_point_name.apn, apn, strlen(apn) + 1);
    req->access_point_name.length = strlen(apn);

    return ogs_nas_esm_encode(&message);
}

static ogs_pkbuf_t *build_nas_attach_request(sim_ue_t *ue)
{
    ogs_pkbuf_t *esmbuf = NULL;
    ogs_nas_eps_message_t message;
    ogs_nas_eps_attach_request_t *req = &message.emm.attach_request;

    esmbuf = build_nas_pdn_connectivity_request(opt_apn);
    if (!esmbuf) {
        LOGE("[%s] ESM encode failed", ue->imsi_bcd);
        return NULL;
    }

    memset(&message, 0, sizeof(message));
    message.emm.h.protocol_discriminator = OGS_NAS_PROTOCOL_DISCRIMINATOR_EMM;
    message.emm.h.message_type = OGS_NAS_EPS_ATTACH_REQUEST;

    /* EPS attach type = EPS attach (1)，不是 combined */
    req->eps_attach_type.value = 1;

    /* IMSI */
    req->eps_mobile_identity.length = sizeof(ogs_nas_mobile_identity_imsi_t);
    set_mobile_identity_imsi(&req->eps_mobile_identity.imsi, ue->imsi_bcd);

    /*
     * UE Network Capability —— 只声明空算法。
     *
     *   加密只声明 EEA0（空加密）→ MME 选 EEA0，不需要实现任何
     *   Snow3G/AES/ZUC 加密算法，NAS 载荷就是明文。
     *   完整性只声明 EIA2（AES-CMAC）→ MME 必定选 EIA2。
     *   **不能声明 EIA0**：open5gs 的 MME 在选中 EIA0 时会直接回
     *   Attach Reject（UE security capabilities mismatch），
     *   见 src/mme/emm-handler.c:240。
     *   MAC 用 open5gs 自己的 ogs_nas_mac_calculate() 算，与产品同一份实现。
     *   鉴权本身仍然真做（Milenage → KASME），所以流程是真实的。
     */
    req->ue_network_capability.length = 7;
    req->ue_network_capability.eea0 = 1;
    req->ue_network_capability.eea1 = 0;
    req->ue_network_capability.eea2 = 0;
    req->ue_network_capability.eea3 = 0;
    req->ue_network_capability.eea4 = 0;
    req->ue_network_capability.eea5 = 0;
    req->ue_network_capability.eea6 = 0;
    req->ue_network_capability.eea7 = 0;

    req->ue_network_capability.eia0 = 0;   /* EIA0 会被 MME 直接拒绝 */
    req->ue_network_capability.eia1 = 0;
    req->ue_network_capability.eia2 = 1;   /* AES-CMAC，open5gs 默认首选 */
    req->ue_network_capability.eia3 = 0;
    req->ue_network_capability.eia4 = 0;
    req->ue_network_capability.eia5 = 0;
    req->ue_network_capability.eia6 = 0;
    req->ue_network_capability.eia7 = 0;

    /* ESM message container：里面装 PDN Connectivity Request */
    req->esm_message_container.length = esmbuf->len;
    req->esm_message_container.buffer = esmbuf->data;

    {
        ogs_pkbuf_t *pkbuf = ogs_nas_eps_plain_encode(&message);
        ogs_pkbuf_free(esmbuf);
        return pkbuf;
    }
}

static ogs_pkbuf_t *build_nas_authentication_response(sim_ue_t *ue,
        const uint8_t *rand, const uint8_t *autn)
{
    ogs_nas_eps_message_t message;
    uint8_t res[16];
    uint8_t ck[16], ik[16], ak[16], akstar[16];
    size_t res_len = 8;

    /* Milenage f2/f3/f4/f5：RES / CK / IK / AK */
    milenage_f2345(ue->opc, ue->k, rand, res, ck, ik, ak, akstar);

    /*
     * 派生 KASME（TS 33.401 Annex A.2）：
     *   KASME = KDF(K, SN id, SQN xor AK)
     * AUTN 的前 6 字节就是 (SQN xor AK)，所以
     *   SQN = AUTN[0..5] xor AK
     * SN id 用网络侧的 PLMN（MCC/MNC），与本模拟器的 g_plmn_id 一致。
     */
    {
        uint8_t sqn[6];
        int i;

        if (autn) {
            for (i = 0; i < 6; i++)
                sqn[i] = autn[i] ^ ak[i];
        } else {
            memset(sqn, 0, sizeof(sqn));
        }

        ogs_nas_plmn_id_t nas_plmn_id;
        ogs_plmn_id_t plmn;

        /* KDF 要的是 NAS 形式的 PLMN（BCD 排布），不是 S1AP 的 3 字节原样 */
        memcpy(&plmn, g_plmn_id, sizeof(plmn));
        ogs_nas_from_plmn_id(&nas_plmn_id, &plmn);
        ogs_auc_kasme(ck, ik, (const uint8_t *)&nas_plmn_id, sqn, ak,
                ue->kasme);
    }

    memset(&message, 0, sizeof(message));
    message.emm.h.protocol_discriminator = OGS_NAS_PROTOCOL_DISCRIMINATOR_EMM;
    message.emm.h.message_type = OGS_NAS_EPS_AUTHENTICATION_RESPONSE;

    message.emm.authentication_response
        .authentication_response_parameter.length = res_len;
    memcpy(message.emm.authentication_response
            .authentication_response_parameter.res, res, res_len);

    /*
     * 用**明文**编码：安全上下文要到 Security Mode Complete 之后才激活，
     * 这条消息之前套安全头会被 MME 当成 NAS 数据的一部分（实测：套了之后
     * MME 直接不回 Security Mode Command，流程静默卡住）。
     * open5gs 自己的测试工装也是 ogs_nas_eps_plain_encode（tests/common/emm-build.c）。
     */
    return ogs_nas_eps_plain_encode(&message);
}

static ogs_pkbuf_t *build_nas_security_mode_complete(sim_ue_t *ue)
{
    ogs_nas_eps_message_t message;

    memset(&message, 0, sizeof(message));
    /*
     * 用 type 4（integrity protected + ciphered with new integrity context）：
     * 这是「新完整性上下文」的标志，MME 收到后会把 UL COUNT 归零。
     * open5gs 的测试工装用的也是这个值（tests/common/emm-build.c），
     * 配合 EEA0 实际只有完整性、不加密。
     */
    message.h.security_header_type =
        OGS_NAS_SECURITY_HEADER_INTEGRITY_PROTECTED_AND_CIPHTERD_WITH_NEW_INTEGRITY_CONTEXT;
    message.h.protocol_discriminator = OGS_NAS_PROTOCOL_DISCRIMINATOR_EMM;

    message.emm.h.protocol_discriminator = OGS_NAS_PROTOCOL_DISCRIMINATOR_EMM;
    message.emm.h.message_type = OGS_NAS_EPS_SECURITY_MODE_COMPLETE;

    return nas_secure_encode(ue, &message);
}

static ogs_pkbuf_t *build_nas_attach_complete(sim_ue_t *ue)
{
    ogs_pkbuf_t *esmbuf = NULL;
    ogs_nas_eps_message_t esm_message;
    ogs_nas_eps_message_t message;

    /* Activate Default EPS Bearer Context Accept（无 IE 也是合法的） */
    memset(&esm_message, 0, sizeof(esm_message));
    esm_message.esm.h.protocol_discriminator =
        OGS_NAS_PROTOCOL_DISCRIMINATOR_ESM;
    esm_message.esm.h.procedure_transaction_identity = 1;
    esm_message.esm.h.message_type =
        OGS_NAS_EPS_ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_ACCEPT;

    esmbuf = ogs_nas_esm_encode(&esm_message);
    if (!esmbuf) {
        LOGE("[%s] ESM accept encode failed", ue->imsi_bcd);
        return NULL;
    }

    memset(&message, 0, sizeof(message));
    message.h.security_header_type =
        OGS_NAS_SECURITY_HEADER_INTEGRITY_PROTECTED;
    message.h.protocol_discriminator = OGS_NAS_PROTOCOL_DISCRIMINATOR_EMM;

    message.emm.h.protocol_discriminator = OGS_NAS_PROTOCOL_DISCRIMINATOR_EMM;
    message.emm.h.message_type = OGS_NAS_EPS_ATTACH_COMPLETE;
    message.emm.attach_complete.esm_message_container.length = esmbuf->len;
    message.emm.attach_complete.esm_message_container.buffer = esmbuf->data;

    {
        ogs_pkbuf_t *pkbuf = nas_secure_encode(ue, &message);
        ogs_pkbuf_free(esmbuf);
        return pkbuf;
    }
}

/*
 * Detach Request（UE → 网络）
 *
 * ⚠ **不能用 ogs_nas_eps_plain_encode()**。open5gs 的
 * ogs_nas_emm_encode() 对 OGS_NAS_EPS_DETACH_REQUEST 一律走
 * ogs_nas_eps_encode_detach_request_to_ue()（网络→UE 那个变体），
 * 根本编不出 UE 发起的 detach —— 它自己的测试工装也为此绕过了这个编码器
 * （tests/common/nas-security.c 里有
 *  `if (message_type == DETACH_REQUEST) new = test_nas_eps_plain_encode(...)`）。
 *
 * 现场症状：编出来的消息被截断成 5 字节，MME 报
 *   "ogs_nas_eps_decode_eps_mobile_identity() failed"
 * 于是所有 detach 失败，UE 上下文一直留到 T3412（本测试床 3600 秒）才被
 * 隐式清除 —— 跑几轮之后 MME 会话数只涨不降，看起来像产品泄漏。
 *
 * 所以这 12 个字节手工拼（TS 24.301 §8.2.11）：
 *   [EPD|0][0x45][detach_type][len=8][IMSI ×8]
 */
static ogs_pkbuf_t *build_nas_detach_request(sim_ue_t *ue)
{
    uint8_t plain[12];
    ogs_nas_mobile_identity_imsi_t imsi;

    memset(plain, 0, sizeof(plain));
    memset(&imsi, 0, sizeof(imsi));

    plain[0] = (uint8_t)((0 << 4) | OGS_NAS_PROTOCOL_DISCRIMINATOR_EMM);
    plain[1] = OGS_NAS_EPS_DETACH_REQUEST;
    plain[2] = 0x01;                                   /* EPS detach */
    plain[3] = (uint8_t)sizeof(imsi);

    set_mobile_identity_imsi(&imsi, ue->imsi_bcd);
    memcpy(&plain[4], &imsi, sizeof(imsi));

    return nas_wrap_plain(ue, plain, sizeof(plain),
            OGS_NAS_SECURITY_HEADER_INTEGRITY_PROTECTED);
}

/* ══════════════════════════════════════════════════════════════════════
 * 流程
 * ══════════════════════════════════════════════════════════════════════ */

/*
 * 统计**按状态重算**，不做增减。
 *
 * 之前用 g_n_attached++ / -- 手工记账，只要有一条分支漏了（超时、拒绝、
 * Release 与 Detach 交叉），数字就会永久漂移 —— 这种账最难查。
 * 状态机本身是唯一真相，直接数一遍即可：O(N)，N 是 UE 数，几万也才微秒级。
 */
static void recount(void)
{
    int i;

    g_n_attached = 0;
    g_n_attaching = 0;
    g_n_failed = 0;

    for (i = 0; i < g_n_ue; i++) {
        switch (g_ues[i].state) {
        case UE_ATTACHED:
            g_n_attached++;
            break;
        case UE_WAIT_AUTH:
        case UE_WAIT_SMC:
        case UE_DETACHING:
            g_n_attaching++;
            break;
        case UE_DEAD:
            g_n_failed++;
            break;
        default:
            break;
        }
    }
}

static void ue_send_attach_request(sim_ue_t *ue)
{
    ogs_pkbuf_t *nas = NULL, *pkbuf = NULL;

    nas = build_nas_attach_request(ue);
    if (!nas) {
        ue->state = UE_DEAD;
        return;
    }

    pkbuf = build_initial_ue_message(ue, nas);
    if (!pkbuf) {
        LOGE("[%s] InitialUEMessage encode failed", ue->imsi_bcd);
        ue->state = UE_DEAD;
        return;
    }

    if (sim_send(pkbuf) != OGS_OK) {
        ue->state = UE_DEAD;
        return;
    }

    ue->state = UE_WAIT_AUTH;
    ue->attach_complete_sent = 0;
    ue->deadline_ms = now_ms() + (uint64_t)opt_timeout * 1000;
    ue->attempts++;
}

static void ue_send_nas_uplink(sim_ue_t *ue, ogs_pkbuf_t *nas)
{
    ogs_pkbuf_t *pkbuf = NULL;

    if (!nas)
        return;

    if (opt_verbose) {
        char hex[3 * 24 + 1] = { 0 };
        int k, n = nas->len < 24 ? (int)nas->len : 24;
        for (k = 0; k < n; k++)
            snprintf(hex + k * 3, 4, "%02x ", ((uint8_t *)nas->data)[k]);
        LOGI("[%s] UL NAS (%d bytes) %s", ue->imsi_bcd, (int)nas->len, hex);
    }

    pkbuf = build_uplink_nas(ue, nas);
    if (!pkbuf) {
        LOGE("[%s] UplinkNASTransport encode failed", ue->imsi_bcd);
        return;
    }
    sim_send(pkbuf);
}

static void ue_detach(sim_ue_t *ue)
{
    ogs_pkbuf_t *nas = NULL;

    if (ue->state != UE_ATTACHED)
        return;

    nas = build_nas_detach_request(ue);
    if (!nas) {
        LOGE("[%s] detach encode failed", ue->imsi_bcd);
        return;
    }

    ue->state = UE_DETACHING;
    ue->deadline_ms = now_ms() + 10000;
    ue_send_nas_uplink(ue, nas);

    /* 本地用户面立刻拆掉：tun 和承载都随 PDN 走。数据面线程负责 close。 */
    ue_up_reset(ue);
}

/* ══════════════════════════════════════════════════════════════════════
 * 接收
 * ══════════════════════════════════════════════════════════════════════ */
static void handle_downlink_nas(sim_ue_t *ue, uint8_t *buf, int len)
{
    ogs_pkbuf_t *pkbuf = NULL;
    ogs_nas_eps_message_t message;
    uint8_t *nas = buf;
    int nas_len = len;
    uint8_t *raw = buf;        /* 原始 NAS PDU，用于 DL MAC 自检 */
    int raw_len = len;

    if (!ue || nas_len <= 0)
        return;

    if (opt_verbose) {
        char hex[3 * 40 + 1] = { 0 };
        int k, n = nas_len < 40 ? nas_len : 40;
        for (k = 0; k < n; k++)
            snprintf(hex + k * 3, 4, "%02x ", nas[k]);
        LOGI("[%s] DL NAS raw (%d bytes, b0=0x%02x sht_hi=%d pd_lo=%d) %s",
                ue->imsi_bcd, nas_len, nas[0], (nas[0] >> 4) & 0xf,
                nas[0] & 0xf, hex);
    }

    /*
     * 安全头（EPC）：type+proto(1) + MAC(4) + seq(1) = **6 字节**
     * （TS 24.301 §9.3.1；不是 7 —— protocol discriminator 与 security header
     * type 共用第一字节）。
     *
     * ⚠ 半字节顺序容易搞反：**高 4 位是 security header type，低 4 位是
     * protocol discriminator**（TS 24.301 §9.3.1：sht = octet1 bits 5-8，
     * pd = octet1 bits 1-4）。实测一条明文鉴权请求的原始字节是
     *     07 52 01 <RAND×16> <AUTN×16>
     * 0x07 = (sht 0) | (pd 7 = EMM)，0x52 = 82 = Authentication Request。
     * 按低 4 位判 sht 会把明文当密文，跳过 6 字节后整条 NAS 全乱。
     */
    if (((nas[0] >> 4) & 0x0f) != OGS_NAS_SECURITY_HEADER_PLAIN_NAS_MESSAGE) {
        if (nas_len <= 6) {
            LOGW("[%s] security header only (%d bytes) - ignored",
                    ue->imsi_bcd, nas_len);
            return;
        }
        nas += 6;
        nas_len -= 6;
    }

    pkbuf = ogs_pkbuf_alloc(NULL, nas_len);
    ogs_assert(pkbuf);
    ogs_pkbuf_put_data(pkbuf, nas, nas_len);

    memset(&message, 0, sizeof(message));
    if (ogs_nas_emm_decode(&message, pkbuf) != OGS_OK) {
        LOGE("[%s] NAS decode failed", ue->imsi_bcd);
        ogs_pkbuf_free(pkbuf);
        return;
    }
    ogs_pkbuf_free(pkbuf);

    switch (message.emm.h.message_type) {
    case OGS_NAS_EPS_AUTHENTICATION_REQUEST:
    {
        ogs_nas_eps_authentication_request_t *req =
            &message.emm.authentication_request;
        uint8_t rand[16], autn[16];

        memcpy(rand, req->authentication_parameter_rand.rand, 16);
        if (req->authentication_parameter_autn.length >= 16)
            memcpy(autn, req->authentication_parameter_autn.autn, 16);
        else
            memset(autn, 0, sizeof(autn));

        if (opt_verbose)
            LOGI("[%s] <- Authentication Request", ue->imsi_bcd);

        ue_send_nas_uplink(ue,
                build_nas_authentication_response(ue, rand, autn));
        ue->state = UE_WAIT_SMC;
        ue->deadline_ms = now_ms() + (uint64_t)opt_timeout * 1000;
        break;
    }

    case OGS_NAS_EPS_SECURITY_MODE_COMMAND:
    {
        ogs_nas_security_algorithms_t *alg =
            &message.emm.security_mode_command.selected_nas_security_algorithms;

        ue->enc_alg = alg->type_of_ciphering_algorithm;
        ue->int_alg = alg->type_of_integrity_protection_algorithm;

        /*
         * 派生 KNASint（TS 33.401 Annex A.7）：
         *   KNASint = KDF(KASME, algorithm type distinguisher, algorithm id)
         *
         * ⚠ 区分符别搞反：NAS-enc = 0x01，NAS-int = **0x02**
         * （OGS_KDF_NAS_ENC_ALG / OGS_KDF_NAS_INT_ALG）。传成 0x01 会
         * 拿 KNASenc 去算 MAC，MME 必然报 "NAS MAC verification failed"，
         * 而整个流程看起来其它都正常 —— 这种错只能靠对 MAC 验出来。
         */
        if (ue->int_alg != 0)
            ogs_kdf_nas_eps(OGS_KDF_NAS_INT_ALG, ue->int_alg,
                    ue->kasme, ue->knas_int);

        /*
         * 新安全上下文：**UL 与 DL COUNT 都从 0 开始**（TS 24.301 §4.4.3.1）。
         * 只清 UL 的话，churn 重新附着时 MME 建了新上下文（DL COUNT=0），
         * 而我们仍拿上一轮的 dl_count 去验新 SMC 的 MAC → 必然不匹配，
         * 打出「密钥派生不一致」这种指向错误根因的假警报。
         */
        ue->ul_count = 0;
        ue->dl_count = 0;
        ue->mac_check_ok = 0;
        ue->attach_complete_sent = 0;

        if (opt_verbose)
            LOGI("[%s] <- Security Mode Command (enc=%d int=%d)",
                    ue->imsi_bcd, ue->enc_alg, ue->int_alg);

        {
            ogs_pkbuf_t *smc = build_nas_security_mode_complete(ue);
            ue_send_nas_uplink(ue, smc);
        }
        ue->deadline_ms = now_ms() + (uint64_t)opt_timeout * 1000;
        break;
    }

    case OGS_NAS_EPS_ATTACH_ACCEPT:
        if (opt_verbose)
            LOGI("[%s] <- Attach Accept", ue->imsi_bcd);
        /* Default PDN 的地址在 ESM 容器里（Activate Default EPS Bearer
         * Context Request）。这里只取地址，不回复 ESM Accept ——
         * 核心网侧不因缺少 Accept 而撤销承载（已实测）。 */
        ue_learn_pdn_address(ue,
                message.emm.attach_accept.esm_message_container.buffer,
                message.emm.attach_accept.esm_message_container.length);
        ue_up_activate_pending(ue);
        ue_mark_attached(ue, "Attach Accept");
        break;

    case OGS_NAS_EPS_DETACH_ACCEPT:
        if (opt_verbose)
            LOGI("[%s] <- Detach Accept", ue->imsi_bcd);
        ue->state = UE_IDLE;
        break;

    case OGS_NAS_EPS_AUTHENTICATION_REJECT:
    case OGS_NAS_EPS_ATTACH_REJECT: {
        /* [2026-11-19] 从 T3346 解出来的退避秒数；0 = 没有该 IE */
        int backoff_sec = 0;
        /*
         * 拒绝计数与日志**分开**。
         *
         * 2026-11-18 实测：PCRF 会话池耗尽时每个 UE 的每次重试都回 Attach
         * Reject，逐条 LOGW 产生了 40 万行（1.4 GB/天），把 docker logs 和
         * dockerd 的 CPU 全吃掉了 —— 而真正该看的信息（"从某一刻起全部失败"）
         * 反而被淹没。
         * 所以：**计数永远准**，日志只在前 20 条逐条打，之后每 500 条汇总一次，
         * 并带上最后一次的拒绝类型。
         */
        g_failed_total++;
        {
            static unsigned long long rej_count;
            static int rej_last_type;

            rej_count++;
            rej_last_type = message.emm.h.message_type;

            /*
             * [2026-11-19] 退避秒数必须**无条件**解析，不能只在「前 20 条
             * 逐条打印」的分支里做。
             *
             * 我第一版就写成在打印分支里赋值，于是第 21 条起 backoff_sec
             * 恒为 0、退避静默失效 —— 表面看日志正常（前 20 条都有 T3346），
             * 实际 2 分钟里打了 9.6 万次 attach 请求。这种「日志对、行为错」
             * 比没有日志更危险。
             */
            if (message.emm.h.message_type == OGS_NAS_EPS_ATTACH_REJECT) {
                ogs_nas_eps_attach_reject_t *ar0 = &message.emm.attach_reject;
                if (ar0->emm_cause == OGS_NAS_EMM_CAUSE_CONGESTION &&
                        (ar0->presencemask &
                         OGS_NAS_EPS_ATTACH_REJECT_T3346_VALUE_PRESENT)) {
                    int u0 = ar0->t3346_value.t.unit;
                    int v0 = ar0->t3346_value.t.value;
                    switch (u0) {
                    case 0:  backoff_sec = v0 * 2;    break;
                    case 1:  backoff_sec = v0 * 60;   break;
                    case 2:  backoff_sec = v0 * 360;  break;
                    case 3:  backoff_sec = v0 * 3600; break;
                    default: backoff_sec = 0;         break;
                    }
                }
            }

            if (rej_count <= 20) {
                /*
                 * 打印 cause 与 T3346 —— 这是**终端视角**的证据。
                 *
                 * 为什么要这么做：忙时降载的日志只能证明 MME 走了拒绝分支，
                 * 不能证明线上真的带了 T3346。抓包又会撞上两个麻烦
                 * （SCTP/SLL2 链路类型、以及已有安全上下文时 NAS 是密文）。
                 * 而我们是合法的接收方，拿到的就是解码后的 IE ——
                 * 这是唯一能端到端坐实「终端确实被告知要退避多久」的位置。
                 *
                 * 2026-11-19 TC-OVL-001 加。
                 */
                if (message.emm.h.message_type == OGS_NAS_EPS_ATTACH_REJECT) {
                    ogs_nas_eps_attach_reject_t *ar =
                        &message.emm.attach_reject;
                    if (ar->emm_cause == OGS_NAS_EMM_CAUSE_CONGESTION &&
                            (ar->presencemask &
                             OGS_NAS_EPS_ATTACH_REJECT_T3346_VALUE_PRESENT)) {
                        int u = ar->t3346_value.t.unit;
                        int v = ar->t3346_value.t.value;
                        int sec;
                        switch (u) {
                        case 0:  sec = v * 2;      break;
                        case 1:  sec = v * 60;     break;
                        case 2:  sec = v * 360;    break;
                        case 3:  sec = v * 3600;   break;
                        default: sec = 0;          break;   /* 7 = deactivated */
                        }
                        LOGW("[%s] <- Attach Reject cause=22 (Congestion) "
                             "T3346=%ds [unit=%d value=%d]  [累计 %llu]",
                                ue->imsi_bcd, sec, u, v, rej_count);
                    } else if (ar->emm_cause ==
                            OGS_NAS_EMM_CAUSE_CONGESTION) {
                        LOGW("[%s] <- Attach Reject cause=22 but **NO T3346** "
                             "（终端只能按自己的默认节拍重试）  [累计 %llu]",
                                ue->imsi_bcd, rej_count);
                    } else if (ar->presencemask &
                            OGS_NAS_EPS_ATTACH_REJECT_T3346_VALUE_PRESENT) {
                        /* [2026-11-20] 之前这里写死 "(no T3346)" —— 对任何
                         * 非 cause 22 的拒绝都这么印，**不管 IE 到底在不在**。
                         * 结果我用它验证 #75b 时得到假阴性，白白怀疑了一轮构建。
                         * 现在按 presencemask 如实报告。 */
                        int u2 = ar->t3346_value.t.unit;
                        int v2 = ar->t3346_value.t.value;
                        int sec2;
                        switch (u2) {
                        case 0:  sec2 = v2 * 2;      break;
                        case 1:  sec2 = v2 * 60;     break;
                        case 2:  sec2 = v2 * 360;    break;
                        case 3:  sec2 = v2 * 3600;   break;
                        default: sec2 = 0;           break;
                        }
                        LOGW("[%s] <- Attach Reject cause=%d with T3346=%ds "
                             "[unit=%d value=%d]  [累计 %llu]",
                                ue->imsi_bcd, ar->emm_cause, sec2, u2, v2,
                                rej_count);
                        backoff_sec = sec2;
                    } else {
                        LOGW("[%s] <- Attach Reject cause=%d (no T3346 IE) "
                             " [累计 %llu]",
                                ue->imsi_bcd, ar->emm_cause, rej_count);
                    }
                } else {
                    LOGW("[%s] <- rejected (type %d)  [累计 %llu]",
                            ue->imsi_bcd, rej_last_type, rej_count);
                }
            }
            else if ((rej_count % 500) == 0)
                LOGW("rejected x%llu so far (last type %d, backoff=%ds) —— "
                     "大批量拒绝，查 PCRF/SMF 的 Gx 会话池与控制面资源",
                        rej_count, rej_last_type, backoff_sec);
        }
        ue->state = UE_IDLE;      /* 不判死：下一轮按 --rate 重试 */
        ue->attempts = 0;
        /*
         * [2026-11-19 TC-OVL-001] 遵守 T3346。
         *
         * 原来这里无条件 deadline_ms = 0，等于「被拒后立刻可以再发」。
         * 配上 --rate 1500（每秒 1500 个尝试），结果是 1100 个 UE 永远在
         * 抢那 250/s 的配额 —— 且 churn 池的 UE 在 detach 之后要重新 attach，
         * 结构性抢不过一直在重试的稳定池，被**饿死**：
         * 实测 15:04 起 7 分钟 2 万次 Attach Reject，4G 在线从 1098 掉到
         * 1000（正好等于稳定池，churn 池全灭）。
         *
         * 这不是产品缺陷 —— 3GPP 要求终端遵守 T3346，MME 的行为是对的。
         * 错的是工装：真实 UE 收到「30 秒后再来」会等 30 秒，
         * 而我们的模拟器 200 ms 就回来了。同一个限速，终端守不守退避
         * 差两个数量级（对照组实测：PacketRusher 守 → 148 次拒绝；
         * ue_sim 不守 → 30 个 UE 10 秒内 3288 次重试）。
         *
         * 所以：有 T3346 就按它退避；没有就维持原来的「立刻重排」。
         */
        ue->deadline_ms = backoff_sec > 0
            ? now_ms() + (uint64_t)backoff_sec * 1000 : 0;
        break;
    }

    default:
        if (opt_verbose)
            LOGI("[%s] <- NAS type %d", ue->imsi_bcd,
                    message.emm.h.message_type);
        break;
    }

    /*
     * DL MAC 自检（放在解析之后，因为要先用 SMC 里带的算法才能算）。
     *
     * 这是判断「密钥派生是否正确」最直接的证据：如果 MME 下发的 MAC
     * 能用我们自己派生的 KNASint 验过，说明 KASME/KNASint 与 MME 一致，
     * 那么 UL 侧的问题就只可能在计数或封装，而不是密钥。
     */
    if (ue->int_alg != 0 && raw_len > 6 &&
            ((raw[0] >> 4) & 0x0f) !=
                OGS_NAS_SECURITY_HEADER_PLAIN_NAS_MESSAGE &&
            message.emm.h.message_type != 0) {
        uint8_t expect[4] = { 0, 0, 0, 0 };
        int n = raw_len - 5;
        /* ⚠ 必须留头部余量：ogs_nas_mac_calculate() 内部会 push 8 字节
         * （COUNT/bearer/direction）。ogs_pkbuf_alloc(NULL, n) 的头余量是 0，
         * 直接算会 FATAL: ogs_pkbuf_push: should not be reached。 */
        ogs_pkbuf_t *tmp = ogs_pkbuf_alloc(NULL, n + 32);

        if (tmp) {
            ogs_pkbuf_reserve(tmp, 32);
            ogs_pkbuf_put_data(tmp, raw + 5, n);  /* [seq][plain] */
            ogs_nas_mac_calculate(ue->int_alg, ue->knas_int, ue->dl_count,
                    0, OGS_NAS_SECURITY_DOWNLINK_DIRECTION, tmp, expect);
            ogs_pkbuf_free(tmp);
        }

        if (memcmp(expect, raw + 1, 4) != 0)
            LOGW("[%s] DL MAC self-check FAILED (got %02x%02x%02x%02x "
                 "expect %02x%02x%02x%02x, dl_count %u) -> 密钥派生不一致",
                 ue->imsi_bcd, raw[1], raw[2], raw[3], raw[4],
                 expect[0], expect[1], expect[2], expect[3], ue->dl_count);
        else if (opt_verbose)
            /* 只在 -v 下打。churn 时每秒 5 个 UE 各打一行，会把统计行
             * 挤出 docker logs --tail 的窗口，看状态时完全找不到数字。
             * 失败仍然无条件打（那是真问题）。 */
            LOGI("[%s] DL MAC self-check OK (dl_count %u)",
                 ue->imsi_bcd, ue->dl_count);

        if (memcmp(expect, raw + 1, 4) == 0)
            ue->mac_check_ok = 1;

        ue->dl_count++;
    }
}

static sim_ue_t *ue_find_by_enb_id(uint32_t id)
{
    return ogs_hash_get(g_by_enb_id, &id, sizeof(id));
}

/*
 * Attach Accept 不是独立的 NAS-PDU IE —— open5gs 的 MME 把它塞在
 * **E-RABToBeSetupItemCtxtSUReq.nAS_PDU** 里下发（见 mme/s1ap-build.c）。
 * 所以要从每条 E-RAB 项里去找，而不是只在 protocolIEs 顶层找。
 */
static void ue_mark_attached(sim_ue_t *ue, const char *why)
{
    if (ue->state == UE_ATTACHED)
        return;

    ue->state = UE_ATTACHED;
    ue->deadline_ms = 0;
    ue->attempts = 0;          /* 成功就清零，否则下一轮 churn 没有重试机会 */
    g_attached_total++;

    if (opt_verbose)
        LOGI("[%s] attached (%s)", ue->imsi_bcd, why);
}

static void handle_initial_context_setup_request(
        S1AP_InitialContextSetupRequest_t *req)
{
    S1AP_InitialContextSetupRequestIEs_t *ie = NULL;
    sim_ue_t *ue = NULL;
    uint32_t enb_id = 0, mme_id = 0;
    uint8_t *nas = NULL;
    int nas_len = 0;
    int i, j;
    ogs_pkbuf_t *pkbuf = NULL;

    ogs_assert(req);

    /* 第一遍：先找到 UE（后面的 E-RAB 列表要挂到它身上） */
    for (i = 0; i < OGS_ASN_LIST_COUNT(req->protocolIEs); i++) {
        ie = OGS_ASN_LIST_GET(req->protocolIEs, i);
        if (ie->id == S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID &&
                ie->value.choice.ENB_UE_S1AP_ID)
            enb_id = *ie->value.choice.ENB_UE_S1AP_ID;
        if (ie->id == S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID &&
                ie->value.choice.MME_UE_S1AP_ID)
            mme_id = *ie->value.choice.MME_UE_S1AP_ID;
    }

    ue = ue_find_by_enb_id(enb_id);
    if (!ue) {
        LOGW("InitialContextSetupRequest for unknown eNB-UE-S1AP-ID %u "
                "(MME-UE-S1AP-ID %u)", enb_id, mme_id);
        return;
    }
    ue->mme_id = mme_id;

    /* 第二遍：收 E-RAB 列表，并从里面挖出 Attach Accept。
     * 注意列表元素是 IE 容器（S1AP_E_RABToBeSetupItemCtxtSUReqIEs_t），
     * 真正的 item 在 value.choice.E_RABToBeSetupItemCtxtSUReq 里。 */
    ue->rab_n = 0;
    for (i = 0; i < OGS_ASN_LIST_COUNT(req->protocolIEs); i++) {
        S1AP_E_RABToBeSetupListCtxtSUReq_t *list = NULL;

        ie = OGS_ASN_LIST_GET(req->protocolIEs, i);
        if (ie->id != S1AP_ProtocolIE_ID_id_E_RABToBeSetupListCtxtSUReq)
            continue;
        list = ie->value.choice.E_RABToBeSetupListCtxtSUReq;
        if (!list)
            continue;

        for (j = 0; j < OGS_ASN_LIST_COUNT(list); j++) {
            S1AP_E_RABToBeSetupItemCtxtSUReqIEs_t *ci =
                OGS_ASN_LIST_GET(list, j);
            S1AP_E_RABToBeSetupItemCtxtSUReq_t *rab = NULL;

            if (!ci)
                continue;
            rab = ci->value.choice.E_RABToBeSetupItemCtxtSUReq;
            if (!rab)
                continue;

            if (ue->rab_n < OGS_MAX_NUM_OF_BEARER)
                ue->rab_id[ue->rab_n++] = rab->e_RAB_ID;

            {
                ltesim_ip_t peer;
                uint32_t peer_teid = 0;

                if (s1u_from_rab_ies(&rab->transportLayerAddress,
                            &rab->gTP_TEID, &peer, &peer_teid) == 0)
                    ue_up_reserve(ue, (int)rab->e_RAB_ID, &peer, peer_teid);
                else if (opt_verbose)
                    LOGW("[%s] E-RAB %d 的 S1-U 参数解析失败（用户面跳过）",
                            ue->imsi_bcd, (int)rab->e_RAB_ID);
            }

            if (rab->nAS_PDU && !nas) {
                nas = rab->nAS_PDU->buf;
                nas_len = rab->nAS_PDU->size;
            }
        }
    }

    /* 1) InitialContextSetupResponse：MME 在等这个才会认为承载建好了 */
    pkbuf = build_initial_context_setup_response(ue);
    if (pkbuf)
        sim_send(pkbuf);

    /* 2) Attach Accept（如果随 ICSR 下来的话）→ 回 Attach Complete */
    if (nas && nas_len > 0) {
        handle_downlink_nas(ue, nas, nas_len);
    }

    /* Attach Accept 可能就在上面的 NAS_PDU 里 —— 学到了地址才能建 tun。
     * 顺序不能倒：响应必须先发（里面有 TEID），tun 可以稍后建。 */
    ue_up_activate_pending(ue);

    /*
     * 3) 即使 ICSR 里没带 NAS，MME 也已经为这个 UE 建好了上下文
     *    （ICSR 本身就是「承载已建立」的信号）。此时发 Attach Complete
     *    是合法的：3GPP 允许 Attach Complete 在 RRC 连接建立后单独发。
     *    如果随后 DownlinkNASTransport 又送来 Attach Accept，
     *    ue_mark_attached() 是幂等的，不会重复计数。
     */
    /*
     * Attach Complete 必须发 —— 不论 Attach Accept 是先到（随 ICSR 下来的
     * NAS_PDU）还是后到（单独的 DownlinkNASTransport）。用标志位保证只发一次。
     */
    if (!ue->attach_complete_sent) {
        ue_send_nas_uplink(ue, build_nas_attach_complete(ue));
        ue->attach_complete_sent = 1;
    }
    ue_mark_attached(ue, "InitialContextSetup");
}

static void handle_ue_context_release_command(
        S1AP_UEContextReleaseCommand_t *cmd)
{
    S1AP_UEContextReleaseCommand_IEs_t *ie = NULL;
    sim_ue_t *ue = NULL;
    uint32_t enb_id = 0;
    int i;

    ogs_assert(cmd);

    for (i = 0; i < OGS_ASN_LIST_COUNT(cmd->protocolIEs); i++) {
        ie = OGS_ASN_LIST_GET(cmd->protocolIEs, i);
        if (ie->id != S1AP_ProtocolIE_ID_id_UE_S1AP_IDs)
            continue;
        if (!ie->value.choice.UE_S1AP_IDs)
            continue;
        if (ie->value.choice.UE_S1AP_IDs->present ==
                S1AP_UE_S1AP_IDs_PR_uE_S1AP_ID_pair) {
            S1AP_UE_S1AP_ID_pair_t *pair =
                ie->value.choice.UE_S1AP_IDs->choice.uE_S1AP_ID_pair;
            if (pair)
                enb_id = pair->eNB_UE_S1AP_ID;
        } else if (ie->value.choice.UE_S1AP_IDs->present ==
                S1AP_UE_S1AP_IDs_PR_mME_UE_S1AP_ID) {
            /* MME 只给了自己的 ID：按 MME-UE-S1AP-ID 反查 */
            uint32_t mme_id =
                ie->value.choice.UE_S1AP_IDs->choice.mME_UE_S1AP_ID;
            for (i = 0; i < g_n_ue; i++) {
                if (g_ues[i].mme_id == mme_id && g_ues[i].mme_id_set) {
                    ue = &g_ues[i];
                    break;
                }
            }
        }
    }

    if (!ue)
        ue = ue_find_by_enb_id(enb_id);
    if (!ue) {
        LOGW("UEContextReleaseCommand for unknown UE "
                "(eNB-UE-S1AP-ID %u)", enb_id);
        return;
    }

    {
        ogs_pkbuf_t *rsp = build_ue_context_release_complete(ue);
        if (rsp)
            sim_send(rsp);
    }

    if (ue->state == UE_ATTACHED)
        g_n_detached++;

    /* S1 连接释放 ⇒ 本地 S1-U 端点一并撤掉。如果这是 ECM-IDLE 的释放
     * （MME 仍保留承载），下一次 Service Request 会重新下发
     * InitialContextSetupRequest，届时按新参数重建 —— 本模拟器不发
     * Service Request，所以 churn 之后是重新 Attach，同样会重建。 */
    ue_up_reset(ue);

    ue->state = UE_IDLE;
    ue->deadline_ms = 0;
    ue->mme_id_set = 0;
}

static void handle_pdu(ogs_pkbuf_t *pkbuf)
{
    ogs_s1ap_message_t message;
    S1AP_InitiatingMessage_t *im = NULL;
    S1AP_SuccessfulOutcome_t *so = NULL;
    S1AP_UnsuccessfulOutcome_t *uo = NULL;

    memset(&message, 0, sizeof(message));
    if (ogs_s1ap_decode(&message, pkbuf) != OGS_OK) {
        LOGE("S1AP decode failed");
        return;
    }

    if (opt_verbose)
        LOGI("pdu: present=%d proc=%ld", (int)message.present,
                message.present == S1AP_S1AP_PDU_PR_initiatingMessage ?
                    (long)message.choice.initiatingMessage->procedureCode :
                    (message.present == S1AP_S1AP_PDU_PR_successfulOutcome ?
                     (long)message.choice.successfulOutcome->procedureCode : -1));

    switch (message.present) {
    case S1AP_S1AP_PDU_PR_initiatingMessage:
        im = message.choice.initiatingMessage;
        ogs_assert(im);
        switch (im->procedureCode) {
        case S1AP_ProcedureCode_id_downlinkNASTransport:
        {
            S1AP_DownlinkNASTransport_t *m =
                im->value.choice.DownlinkNASTransport;
            S1AP_DownlinkNASTransport_IEs_t *ie = NULL;
            sim_ue_t *ue = NULL;
            uint32_t enb_id = 0, mme_id = 0;
            uint8_t *nas = NULL;
            int nas_len = 0;
            int i;

            if (!m)
                break;

            for (i = 0; i < OGS_ASN_LIST_COUNT(m->protocolIEs); i++) {
                ie = OGS_ASN_LIST_GET(m->protocolIEs, i);
                if (ie->id == S1AP_ProtocolIE_ID_id_eNB_UE_S1AP_ID &&
                        ie->value.choice.ENB_UE_S1AP_ID)
                    enb_id = *ie->value.choice.ENB_UE_S1AP_ID;
                if (ie->id == S1AP_ProtocolIE_ID_id_MME_UE_S1AP_ID &&
                        ie->value.choice.MME_UE_S1AP_ID)
                    mme_id = *ie->value.choice.MME_UE_S1AP_ID;
                if (ie->id == S1AP_ProtocolIE_ID_id_NAS_PDU &&
                        ie->value.choice.NAS_PDU) {
                    nas = ie->value.choice.NAS_PDU->buf;
                    nas_len = ie->value.choice.NAS_PDU->size;
                }
            }

            ue = ue_find_by_enb_id(enb_id);
            if (!ue) {
                LOGW("DownlinkNASTransport for unknown eNB-UE-S1AP-ID %u",
                        enb_id);
                break;
            }
            ue->mme_id = mme_id;
            ue->mme_id_set = 1;

            if (opt_verbose)
                LOGI("[%s] DownlinkNASTransport eNB-UE[%u] MME-UE[%u] NAS %d bytes",
                        ue->imsi_bcd, enb_id, mme_id, nas_len);
            if (nas && nas_len > 0)
                handle_downlink_nas(ue, nas, nas_len);
            break;
        }

        case S1AP_ProcedureCode_id_E_RABSetup:
        {
            S1AP_E_RABSetupRequest_t *m = im->value.choice.E_RABSetupRequest;
            if (m)
                handle_e_rab_setup_request(m);
            break;
        }

        case S1AP_ProcedureCode_id_InitialContextSetup:
            if (im->value.choice.InitialContextSetupRequest)
                handle_initial_context_setup_request(
                        im->value.choice.InitialContextSetupRequest);
            break;

        case S1AP_ProcedureCode_id_UEContextRelease:
            if (im->value.choice.UEContextReleaseCommand)
                handle_ue_context_release_command(
                        im->value.choice.UEContextReleaseCommand);
            break;

        case S1AP_ProcedureCode_id_ErrorIndication:
            LOGW("S1AP ErrorIndication");
            break;

        default:
            if (opt_verbose)
                LOGI("<- S1AP initiating procedure %ld", (long)im->procedureCode);
            break;
        }
        break;

    case S1AP_S1AP_PDU_PR_successfulOutcome:
        so = message.choice.successfulOutcome;
        ogs_assert(so);
        if (so->procedureCode == S1AP_ProcedureCode_id_S1Setup)
            LOGI("S1Setup succeeded");
        break;

    case S1AP_S1AP_PDU_PR_unsuccessfulOutcome:
        uo = message.choice.unsuccessfulOutcome;
        ogs_assert(uo);
        LOGE("S1AP unsuccessful outcome procedure %ld",
                (long)uo->procedureCode);
        break;

    default:
        break;
    }

    ogs_s1ap_free(&message);
}

/* ══════════════════════════════════════════════════════════════════════
 * 主循环
 * ══════════════════════════════════════════════════════════════════════ */
static void check_timeouts(void)
{
    uint64_t t = now_ms();
    int i;

    for (i = 0; i < g_n_ue; i++) {
        sim_ue_t *ue = &g_ues[i];

        if (ue->deadline_ms == 0 || t < ue->deadline_ms)
            continue;

        switch (ue->state) {
        case UE_WAIT_AUTH:
        case UE_WAIT_SMC:
            /*
             * 附着超时：先原地重试一次；再超时就退回 IDLE 等下一轮，
             * **不进 UE_DEAD**。
             *
             * UE_DEAD 是终态（没有任何路径把它拉回来），而 start_attaches()
             * 只挑 UE_IDLE。如果超时就直接判死，那么任何一次瞬时抖动
             * （MME 过载、SCTP 突发丢包、S1Setup 响应比启动延迟还慢）都会
             * **永久**减少在线 UE 数 —— churn 速率随之衰减，而一次 12 小时
             * 浸泡的"没有泄漏"结论就不可信了。
             * ue_mark_attached() 里会把 attempts 清零，所以重试次数是
             * 「连续失败次数」，不是历史累计。
             */
            if (ue->attempts < 2) {
                ue->state = UE_IDLE;
                ue_send_attach_request(ue);
            } else {
                LOGW("[%s] attach timeout (attempts %d) - 退回 IDLE 重新排队",
                        ue->imsi_bcd, ue->attempts);
                g_failed_total++;
                ue->state = UE_IDLE;
                ue->attempts = 0;
                ue->deadline_ms = 0;
            }
            break;

        case UE_DETACHING:
            /* Detach 没有 Accept 也算走了：MME 可能直接发 Release */
            ue->state = UE_IDLE;
            break;

        default:
            ue->deadline_ms = 0;
            break;
        }
    }
}

static void start_attaches(int budget)
{
    uint64_t t = now_ms();
    int i, started = 0;

    for (i = 0; i < g_n_ue && started < budget; i++) {
        sim_ue_t *ue = &g_ues[i];
        if (ue->state != UE_IDLE)
            continue;
        /*
         * [2026-11-19] 必须看 deadline_ms，否则 T3346 退避等于没做。
         *
         * 拒绝分支把 deadline 设成「30 秒后」，但这里原来只判 UE_IDLE 就发
         * —— 于是下一轮 budget 又把同一个 UE 捞出来重发。
         * 实测代价：1100 UE @ --rate 1500 下 7 分钟 6.5 万次 Attach Reject，
         * churn 池结构性饿死（在线从 1098 掉到 1000 = 只剩稳定池）。
         */
        if (ue->deadline_ms != 0 && t < ue->deadline_ms)
            continue;
        ue_send_attach_request(ue);
        started++;
    }
}

/*
 * 退出前把所有已附着的 UE detach 掉。
 *
 * 不做的话，DUT 上的 UE 上下文要等 T3412（本测试床设成 3600 秒）才被隐式
 * 清除 —— 跑几轮之后 MME 的会话数会一直涨，看起来像泄漏，其实是工装留下的。
 * 一个行为良好的 UE 在关机时会发 Detach（TS 24.301 §5.5.2.2.1）。
 */
static void detach_all(void)
{
    int i, sent = 0;

    for (i = 0; i < g_n_ue; i++) {
        sim_ue_t *ue = &g_ues[i];

        if (ue->state != UE_ATTACHED)
            continue;
        ue_send_nas_uplink(ue, build_nas_detach_request(ue));
        ue->state = UE_DETACHING;
        sent++;

        /* 别把 1000 条 detach 一次全塞进 socket：分批 + 让内核喘一下 */
        if ((sent % 100) == 0)
            usleep(20000);
    }

    if (sent)
        LOGI("exit: sent %d detach request(s)", sent);
}

/*
 * 从「已附着」的 UE 里挑 batch 个 detach；它们下一轮会被 start_attaches()
 * 重新拉起，所以总量保持稳定。
 *
 * 为什么要批量：1000 个 UE 时 1 个/20s 的 churn 在 dashboard 上完全看不见
 * （实测 Session Birth/Death 只有 0.098/s），而 churn 测试的意义正是把
 * 会话创建/释放路径压到能暴露泄漏的强度。批量之后 churn 率 = batch/interval，
 * 可直接折算成"每小时换掉多少 UE"。
 */
/* churn 池的起始下标：最后 opt_churn_pool 个 UE；未配置池 = 全部参与 */
static int churn_first_index(void)
{
    if (opt_churn_pool > 0 && opt_churn_pool < g_n_ue)
        return g_n_ue - opt_churn_pool;
    return 0;
}

/*
 * 从 churn 池里 detach 最多 want 个已附着的 UE（轮转，避免总打同几个）。
 * 返回实际 detach 的个数。
 */
static int churn_detach(int want)
{
    static int cursor;
    int first = churn_first_index();
    int span = g_n_ue - first;
    int i, n_det = 0;

    if (span <= 0 || want <= 0)
        return 0;

    for (i = 0; i < span && n_det < want; i++) {
        int k = first + ((cursor + i) % span);
        if (g_ues[k].state == UE_ATTACHED) {
            ue_detach(&g_ues[k]);
            n_det++;
        }
    }
    cursor = (cursor + want) % span;
    g_churn_cycles += n_det;
    return n_det;
}

/* 旧语义（--churn S --churn-batch N）：每 S 秒一批 */
static void do_churn(void)
{
    churn_detach(opt_churn_batch > 0 ? opt_churn_batch : 1);
}

static void dump_failed(void)
{
    int i, shown = 0;

    for (i = 0; i < g_n_ue && shown < 5; i++) {
        if (g_ues[i].state != UE_DEAD)
            continue;
        LOGW("  failed UE %s (attempts %d, state %s)",
                g_ues[i].imsi_bcd, g_ues[i].attempts,
                state_name[(int)g_ues[i].state]);
        shown++;
    }
}

static void print_stats(void)
{
    static int last_failed = -1;

    recount();
    LOGI("STATS attached=%d attaching=%d failed=%d | total_attached=%llu "
             "failed=%llu released=%llu churn=%llu (%.2f/s)",
            g_n_attached, g_n_attaching, g_n_failed,
            (unsigned long long)g_attached_total,
            (unsigned long long)g_failed_total,
            (unsigned long long)g_n_detached,
            g_churn_cycles,
            opt_churn_rate > 0 ? (double)opt_churn_rate :
                (opt_churn > 0 ?
                    (double)opt_churn_batch / (double)opt_churn : 0.0));

    if (opt_s1u_port > 0 && g_uplane_started) {
        ltesim_uplane_stats_t st;

        ltesim_uplane_get_stats(&st);
        LOGI("STATS-UP bearers=%zu tx=%llu/%lluB rx=%llu/%lluB "
             "unknown_teid=%llu malformed=%llu tun_full=%llu tx_err=%llu",
                ltesim_session_count(),
                (unsigned long long)st.tx_pkts,
                (unsigned long long)st.tx_bytes,
                (unsigned long long)st.rx_pkts,
                (unsigned long long)st.rx_bytes,
                (unsigned long long)st.rx_unknown_teid,
                (unsigned long long)st.rx_malformed,
                (unsigned long long)st.rx_tun_full,
                (unsigned long long)st.tx_errors);
    }

    /* 只在失败数变化时打明细，避免每 10 秒刷同样的东西 */
    if (g_n_failed > 0 && g_n_failed != last_failed) {
        dump_failed();
        last_failed = g_n_failed;
    }
}

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static int parse_imsi(const char *bcd, uint8_t *out, int *out_len)
{
    int n = strlen(bcd);
    int i;

    if (n < 6 || n > 15 || (n % 2) == 0) {
        /* open5gs 的 IMSI 编码要求奇数长度（最后一位补 0xf） */
        if (n < 6 || n > 15)
            return OGS_ERROR;
    }

    for (i = 0; i < n; i++)
        if (bcd[i] < '0' || bcd[i] > '9')
            return OGS_ERROR;

    ogs_bcd_to_buffer(bcd, out, &n);   /* n 会被改成字节数 */
    *out_len = n;
    return *out_len > 0 ? OGS_OK : OGS_ERROR;
}

static void usage(const char *prog)
{
    printf(
"用法: %s [选项]\n"
"  -n, --num N         UE 数量（默认 10）\n"
"  -m, --mme IP        MME 地址（默认 172.22.0.9）\n"
"  -p, --port P        S1AP 端口（默认 36412）\n"
"      --imsi-base B   起始 IMSI（默认 001010000080000）\n"
"      --apn A         APN（默认 internet）\n"
"      --local-ip IP   绑定本地源地址（每个 eNB 应各用一个，默认由路由选）\n"
"      --s1u-port P    S1-U 的本地 UDP 端口（默认 2152；0 = 关闭用户面）\n"
"      --no-uplane     不建 tun、不收发 GTP-U（只有 S1AP + NAS）\n"
"      --k HEX         Ki（16 字节 hex）\n"
"      --op HEX        OP（16 字节 hex，内部转 OPc）\n"
"      --churn S       每 S 秒 detach 一批 UE 再重新附着（0=关）\n"
"      --churn-batch N 每批 detach 几个（默认 1）。churn 率 = N/S\n"
"      --churn-rate R  连续模式：**每秒** detach R 个（推荐，churn 恒存在）\n"
"      --churn-pool N  只有最后 N 个 UE 参与 churn，其余保持稳定附着\n"
"                      （保证在线数恒 >= 总数-N）\n"
"      --rate R        每秒最多发起 R 个附着（默认 100）\n"
"      --timeout S     单个 UE 附着超时秒数（默认 20）\n"
"      --duration S    跑 S 秒后自动退出（0=一直跑）\n"
"  -v, --verbose       打印每条 NAS\n"
"  -h, --help\n", prog);
}

int main(int argc, char **argv)
{
    int i, rv;
    int duration = 0;
    uint8_t k[16] = { 0 }, op[16] = { 0 }, opc[16] = { 0 };
    char k_hex[64] = "8baf473f2f8fd09487cccbd7097c6862";
    char op_hex[64] = "11111111111111111111111111111111";
    uint64_t next_start_ms, next_stats_ms, next_churn_ms, last_tick;
    uint64_t t0;

    static struct option long_opts[] = {
        { "num",      required_argument, NULL, 'n' },
        { "mme",      required_argument, NULL, 'm' },
        { "port",     required_argument, NULL, 'p' },
        { "imsi-base",required_argument, NULL, 1001 },
        { "apn",      required_argument, NULL, 1002 },
        { "k",        required_argument, NULL, 1003 },
        { "op",       required_argument, NULL, 1004 },
        { "churn",    required_argument, NULL, 1005 },
        { "churn-batch", required_argument, NULL, 1010 },
        { "churn-rate",  required_argument, NULL, 1011 },
        { "churn-pool",  required_argument, NULL, 1012 },
        { "rate",     required_argument, NULL, 1006 },
        { "timeout",  required_argument, NULL, 1007 },
        { "duration", required_argument, NULL, 1008 },
        { "local-ip", required_argument, NULL, 1009 },
        { "s1u-port", required_argument, NULL, 1013 },
        { "no-uplane", no_argument,      NULL, 1014 },
        { "verbose",  no_argument,       NULL, 'v' },
        { "help",     no_argument,       NULL, 'h' },
        { NULL, 0, NULL, 0 }
    };

    while ((i = getopt_long(argc, argv, "n:m:p:vh", long_opts, NULL)) != -1) {
        switch (i) {
        case 'n': opt_n_ue = atoi(optarg); break;
        case 'm': opt_mme_ip = optarg; break;
        case 'p': opt_mme_port = atoi(optarg); break;
        case 'v': opt_verbose = 1; break;
        case 'h': usage(argv[0]); return 0;
        case 1001: opt_imsi_base = optarg; break;
        case 1002: opt_apn = optarg; break;
        case 1003: snprintf(k_hex, sizeof(k_hex), "%s", optarg); break;
        case 1004: snprintf(op_hex, sizeof(op_hex), "%s", optarg); break;
        case 1005: opt_churn = atoi(optarg); break;
        case 1010: opt_churn_batch = atoi(optarg); break;
        case 1011: opt_churn_rate = atoi(optarg); break;
        case 1012: opt_churn_pool = atoi(optarg); break;
        case 1006: opt_rate = atoi(optarg); break;
        case 1007: opt_timeout = atoi(optarg); break;
        case 1008: duration = atoi(optarg); break;
        case 1009: opt_local_ip = optarg; break;
        case 1013: opt_s1u_port = atoi(optarg); break;
        case 1014: opt_s1u_port = 0; break;
        default: usage(argv[0]); return 2;
        }
    }

    if (opt_n_ue < 1 || opt_n_ue > MAX_UE) {
        fprintf(stderr, "num must be 1..%d\n", MAX_UE);
        return 2;
    }

    ogs_core_initialize();

    /*
     * S1AP / NAS 两个库各有自己的日志域，默认是 0（未安装）。
     * 只要它们的代码里调 ogs_log_get_domain_level() 就会 assert ——
     * 编码一条 S1AP 消息就会踩到。open5gs 的每个 NF 都在自己的
     * context init 里装这两个域（见 mme/mme-context.c:85），照做。
     */
    ogs_log_install_domain(&__ogs_s1ap_domain, "s1ap", OGS_LOG_WARN);
    ogs_log_install_domain(&__ogs_nas_domain, "nas", OGS_LOG_WARN);

    if (ogs_hex_from_string_checked(k_hex, k, sizeof(k)) != OGS_OK ||
            strlen(k_hex) != 32) {
        LOGE("bad --k（需要 32 个 hex 字符）");
        return 2;
    }
    if (ogs_hex_from_string_checked(op_hex, op, sizeof(op)) != OGS_OK ||
            strlen(op_hex) != 32) {
        LOGE("bad --op（需要 32 个 hex 字符）");
        return 2;
    }
    milenage_opc(k, op, opc);

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    LOGI("4G signaling-only UE simulator: %d UEs, MME %s:%d, APN %s",
            opt_n_ue, opt_mme_ip, opt_mme_port, opt_apn);
    LOGI("IMSI base %s .. (只声明 EEA0/EIA0，NAS 走明文，鉴权仍用 Milenage)",
            opt_imsi_base);
    /*
     * S1-U 必须绑在我们**通告给 SGW-U 的那个地址**上。
     *
     * 通告地址来自 --local-ip（ICSRE/ERAB 响应里的 transportLayerAddress），
     * 所以下行 GTP-U 会被发到 <local-ip>:2152。绑 0.0.0.0 也行，但如果
     * 端口与别的实例冲突，内核会让我们悄悄绑到 0.0.0.0 的另一个端口 ——
     * 那就变成「上行正常、下行全丢」，而且看不出原因。
     * 这里显式绑 local-ip，冲突就 EADDRINUSE 报出来。
     */
    memset(&g_s1u_bind, 0, sizeof(g_s1u_bind));
    if (opt_s1u_port > 0 && opt_local_ip) {
        struct in_addr a4;

        if (inet_pton(AF_INET, opt_local_ip, &a4) == 1) {
            g_s1u_bind.af = AF_INET;
            memcpy(g_s1u_bind.addr, &a4, 4);
            g_s1u_bind_set = 1;
        } else {
            struct in6_addr a6;

            if (inet_pton(AF_INET6, opt_local_ip, &a6) == 1) {
                g_s1u_bind.af = AF_INET6;
                memcpy(g_s1u_bind.addr, &a6, 16);
                g_s1u_bind_set = 1;
            } else {
                LOGE("--local-ip '%s' 不是合法地址，用户面关闭", opt_local_ip);
                opt_s1u_port = 0;
            }
        }
    } else if (opt_s1u_port > 0 && !opt_local_ip) {
        LOGW("没给 --local-ip：用户面绑 0.0.0.0:%d，且通告给 SGW-U 的仍是"
             "兜底地址 10.20.0.203（不存在）⇒ 下行会丢。生产用法必须给 "
             "--local-ip", opt_s1u_port);
    }

    /* 清掉本实例上辈子留下的策略路由。
     * `docker rm -f` / 断电是 SIGKILL，进程没机会走 ue_up_reset；
     * 残留的 rule 指向已消失的 tun，UE 地址被重新分配时会把包判 unreachable。 */
    if (opt_s1u_port > 0 && g_s1u_bind_set && g_s1u_bind.af == AF_INET) {
        uint8_t tag = g_s1u_bind.addr[3];

        tun_route_verbose(opt_verbose);
        if (tun_route_cleanup(tag) < 0) {
            LOGW("清理历史策略路由失败（%s）——若之前有残留，那些 UE 地址"
                 "可能被旧规则劫持", strerror(errno));
        } else if (opt_verbose) {
            LOGI("已清理 host_tag=%u 的历史策略路由", tag);
        }
    }

    if (opt_s1u_port > 0)
        LOGI("用户面：S1-U UDP %d%s%s，每个 UE 一个 tun（ltesim<idx>，地址取 PAA）",
                opt_s1u_port,
                g_s1u_bind_set ? " 绑定 " : " 绑定 0.0.0.0",
                g_s1u_bind_set ? opt_local_ip : "");
    else
        LOGI("用户面：已关闭（只做 S1AP + NAS）");
    if (opt_churn_rate > 0) {
        int stable = (opt_churn_pool > 0 && opt_churn_pool < opt_n_ue) ?
                        opt_n_ue - opt_churn_pool : 0;
        LOGI("churn: 每秒 %d 个（池 %d 个）→ 稳定池 %d 个，在线下限 ≈ %d",
                opt_churn_rate,
                opt_churn_pool > 0 ? opt_churn_pool : opt_n_ue,
                stable, stable);
    } else if (opt_churn > 0) {
        LOGI("churn: 每 %ds 一批 %d 个", opt_churn, opt_churn_batch);
    }

    if (sctp_connect_to_mme() != OGS_OK)
        return 1;

    g_by_enb_id = ogs_hash_make();
    ogs_assert(g_by_enb_id);

    g_ues = CALLOC(opt_n_ue, sizeof(sim_ue_t));
    ogs_assert(g_ues);
    g_n_ue = opt_n_ue;

    for (i = 0; i < g_n_ue; i++) {
        sim_ue_t *ue = &g_ues[i];
        char imsi[16];

        ue->idx = i;
        ue->enb_id = i + 1;
        ue->state = UE_IDLE;
        /* ⚠ 必须是 -1，不能靠 CALLOC 的 0：0 是 stdin，会被当作
         * 「tun 已创建」，于是把 -1 号以外的 fd 0 塞进 epoll，
         * epoll_ctl 报 EPERM/EBADF，而症状是**用户面一个包都不发**。 */
        ue->tun_fd = -1;

        /* IMSI = base + i，保持 15 位 */
        {
            unsigned long long base = strtoull(opt_imsi_base, NULL, 10);
            snprintf(imsi, sizeof(imsi), "%015llu", base + i);
        }
        snprintf(ue->imsi_bcd, sizeof(ue->imsi_bcd), "%s", imsi);
        if (parse_imsi(imsi, ue->imsi, &ue->imsi_len) != OGS_OK) {
            LOGE("bad IMSI %s", imsi);
            return 2;
        }
        memcpy(ue->k, k, sizeof(k));
        memcpy(ue->opc, opc, sizeof(opc));

        ogs_hash_set(g_by_enb_id, &ue->enb_id, sizeof(ue->enb_id), ue);
    }

    /* S1Setup */
    g_setup_req = build_s1_setup_request();
    if (!g_setup_req) {
        LOGE("S1SetupRequest encode failed");
        return 1;
    }
    {
        ogs_pkbuf_t *copy = ogs_pkbuf_copy(g_setup_req);
        sim_send(copy);
    }
    LOGI("S1SetupRequest sent");

    t0 = now_ms();
    next_start_ms = t0 + 500;          /* 给 S1Setup 一点时间 */
    next_stats_ms = t0 + 5000;
    next_churn_ms = t0 + (uint64_t)opt_churn * 1000;
    last_tick = t0;

    while (!g_stop) {
        struct pollfd pfd;
        int timeout_ms = 200;
        uint64_t now = now_ms();

        if (duration > 0 && now - t0 >= (uint64_t)duration * 1000) {
            LOGI("duration reached, stopping");
            break;
        }

        pfd.fd = g_sock->fd;
        pfd.events = POLLIN;

        rv = poll(&pfd, 1, timeout_ms);
        if (rv < 0 && errno != EINTR) {
            LOGE("poll: %s", strerror(errno));
            break;
        }

        if (rv > 0 && (pfd.revents & (POLLHUP | POLLERR | POLLNVAL))) {
            LOGE("SCTP socket 报错 (revents=0x%x) —— 关联已断，退出非 0",
                    pfd.revents);
            g_link_dead = 1;
            g_stop = 1;
            break;
        }

        if (rv > 0 && (pfd.revents & POLLIN)) {
            /*
             * **排空**：一次 poll 可读之后，把已到达的消息全部处理掉。
             * 每条消息单独 poll 会在突发时积压 —— 千级 UE 同时附着时
             * MME 会瞬间下发上千条消息，处理不过来就内核丢包 → SCTP 重传
             * → 重传耗尽 ABORT。实测就是卡在 ~360 个 UE。
             */
            int drained = 0;

            while (drained < 4096) {
                uint8_t buf[65536];
                ogs_sockaddr_t from;
                ogs_sctp_info_t sinfo;
                int flags = 0;
                int n;

                struct pollfd q;

                /* 先用 0 超时探一次：非阻塞 recv 空读会让 open5gs 打
                 * "sctp_recvmsg failed (11:Resource temporarily unavailable)"
                 * 的 ERROR 日志，噪音把真错误淹掉。 */
                q.fd = g_sock->fd;
                q.events = POLLIN;
                q.revents = 0;
                if (poll(&q, 1, 0) <= 0 || !(q.revents & POLLIN))
                    break;

                memset(&from, 0, sizeof(from));
                memset(&sinfo, 0, sizeof(sinfo));

                n = ogs_sctp_recvmsg(g_sock, buf, sizeof(buf), &from, &sinfo,
                        &flags);
                if (n < 0 && (errno == ENOTCONN || errno == ECONNRESET)) {
                    LOGE("SCTP 读失败（%s）—— 关联已断", strerror(errno));
                    g_link_dead = 1;
                    g_stop = 1;
                    break;
                }
                if (n <= 0)
                    break;
                drained++;

                /* SCTP 通知（关联事件）不是数据，跳过 */
                if (flags & 0x8000 /* MSG_NOTIFICATION */)
                    continue;

                {
                    ogs_pkbuf_t *pkbuf = ogs_pkbuf_alloc(NULL, n);
                    ogs_assert(pkbuf);
                    ogs_pkbuf_put_data(pkbuf, buf, n);
                    handle_pdu(pkbuf);
                    ogs_pkbuf_free(pkbuf);
                }
            }
        }

        now = now_ms();

        /* 按 rate 分批发起附着 */
        if (now >= next_start_ms) {
            int remaining = 0;
            for (i = 0; i < g_n_ue; i++)
                if (g_ues[i].state == UE_IDLE)
                    remaining++;
            if (remaining > 0) {
                /*
                 * 令牌桶：按经过的时间累积，而不是「每 200 ms 发 rate/5 个」。
                 * 后者在 --rate < 5 时被夹到 1，实际是 5/s —— 传 --rate 1
                 * 却跑出 5 倍速率，是那种没人会发现的静默失真。
                 */
                static double tokens;
                double elapsed = (now - last_tick) / 1000.0;
                double per_sec = opt_rate > 0 ? opt_rate : 1;
                int budget;

                last_tick = now;
                tokens += elapsed * per_sec;
                if (tokens > per_sec)      /* 别攒出一波突发 */
                    tokens = per_sec;
                budget = (int)tokens;
                if (budget > 0) {
                    tokens -= budget;
                    start_attaches(budget);
                }
            }
            next_start_ms = now + 200;
        }

        check_timeouts();

        if (opt_churn_rate > 0) {
            /*
             * 连续模式：令牌桶按经过时间累积，每秒匀速 detach R 个。
             * 上限压成 1 秒的量，避免调度抖动后攒出一波突发。
             */
            static uint64_t last_churn_ms;
            double elapsed;

            if (last_churn_ms == 0)
                last_churn_ms = now;
            elapsed = (now - last_churn_ms) / 1000.0;
            last_churn_ms = now;

            g_churn_tokens += elapsed * opt_churn_rate;
            if (g_churn_tokens > opt_churn_rate)
                g_churn_tokens = opt_churn_rate;

            if (g_churn_tokens >= 1.0) {
                int want = (int)g_churn_tokens;
                int done = churn_detach(want);
                g_churn_tokens -= done;   /* 没 detach 成功的额度留着 */
            }
        } else if (opt_churn > 0 && now >= next_churn_ms) {
            do_churn();
            next_churn_ms = now + (uint64_t)opt_churn * 1000;
        }

        if (now >= next_stats_ms) {
            print_stats();
            next_stats_ms = now + 10000;
        }
    }

    print_stats();

    /* 优雅退出：先 detach，再给 MME 一点时间处理 */
    if (g_sock) {
        detach_all();
        usleep(300000);

        {
            /* 把手上的响应处理完（Detach Accept / UEContextReleaseCommand） */
            struct pollfd q;
            int rounds;

            for (rounds = 0; rounds < 200; rounds++) {
                uint8_t buf[65536];
                ogs_sockaddr_t from;
                ogs_sctp_info_t sinfo;
                int flags = 0, n;

                q.fd = g_sock->fd;
                q.events = POLLIN;
                q.revents = 0;
                if (poll(&q, 1, 10) <= 0 || !(q.revents & POLLIN))
                    continue;

                memset(&from, 0, sizeof(from));
                memset(&sinfo, 0, sizeof(sinfo));
                n = ogs_sctp_recvmsg(g_sock, buf, sizeof(buf), &from,
                        &sinfo, &flags);
                if (n <= 0)
                    continue;
                if (flags & 0x8000)
                    continue;
                {
                    ogs_pkbuf_t *pkbuf = ogs_pkbuf_alloc(NULL, n);
                    ogs_assert(pkbuf);
                    ogs_pkbuf_put_data(pkbuf, buf, n);
                    handle_pdu(pkbuf);
                    ogs_pkbuf_free(pkbuf);
                }
            }
        }
    }

    /* 数据面线程最后停：它负责 close 所有 tun。
     * 放在 detach 之后 —— 这样 detach 期间的承载拆除走的是正常路径。 */
    ltesim_uplane_stop();

    LOGI("done");
    if (g_sock)
        ogs_sock_destroy(g_sock);
    /*
     * 退出码要**重新数一遍**再决定：上面 print_stats() 里的 recount() 只更新
     * 全局变量，而这里若直接读 g_n_failed，会因为 recount 已把它算对而可用。
     * 但为稳妥（将来若 print_stats 被删掉）再数一次，代价 O(N)。
     */
    recount();
    if (g_link_dead) {
        LOGE("退出码 2：SCTP 关联在运行期间断开（本次数据不可用作浸泡结论）");
        return 2;
    }
    return g_n_failed > 0 ? 1 : 0;
}
