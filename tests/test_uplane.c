/*
 * test_uplane.c —— 用户面数据通路的**集成**测试（需要 /dev/net/tun）
 *
 * 这里不「往 tun 写再读回来」—— 那是错的：tun 的 write() 是把包**注入
 * 内核协议栈**，同一个设备不会把它再交回读端。第一版就是这么写的，
 * 结果测到的其实是内核自己的应答包，而断言看不出区别。真实路径是：
 *
 *   上行：UDP socket(10.66.0.2) → 策略路由 → tun → uplane → GTP-U → 假 SGW-U
 *   下行：假 SGW-U → GTP-U → uplane → 写 tun → 内核 → UDP socket(10.66.0.2)
 *
 * 上行这一段用的是**真实 UE 的形态**：tun 配 /32 地址 + 一条按源地址匹配的
 * 策略路由（tun_route_add_ue）。这不是可选项 —— 只建 tun 不装路由，内核
 * 按**目的**选路会把包从物理网卡发走，一个包都到不了 tun。
 * （2026-11-28 实测：不装路由时 ping 100% 丢，而 eUPF 侧计数一动不动；
 *   装上之后 8/8 通。工具若不自带这一步，使用者只会以为核心网坏了。）
 *
 * 退出码：0 通过；1 失败；77 跳过（没有 /dev/net/tun 或没有权限）。
 */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "gtpu.h"
#include "session.h"
#include "tun.h"
#include "uplane.h"

static int g_fail = 0;

#define CHECK(cond, msg) do {                                        \
    if (!(cond)) {                                                   \
        printf("  \033[31mFAIL\033[0m %s\n", msg);                   \
        g_fail++;                                                    \
    } else {                                                         \
        printf("  \033[32m ok \033[0m %s\n", msg);                   \
    }                                                                \
} while (0)

#define UPLANE_PORT    2153
#define FAKE_SGW_PORT  2154
#define UE_PORT        9998
#define DN_PORT        9997

static int wait_readable(int fd, int timeout_ms)
{
    struct pollfd p;

    p.fd = fd;
    p.events = POLLIN;
    p.revents = 0;
    return poll(&p, 1, timeout_ms);
}

static uint16_t ip_checksum(const uint8_t *hdr, size_t len)
{
    uint32_t sum = 0;
    size_t i;

    for (i = 0; i + 1 < len; i += 2)
        sum += ((uint32_t)hdr[i] << 8) | hdr[i + 1];
    if (len & 1)
        sum += (uint32_t)hdr[len - 1] << 8;
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)~sum;
}

/* 构造 IPv4 + UDP 包（UDP 校验和置 0，IPv4 允许） */
static int build_udp_packet(uint8_t *out, const char *src, const char *dst,
                            uint16_t sport, uint16_t dport,
                            const char *payload)
{
    size_t plen = strlen(payload);
    size_t ulen = 8 + plen;
    size_t total = 20 + ulen;
    struct in_addr a;

    memset(out, 0, total);
    out[0] = 0x45;
    out[2] = (uint8_t)(total >> 8);
    out[3] = (uint8_t)(total & 0xFF);
    out[8] = 64;
    out[9] = 17;
    inet_pton(AF_INET, src, &a);
    memcpy(out + 12, &a, 4);
    inet_pton(AF_INET, dst, &a);
    memcpy(out + 16, &a, 4);

    out[20] = (uint8_t)(sport >> 8); out[21] = (uint8_t)(sport & 0xFF);
    out[22] = (uint8_t)(dport >> 8); out[23] = (uint8_t)(dport & 0xFF);
    out[24] = (uint8_t)(ulen >> 8);  out[25] = (uint8_t)(ulen & 0xFF);
    memcpy(out + 28, payload, plen);

    {
        uint16_t c = ip_checksum(out, 20);
        out[10] = (uint8_t)(c >> 8);
        out[11] = (uint8_t)(c & 0xFF);
    }
    return (int)total;
}

int main(void)
{
    char name_a[16], name_b[16];
    int tun_a, tun_b;
    int fake_sgw, app_sock;
    ltesim_bearer_t b;
    struct sockaddr_in fake_addr, up_addr;
    uint8_t rbuf[2048];
    int n;

    printf("=== 用户面数据通路集成测试 ===\n");

    /* ── 环境 ─────────────────────────────────────────────────────── */
    tun_a = tun_create("ltesim-t12", name_a);
    if (tun_a < 0) {
        if (errno == ENOENT || errno == EPERM || errno == EACCES) {
            printf("SKIP：没有 /dev/net/tun 或权限不足（%s）—— "
                   "用 --privileged 运行\n", strerror(errno));
            return 77;
        }
        printf("FAIL：创建 tun 失败：%s\n", strerror(errno));
        return 1;
    }
    tun_b = tun_create("ltesim-t13", name_b);
    CHECK(tun_b >= 0, "创建两个 tun");
    if (tun_b < 0)
        return 1;

    /* /32 + 策略路由 —— 与 ue.c 里对真实 UE 的做法一致 */
    {
        uint32_t ue_addr = inet_addr("10.66.0.2");

        CHECK(tun_set_ipv4(name_a, ue_addr, 32) == 0,
              "UE 侧 tun 配 10.66.0.2/32（真实 UE 的形态）");

    }
    CHECK(tun_disable_ipv6(name_a) == 0 || errno == ENOENT,
          "关闭 tun 上的 IPv6（否则 UP 时内核会发 RS/MLD）");
    CHECK(tun_set_mtu(name_a, 1400) == 0, "MTU 1400");
    CHECK(tun_up(name_a) == 0 && tun_up(name_b) == 0, "两个 tun 置 UP");
    /* 路由必须在 UP 之后装（DOWN 时内核回 ENETDOWN） */
    {
        int rv = tun_route_add_ue(inet_addr("10.66.0.2"), name_a, 10001, 10001);
        if (rv != 0)
            printf("  [dbg] 装路由失败: errno=%d (%s)\n", errno, strerror(errno));
        CHECK(rv == 0,
              "装策略路由：from 10.66.0.2 → table 10001 default dev tun");
    }

    /* ── 假 SGW-U ─────────────────────────────────────────────────── */
    fake_sgw = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fake_sgw >= 0, "创建假 SGW-U socket");
    memset(&fake_addr, 0, sizeof(fake_addr));
    fake_addr.sin_family = AF_INET;
    fake_addr.sin_port = htons(FAKE_SGW_PORT);
    fake_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(fake_sgw, (struct sockaddr *)&fake_addr, sizeof(fake_addr)) == 0,
          "假 SGW-U 绑定 127.0.0.1:2154");

    /* ── 「UE 里的应用」 ──────────────────────────────────────────── */
    app_sock = socket(AF_INET, SOCK_DGRAM, 0);
    {
        struct sockaddr_in a;

        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_port = htons(UE_PORT);
        inet_pton(AF_INET, "10.66.0.2", &a.sin_addr);
        CHECK(bind(app_sock, (struct sockaddr *)&a, sizeof(a)) == 0,
              "应用 socket 绑定 10.66.0.2:9998");
    }

    /* ── 数据面 ───────────────────────────────────────────────────── */
    CHECK(ltesim_uplane_start(NULL, UPLANE_PORT) == 0, "启动 uplane（UDP 2153）");
    if (g_fail)
        return 1;

    memset(&b, 0, sizeof(b));
    b.teid = 0x00001111;
    b.peer_teid = 0x00002222;
    b.peer.af = AF_INET;
    {
        struct in_addr lo;
        lo.s_addr = htonl(INADDR_LOOPBACK);
        memcpy(b.peer.addr, &lo, 4);
    }
    b.peer_port = FAKE_SGW_PORT;
    b.tun_fd = tun_a;
    b.erab_id = 5;
    b.ue_idx = 1;
    snprintf(b.tun_name, sizeof(b.tun_name), "%s", name_a);
    CHECK(ltesim_uplane_add_bearer(&b) == 0, "注册承载");
    usleep(100 * 1000);

    /* ── 上行 ─────────────────────────────────────────────────────── */
    printf("上行：应用 -> 内核 -> tun -> GTP-U -> SGW-U\n");
    {
        struct sockaddr_in dst;

        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons(DN_PORT);
        inet_pton(AF_INET, "10.66.0.99", &dst.sin_addr);
        CHECK(sendto(app_sock, "UPLINK-PAYLOAD", 14, 0,
                     (struct sockaddr *)&dst, sizeof(dst)) > 0,
              "应用从 10.66.0.2 发向 10.66.0.99");
    }

    n = wait_readable(fake_sgw, 1000);
    CHECK(n > 0, "假 SGW-U 在 1s 内收到 GTP-U");
    if (n > 0) {
        struct sockaddr_storage from;
        socklen_t from_len = sizeof(from);
        ssize_t got = recvfrom(fake_sgw, rbuf, sizeof(rbuf), 0,
                               (struct sockaddr *)&from, &from_len);
        int hlen = got > 0 ? gtpu_header_len(rbuf, (size_t)got) : -1;

        /* 关掉 IPv6 之后理论上只有我们的包；仍然容忍内层非 IPv4
         * （例如内核产生的 ICMP），最多再取 3 个。 */
        while (hlen > 0 && got > hlen && rbuf[hlen] != 0x45) {
            static int skips;
            if (++skips > 3)
                break;
            got = recvfrom(fake_sgw, rbuf, sizeof(rbuf), 0,
                           (struct sockaddr *)&from, &from_len);
            hlen = got > 0 ? gtpu_header_len(rbuf, (size_t)got) : -1;
        }
        size_t inner_len = (got > 0 && hlen > 0)
                           ? (size_t)got - (size_t)hlen : 0;

        CHECK(hlen == GTPU_HDR_MIN_LEN, "GTP-U 头 8 字节");
        CHECK(rbuf[0] == 0x30, "octet1 = 0x30");
        CHECK(rbuf[1] == GTPU_MSG_G_PDU, "octet2 = G-PDU");
        CHECK(got > 0 && gtpu_get_teid(rbuf) == b.peer_teid,
              "TEID = SGW-U 的 0x2222");
        CHECK(inner_len >= 28, "内层至少是 IPv4 + UDP 头");
        if (inner_len >= 28) {
            struct in_addr a;

            CHECK(rbuf[hlen] == 0x45, "内层是 IPv4");
            inet_pton(AF_INET, "10.66.0.2", &a);
            CHECK(memcmp(rbuf + hlen + 12, &a, 4) == 0,
                  "内层源地址 = 10.66.0.2（UE 的地址）");
            inet_pton(AF_INET, "10.66.0.99", &a);
            CHECK(memcmp(rbuf + hlen + 16, &a, 4) == 0,
                  "内层目的地址 = 10.66.0.99");
            CHECK(memcmp(rbuf + hlen + 28, "UPLINK-PAYLOAD", 14) == 0,
                  "内层 UDP 载荷逐字节一致");
        }
    }

    /* ── 下行 ─────────────────────────────────────────────────────── */
    printf("下行：SGW-U -> GTP-U -> tun -> 内核 -> 应用\n");
    {
        uint8_t dl[256];
        uint8_t inner[128];
        int inner_len = build_udp_packet(inner, "10.66.0.99", "10.66.0.2",
                                         DN_PORT, UE_PORT, "DOWNLINK-PAYLOAD");
        int olen = gtpu_encap(dl, sizeof(dl), b.teid, inner, (size_t)inner_len);

        memset(&up_addr, 0, sizeof(up_addr));
        up_addr.sin_family = AF_INET;
        up_addr.sin_port = htons(UPLANE_PORT);
        up_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        CHECK(olen > 0, "封装下行包");
        CHECK(sendto(fake_sgw, dl, (size_t)olen, 0,
                     (struct sockaddr *)&up_addr, sizeof(up_addr)) > 0,
              "下行 GTP-U 发到 uplane:2153");
    }

    n = wait_readable(app_sock, 1000);
    CHECK(n > 0, "应用 socket 在 1s 内收到下行 UDP");
    if (n > 0) {
        char app_buf[64];
        ssize_t got = recv(app_sock, app_buf, sizeof(app_buf), 0);

        CHECK(got == 16, "收到 16 字节");
        CHECK(got == 16 && memcmp(app_buf, "DOWNLINK-PAYLOAD", 16) == 0,
              "载荷逐字节一致");
    }

    /* ── 未知 TEID：必须丢弃，不能串到 tun ────────────────────────── */
    printf("未知 TEID\n");
    {
        uint8_t dl[256];
        uint8_t inner[128];
        int inner_len = build_udp_packet(inner, "10.66.0.99", "10.66.0.2",
                                         DN_PORT, UE_PORT, "SHOULD-NOT-ARRIVE");
        int olen = gtpu_encap(dl, sizeof(dl), 0xDEAD0000u,
                              inner, (size_t)inner_len);
        ltesim_uplane_stats_t st;

        sendto(fake_sgw, dl, (size_t)olen, 0,
               (struct sockaddr *)&up_addr, sizeof(up_addr));
        usleep(200 * 1000);

        CHECK(wait_readable(app_sock, 100) == 0, "应用没有任何东西");
        ltesim_uplane_get_stats(&st);
        CHECK(st.rx_unknown_teid == 1, "未知 TEID 计数 = 1");
    }

    /* ── 统计 ─────────────────────────────────────────────────────── */
    {
        ltesim_uplane_stats_t st;

        ltesim_uplane_get_stats(&st);
        printf("统计：tx=%llu rx=%llu unknown=%llu\n",
               (unsigned long long)st.tx_pkts,
               (unsigned long long)st.rx_pkts,
               (unsigned long long)st.rx_unknown_teid);
        CHECK(st.tx_pkts >= 1, "上行计数 >= 1");
        CHECK(st.rx_pkts >= 1, "下行计数 >= 1");
        CHECK(st.rx_malformed == 0, "没有畸形包");
    }

    /* ── 删除承载（tun fd 归数据面所有） ──────────────────────────── */
    CHECK(ltesim_uplane_del_bearer(b.teid) == 0, "删除承载");
    usleep(100 * 1000);
    CHECK(ltesim_session_count() == 0, "表已清空");

    ltesim_uplane_stop();
    close(fake_sgw);
    close(app_sock);
    close(tun_b);

    /* 撤策略路由（幂等；tun 已经被 uplane 关掉了，按名字查不到 ifindex
     * 时函数只删 rule，不报错） */
    CHECK(tun_route_del_ue(inet_addr("10.66.0.2"), name_a, 10001, 10001) == 0,
          "撤策略路由");
    CHECK(tun_route_del_ue(inet_addr("10.66.0.2"), name_a, 10001, 10001) == 0,
          "重复撤也成功（幂等）");

    if (g_fail) {
        printf("\n\033[31mFAIL\033[0m（%d 项失败）\n", g_fail);
        return 1;
    }
    printf("\n\033[32mPASS\033[0m（0 项失败）\n");
    return 0;
}
