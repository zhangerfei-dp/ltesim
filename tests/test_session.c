/*
 * test_session.c —— 承载表的单元测试
 *
 * 重点不是「存进去能取出来」，而是三条在线上会静默出错的规则：
 *   1. TEID 永不复用（DESIGN §4）—— 复用会把陈旧下行包送进别人的 tun
 *   2. TEID 0 永远不是合法值
 *   3. 删除后必须查不到（否则迟到的下行包会写进已关闭的 fd 号）
 */

#include <errno.h>
#include <stdio.h>
#include <sys/socket.h>
#include <string.h>

#include "session.h"

static int g_fail = 0;

#define CHECK(cond, msg) do {                                        \
    if (!(cond)) {                                                   \
        printf("  \033[31mFAIL\033[0m %s\n", msg);                   \
        g_fail++;                                                    \
    } else {                                                         \
        printf("  \033[32m ok \033[0m %s\n", msg);                   \
    }                                                                \
} while (0)

static ltesim_bearer_t make(uint32_t teid, int fd)
{
    ltesim_bearer_t b;

    memset(&b, 0, sizeof(b));
    b.teid = teid;
    b.peer_teid = teid ^ 0xA5A5A5A5u;
    b.peer.af = AF_INET;
    b.peer.addr[0] = 10;
    b.peer.addr[3] = (uint8_t)(teid & 0xFF);
    b.peer_port = 2152;
    b.tun_fd = fd;
    b.erab_id = 5;
    b.ue_idx = -1;
    return b;
}

static void test_teid_alloc(void)
{
    uint32_t a, b, c;

    ltesim_session_init();

    printf("TEID 分配\n");
    a = ltesim_teid_alloc();
    b = ltesim_teid_alloc();
    c = ltesim_teid_alloc();
    CHECK(a != 0 && b != 0 && c != 0, "从不返回 0");
    CHECK(a != b && b != c && a != c, "连续调用互不相同");
    CHECK(b > a && c > b, "单调递增（便于日志里对时间顺序）");
}

static void test_add_get_del(void)
{
    ltesim_bearer_t b, out;
    const ltesim_bearer_t *p;

    ltesim_session_init();

    printf("增删查\n");
    b = make(1001, 7);
    CHECK(ltesim_session_add(&b) == 0, "add 成功");
    CHECK(ltesim_session_count() == 1, "count = 1");

    p = ltesim_session_get(1001);
    CHECK(p != NULL, "get 命中");
    CHECK(p && p->tun_fd == 7, "tun_fd 原样");
    CHECK(p && p->peer_teid == (1001u ^ 0xA5A5A5A5u), "peer_teid 原样");

    CHECK(ltesim_session_add(&b) == -1 && errno == EEXIST,
          "重复 TEID 被拒（EEXIST）");

    memset(&out, 0, sizeof(out));
    CHECK(ltesim_session_del(1001, &out) == 0, "del 成功");
    CHECK(out.tun_fd == 7, "del 交还 tun_fd");
    CHECK(ltesim_session_get(1001) == NULL, "删除后查不到");
    CHECK(ltesim_session_count() == 0, "count 归零");
    CHECK(ltesim_session_del(1001, &out) == -1 && errno == ENOENT,
          "重复 del 返回 ENOENT");
}

static void test_stale_teid(void)
{
    ltesim_bearer_t b1, b2;

    ltesim_session_init();

    printf("TEID 不复用\n");
    b1 = make(2001, 3);
    ltesim_session_add(&b1);
    ltesim_session_del(2001, NULL);

    /* 即便「刚好」又用同一个数字建了承载，模拟器也不该自己产生这个数字；
     * 这里验证的是：表不会把旧表项的残留当成新的。 */
    b2 = make(2002, 4);
    CHECK(ltesim_session_add(&b2) == 0, "新 TEID 可加入");
    CHECK(ltesim_session_get(2001) == NULL, "旧 TEID 仍然查不到");
    CHECK(ltesim_session_get(2002) != NULL, "新 TEID 查得到");
}

static void test_scale(void)
{
    enum { N = 5000 };
    ltesim_bearer_t b;
    int i, ok = 1;

    ltesim_session_init();

    printf("规模：%d 条\n", N);
    for (i = 1; i <= N; i++) {
        b = make((uint32_t)(0x10000000u + (uint32_t)i), i);
        if (ltesim_session_add(&b) != 0) {
            ok = 0;
            break;
        }
    }
    CHECK(ok, "全部插入");
    CHECK(ltesim_session_count() == N, "count 正确");

    ok = 1;
    for (i = 1; i <= N; i++) {
        const ltesim_bearer_t *p =
            ltesim_session_get(0x10000000u + (uint32_t)i);
        if (!p || p->tun_fd != i) {
            ok = 0;
            break;
        }
    }
    CHECK(ok, "全部按 TEID 取回且数据正确");

    for (i = 1; i <= N; i++)
        ltesim_session_del(0x10000000u + (uint32_t)i, NULL);
    CHECK(ltesim_session_count() == 0, "全部删除后 count = 0");
}

static void test_fd_shared(void)
{
    ltesim_bearer_t b;
    int fd = -1;

    ltesim_session_init();

    printf("共享 tun_fd：只有最后一条才交还 fd\n");

    /* 同一 UE 的两条承载（默认 + 专用）共用一个 tun */
    b = make(5001, 11);
    ltesim_session_add(&b);
    b = make(5002, 11);
    ltesim_session_add(&b);

    CHECK(ltesim_session_fd_refs(11) == 2, "计入 2 条");

    CHECK(ltesim_session_del_ref(5001, &fd) == 0 && fd == -1,
          "删第一条：不交还 fd（还有人在用）");
    CHECK(ltesim_session_fd_refs(11) == 1, "剩 1 条");

    CHECK(ltesim_session_del_ref(5002, &fd) == 0 && fd == 11,
          "删最后一条：交还 fd = 11");
    CHECK(ltesim_session_fd_refs(11) == 0, "没有引用");

    /* 这个分支是 2026-11-28 的缺陷本体：
     * 每条承载都 close 一次 ⇒ 第二次关掉的是别人的 fd */
    {
        ltesim_bearer_t a, c;

        ltesim_session_init();
        a = make(6001, 21);
        ltesim_session_add(&a);
        ltesim_session_del_ref(6001, &fd);
        CHECK(fd == 21, "独立 fd 正常交还");

        c = make(6002, 21);
        ltesim_session_add(&c);
        ltesim_session_del_ref(6002, &fd);
        CHECK(fd == 21, "fd 号被复用时仍然正确交还");
    }
}

static void test_primary_teid(void)
{
    ltesim_bearer_t b;

    ltesim_session_init();

    printf("主承载（共享 tun 的上行 TEID）\n");

    /* IMS 场景：默认承载 E-RAB 5 + 语音承载 E-RAB 6，共用一个 tun */
    b = make(7001, 31); b.erab_id = 5;
    ltesim_session_add(&b);
    b = make(7002, 31); b.erab_id = 6;
    ltesim_session_add(&b);

    CHECK(ltesim_session_primary_teid(31) == 7001,
          "取 erab_id 最小的那条（E-RAB 5）");

    /* 建立顺序反过来 —— 结果必须一样（确定性） */
    ltesim_session_init();
    b = make(7003, 32); b.erab_id = 6;
    ltesim_session_add(&b);
    b = make(7004, 32); b.erab_id = 5;
    ltesim_session_add(&b);
    CHECK(ltesim_session_primary_teid(32) == 7004,
          "先注册 E-RAB 6 也不影响：仍取 E-RAB 5");

    CHECK(ltesim_session_primary_teid(99) == 0, "没有承载的 fd 返回 0");

    /* 删掉主承载后，主承载要自动变成剩下那条 */
    ltesim_session_del(7004, NULL);
    CHECK(ltesim_session_primary_teid(32) == 7003, "主承载删除后回落到 E-RAB 6");
}

static int g_visit;
static int g_visit_sum;

static void visit_cb(const ltesim_bearer_t *b, void *arg)
{
    (void)arg;
    g_visit++;
    g_visit_sum += b->tun_fd;
}

static void test_foreach(void)
{
    ltesim_bearer_t b;
    int i;

    ltesim_session_init();
    g_visit = g_visit_sum = 0;

    for (i = 1; i <= 10; i++) {
        b = make((uint32_t)(3000 + i), i);
        ltesim_session_add(&b);
    }

    printf("遍历\n");
    ltesim_session_foreach(visit_cb, NULL);
    CHECK(g_visit == 10, "访问到 10 条");
    CHECK(g_visit_sum == 55, "fd 合计 55（1..10）");
}

int main(void)
{
    printf("=== 承载表单元测试 ===\n");
    test_teid_alloc();
    test_add_get_del();
    test_stale_teid();
    test_scale();
    test_foreach();
    test_fd_shared();
    test_primary_teid();
    ltesim_session_fini();

    if (g_fail) {
        printf("\n\033[31mFAIL\033[0m（%d 项失败）\n", g_fail);
        return 1;
    }
    printf("\n\033[32mPASS\033[0m（0 项失败）\n");
    return 0;
}
