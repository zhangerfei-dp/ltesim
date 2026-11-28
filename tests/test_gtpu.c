/*
 * test_gtpu.c —— GTP-U 编解码的单元测试
 *
 * 为什么值得为 8 字节的头写测试：
 *   TEID 或长度字段错一个字节，SGW-U 会**静默丢弃**（它按 TEID 查不到隧道
 *   就丢，不回错误）。症状是「下行 ping 全丢，但 SGW 侧计数器正常」——
 *   我们在这个项目上已经被同类的静默失败坑过多次
 *   （framed route 的指标恒 0、ims_load 的 .prom 一个字节都没写），
 *   所以凡是能本地逐字节核对的，就本地核对。
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "gtpu.h"

static int g_fail = 0;

#define CHECK(cond, msg) do {                                        \
    if (!(cond)) {                                                   \
        printf("  \033[31mFAIL\033[0m %s\n", msg);                   \
        g_fail++;                                                    \
    } else {                                                         \
        printf("  \033[32m ok \033[0m %s\n", msg);                   \
    }                                                                \
} while (0)

static void test_encap_bytes(void)
{
    uint8_t out[64];
    const uint8_t payload[] = { 0x45, 0x00, 0x00, 0x14 };   /* IPv4 头前缀 */
    int n;

    n = gtpu_encap(out, sizeof(out), 0xDEADBEEF, payload, sizeof(payload));

    printf("encap：逐字节核对\n");
    CHECK(n == 12, "返回长度 = 8 头 + 4 载荷");
    CHECK(out[0] == 0x30, "octet1 = 0x30（v1 + PT=1 + E/S/PN 全 0）");
    CHECK(out[1] == 0xFF, "octet2 = 0xFF（G-PDU）");
    CHECK(out[2] == 0x00 && out[3] == 0x08, "octet3-4 = 8（载荷 4 + TEID 4）");
    CHECK(out[4] == 0xDE && out[5] == 0xAD &&
          out[6] == 0xBE && out[7] == 0xEF, "octet5-8 = TEID 大端");
    CHECK(memcmp(out + 8, payload, sizeof(payload)) == 0, "载荷原样");
}

static void test_teid_roundtrip(void)
{
    uint8_t out[32];
    const uint8_t p = 0x00;
    uint32_t teids[] = { 0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF };
    size_t i;

    printf("TEID 往返\n");
    for (i = 0; i < sizeof(teids) / sizeof(teids[0]); i++) {
        char msg[80];
        gtpu_encap(out, sizeof(out), teids[i], &p, 1);
        snprintf(msg, sizeof(msg), "TEID 0x%08X 往返一致", teids[i]);
        CHECK(gtpu_get_teid(out) == teids[i], msg);
    }
}

static void test_header_len_min(void)
{
    uint8_t buf[16] = { 0x30, 0xFF, 0x00, 0x08, 0, 0, 0, 1 };

    printf("头长度：最小头\n");
    CHECK(gtpu_header_len(buf, 8) == 8, "无 S/PN/E 时为 8");
    CHECK(gtpu_header_len(buf, 7) == -1, "不足 8 字节时拒绝");
}

static void test_header_len_optional(void)
{
    /*
     * S=1：octet1 = 0x32（v1 + PT=1 + S=1）。
     * 可选 4 字节在 8 之后，所以头是 12。
     */
    uint8_t buf_s[16] = { 0x32, 0xFF, 0x00, 0x08, 0, 0, 0, 1,
                          0x00, 0x01, 0x00, 0x00 };
    /*
     * E=1：octet1 = 0x34。最后一个可选字节是 Next Ext Type。
     * 给一个长度为 1 单位（4 字节）的扩展头，其 type 字节的末位为 0
     * ⇒ 扩展链结束。头 = 12 + 4 = 16。
     */
    uint8_t buf_e[24] = { 0x34, 0xFF, 0x00, 0x08, 0, 0, 0, 1,
                          0x00, 0x01, 0x00, 0x01,   /* seq, npdu, ext_type=1 */
                          0x01, 0x00, 0x00, 0x00 }; /* 扩展头：len=1 单位，末字节 0 */

    printf("头长度：带可选字段\n");
    CHECK(gtpu_header_len(buf_s, 16) == 12, "S=1 时 +4（序号/N-PDU）");
    CHECK(gtpu_header_len(buf_e, 24) == 16, "E=1 时再 +4（一个扩展头段）");
}

static void test_reject_non_gtpu(void)
{
    uint8_t v2[16]  = { 0x40, 0xFF, 0, 8, 0, 0, 0, 1 };  /* version=2 */
    uint8_t no_pt[16] = { 0x20, 0xFF, 0, 8, 0, 0, 0, 1 };/* PT=0（是 GTP' 不是 GTP-U）*/

    printf("拒绝非 GTP-U\n");
    CHECK(gtpu_header_len(v2, 8) == -1, "version=2 被拒");
    CHECK(gtpu_header_len(no_pt, 8) == -1, "PT=0 被拒");
}

static void test_bounds(void)
{
    static uint8_t big[70000];
    static uint8_t out[70000];
    uint8_t small[16];

    printf("边界\n");
    /* 65531 是长度字段能表达的上限（65535 - 4 字节 TEID） */
    CHECK(gtpu_encap(out, sizeof(out), 1, big, 65531) == 65531 + 8,
          "载荷 65531（上限）可封装");
    CHECK(gtpu_encap(out, sizeof(out), 1, big, 65532) == -1,
          "载荷 65532（超上限）被拒，不静默截断");
    CHECK(gtpu_encap(small, sizeof(small), 1, big, 100) == -1,
          "输出缓冲不够时被拒");
}

int main(void)
{
    printf("=== GTP-U 单元测试 ===\n");
    test_encap_bytes();
    test_teid_roundtrip();
    test_header_len_min();
    test_header_len_optional();
    test_reject_non_gtpu();
    test_bounds();

    printf("\n%s（%d 项失败）\n", g_fail ? "\033[31mFAILED\033[0m" : "\033[32mPASS\033[0m", g_fail);
    return g_fail ? 1 : 0;
}
