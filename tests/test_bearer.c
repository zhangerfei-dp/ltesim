/*
 * test_bearer.c —— S1-U 参数解析的单元测试
 *
 * 为什么值得测：这两段代码在「头两个字节」上出错时，错误地址会拿去
 * 发 GTP-U，SGW-U 按 TEID 查不到隧道就**静默丢弃**（TS 29.281 没有
 * 让接收方回错的义务）。线上表现为「上行包发了，对端一个没收到」，
 * 而日志全绿。所以这里逐字节核。
 *
 * 特别测 bits_unused：线缆上的 BIT STRING 有一个「未用位数」字节，
 * asn1c 解码后把它单独放在 bits_unused 里。早期设计文档写成「首字节
 * 是位数（0x20）」，按那句话去读 asn1c 的 buf 会让地址整体错位 1 字节。
 */

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "bearer.h"

static int g_fail = 0;

#define CHECK(cond, msg) do {                                        \
    if (!(cond)) {                                                   \
        printf("  \033[31mFAIL\033[0m %s\n", msg);                   \
        g_fail++;                                                    \
    } else {                                                         \
        printf("  \033[32m ok \033[0m %s\n", msg);                   \
    }                                                                \
} while (0)

static void test_transport_v4(void)
{
    const uint8_t buf[4] = { 10, 20, 0, 5 };
    ltesim_ip_t ip;
    char s[64];

    printf("transportLayerAddress：IPv4\n");
    CHECK(ltesim_parse_transport_addr(buf, 4, 0, &ip) == 0, "4 字节被接受");
    CHECK(ip.af == AF_INET, "af = AF_INET");
    CHECK(memcmp(ip.addr, buf, 4) == 0, "4 字节原样（不跳过任何字节）");
    CHECK(strcmp(ltesim_ip_to_str(&ip, s, sizeof(s)), "10.20.0.5") == 0,
          "转字符串 = 10.20.0.5");
}

static void test_transport_v6(void)
{
    uint8_t buf[16];
    ltesim_ip_t ip;
    char s[64];

    memset(buf, 0, sizeof(buf));
    buf[0] = 0xfd; buf[15] = 0x01;

    printf("transportLayerAddress：IPv6\n");
    CHECK(ltesim_parse_transport_addr(buf, 16, 0, &ip) == 0, "16 字节被接受");
    CHECK(ip.af == AF_INET6, "af = AF_INET6");
    CHECK(memcmp(ip.addr, buf, 16) == 0, "16 字节原样");
    CHECK(strcmp(ltesim_ip_to_str(&ip, s, sizeof(s)), "fd00::1") == 0,
          "转字符串 = fd00::1");
}

static void test_transport_reject(void)
{
    const uint8_t buf[32] = { 0 };
    ltesim_ip_t ip;

    printf("transportLayerAddress：拒绝非法输入\n");
    CHECK(ltesim_parse_transport_addr(buf, 4, 1, &ip) != 0,
          "bits_unused=1 被拒（地址必须整字节）");
    CHECK(ltesim_parse_transport_addr(buf, 3, 0, &ip) != 0, "3 字节被拒");
    CHECK(ltesim_parse_transport_addr(buf, 5, 0, &ip) != 0, "5 字节被拒");
    CHECK(ltesim_parse_transport_addr(buf, 20, 0, &ip) != 0,
          "20 字节（v4v6 组合）被拒 —— S1-U 端点只有一种地址");
    CHECK(ltesim_parse_transport_addr(NULL, 4, 0, &ip) != 0, "NULL buf 被拒");
    CHECK(ltesim_parse_transport_addr(buf, 4, 0, NULL) != 0, "NULL out 被拒");
}

static void test_teid(void)
{
    const uint8_t be[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    const uint8_t one[4] = { 0x00, 0x00, 0x00, 0x01 };
    uint32_t v;

    printf("gTP-TEID：网络序\n");
    CHECK(ltesim_parse_gtp_teid(be, 4, &v) == 0 && v == 0xDEADBEEF,
          "DE AD BE EF -> 0xDEADBEEF");
    CHECK(ltesim_parse_gtp_teid(one, 4, &v) == 0 && v == 1, "00 00 00 01 -> 1");
    CHECK(ltesim_parse_gtp_teid(be, 3, &v) != 0, "3 字节被拒");
    CHECK(ltesim_parse_gtp_teid(be, 5, &v) != 0, "5 字节被拒（不截断）");
    CHECK(ltesim_parse_gtp_teid(NULL, 4, &v) != 0, "NULL buf 被拒");
}

static void test_none(void)
{
    ltesim_ip_t ip;
    char s[16];

    memset(&ip, 0, sizeof(ip));
    printf("空地址\n");
    CHECK(strcmp(ltesim_ip_to_str(&ip, s, sizeof(s)), "none") == 0,
          "af=0 打印 none");
}

int main(void)
{
    printf("=== S1-U 参数解析单元测试 ===\n");
    test_transport_v4();
    test_transport_v6();
    test_transport_reject();
    test_teid();
    test_none();

    if (g_fail) {
        printf("\n\033[31mFAIL\033[0m（%d 项失败）\n", g_fail);
        return 1;
    }
    printf("\n\033[32mPASS\033[0m（0 项失败）\n");
    return 0;
}
