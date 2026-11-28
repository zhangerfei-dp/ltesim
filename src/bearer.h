/*
 * bearer.h —— 从 S1AP 的 E-RABToBeSetupItemBearerSUReq 里取出 S1-U 参数
 *
 * 为什么要单独一个模块、而且不带 ASN.1 依赖：
 *   这里要做的事情只有两件 ——
 *     1. 把 transportLayerAddress 解释成 4 字节（IPv4）或 16 字节（IPv6）
 *     2. 把 gTP-TEID 按大端读成 uint32
 *   但如果直接吃 asn1c 的 BIT_STRING_t，这段逻辑就只能在一个链接了
 *   libs1ap 的进程里测。而这恰好是最容易写错、又最容易「看起来对」的
 *   两段代码（见下面关于 bits_unused 的说明）。所以接口收在裸字节上，
 *   单元测试不需要任何 open5gs 的头文件或库。
 *
 * 关于 BIT STRING 的两种形态（**这里踩过**）：
 *   线缆上的 PER 编码是    [unused-bits 计数][地址字节...]
 *   而 asn1c 解码后给你的是 { buf=地址字节, size, bits_unused=计数 }
 *   —— 计数字节**已经被剥掉了**。
 *   设计文档早期写的是「首字节是位数」，那只对线缆成立。谁要是按那句话
 *   从 asn1c 的 buf 里跳过第一个字节，4 字节的 IPv4 会剩 3 字节、
 *   地址直接错位，症状是 GTP-U 全发到一个不存在的对端（下行 100% 丢）。
 *   本模块接受 (buf, size, bits_unused) 三元组，两种来源都能直接对接。
 *
 * 协议：3GPP TS 36.413 §9.2.1.x（E-RABToBeSetupItemBearerSUReq）
 *       transportLayerAddress: BIT STRING
 *       gTP-TEID:              OCTET STRING (SIZE(4))
 */

#ifndef LTESIM_BEARER_H
#define LTESIM_BEARER_H

#include <stddef.h>
#include <stdint.h>

/* 一个地址最多 16 字节；20 字节的 v4v6 组合只在 PAA 里出现，不在 S1-U 端点上 */
typedef struct {
    int     af;         /* AF_INET / AF_INET6；0 表示没有 */
    uint8_t addr[16];   /* 网络字节序 */
} ltesim_ip_t;

/*
 * 解析 transportLayerAddress。
 *
 * @param buf         地址字节（asn1c 的 BIT_STRING_t.buf）
 * @param size        字节数（BIT_STRING_t.size）
 * @param bits_unused 末尾未用位数（BIT_STRING_t.bits_unused）
 * @param out         输出
 * @return 0 成功；-1 无法解释（长度非 4/16，或末尾有未用位）
 *
 * 为什么 bits_unused 必须为 0：地址是整字节的。非 0 说明要么对端实现错了，
 * 要么我们读错了字段 —— 两种情况下继续往下走都只会得到一个错地址。
 */
int ltesim_parse_transport_addr(const uint8_t *buf, size_t size,
                                int bits_unused, ltesim_ip_t *out);

/*
 * 解析 gTP-TEID（OCTET STRING，4 字节，网络序）。
 *
 * @return 0 成功；-1 size != 4
 *
 * 为什么不接受 size > 4 再截断：TEID 长度是协议固定的。多出来的字节
 * 说明我们读的字段不对，截断只会把错误藏起来。
 */
int ltesim_parse_gtp_teid(const uint8_t *buf, size_t size, uint32_t *teid);

/*
 * 把 ltesim_ip_t 转成可打印字符串。
 *
 * @param out  至少 46 字节（INET6_ADDRSTRLEN）
 * @return out；af 为 0 时写 "none"
 */
const char *ltesim_ip_to_str(const ltesim_ip_t *ip, char *out, size_t out_len);

#endif /* LTESIM_BEARER_H */
