/*
 * gtpu.h —— GTP-U v1 编解码（只做 G-PDU / T-PDU，最小实现）
 *
 * 为什么只做 G-PDU：
 *   本模拟器只承载用户面数据，不实现 GTP 的路径管理（Echo）和错误指示。
 *   SGW-U 侧这些消息由真实网元处理，我们既不需要发也不需要收 ——
 *   收了也只会被内核当成无关报文丢掉。
 *
 * 为什么不用 open5gs 的 libgtp：
 *   libgtp 的核心价值是事务（xact）管理和会话状态，而这里只需要
 *   「4 字节 TEID + 载荷」的封装/解封装。引入 libgtp 会带来它自己的
 *   事务超时、序号管理、以及一套我们必须保持一致的日志格式，
 *   收益为零、耦合度很高。
 *   open5gs 的 ASN.1 库值得复用（那是它最不该自己发明的东西），
 *   而 GTP-U 的 8 字节头不在此列。
 *
 * 协议：3GPP TS 29.281
 *   Octet 1 : Version(3) | PT(1) | Spare(1) | E(1) | S(1) | PN(1)
 *             v1 + PT=1 + 其余全 0  =>  0x30
 *   Octet 2 : Message Type   (0xFF = G-PDU)
 *   Octet 3-4 : Length       (网络序；= 载荷长度 + 4，那 4 是 TEID)
 *   Octet 5-8 : TEID         (网络序)
 *   其后      : 载荷（对内层是 IP 包）
 *
 *   带 S/PN/E 位的头不做 —— 收的时候顺手跳过（见 gtpu_header_len），
 *   发的时候永远用最小 8 字节头。
 */

#ifndef LTESIM_GTPU_H
#define LTESIM_GTPU_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GTPU_MSG_G_PDU 0xFF
#define GTPU_HDR_MIN_LEN 8
#define GTPU_PORT 2152

/*
 * 计算一个 GTP-U 包的头长度（含 S/PN/E 扩展）。
 *
 * 为什么要支持「带扩展的头」：真实部署里 SGW-U 可能带序号（S=1）。
 * 我们发的时候不用，但**收**的时候必须正确跳过，否则载荷起点算错，
 * 内层 IP 包会被当成垃圾 —— 症状是下行 ping 全丢而 SGW 侧计数正常。
 *
 * @param buf  包起点
 * @param len  可用字节数
 * @return 头长度；包太短或版本不对返回 -1
 */
int gtpu_header_len(const uint8_t *buf, size_t len);

/*
 * 从包头取出 TEID（网络序转主机序）。
 *
 * 调用前应先用 gtpu_header_len 验证长度。
 */
uint32_t gtpu_get_teid(const uint8_t *buf);

/*
 * 封装一个内层包。
 *
 * @param out       输出缓冲，必须 >= GTPU_HDR_MIN_LEN + payload_len
 * @param out_cap   输出缓冲容量
 * @param teid      对端 TEID（上行时是 SGW-U 给我们的）
 * @param payload   内层 IP 包
 * @param payload_len 内层长度
 * @return 写入的字节数；缓冲不够返回 -1
 *
 * 长度上限：GTP-U 的 Length 字段是 16 位，且要含 4 字节 TEID，
 * 所以载荷上限是 65535 - 4 = 65531。超过返回 -1（不静默截断）。
 */
int gtpu_encap(uint8_t *out, size_t out_cap, uint32_t teid,
               const uint8_t *payload, size_t payload_len);

#endif /* LTESIM_GTPU_H */
