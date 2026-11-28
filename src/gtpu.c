/*
 * gtpu.c —— GTP-U v1 编解码实现
 *
 * 见 gtpu.h 的头部注释（为什么手写而不是用 libgtp）。
 */

#include "gtpu.h"

#include <string.h>

/*
 * 头长度。TS 29.281 §5.1：
 *
 *   固定部分 8 字节。
 *   S=1 时多 4 字节（Sequence Number 2 + N-PDU 2）——
 *   注意 S、PN、E 三者共用同一段可选字段的**起始位置**，
 *   只要有一个为 1，那 4 字节就在。
 *   E=1 时最后一个字节是 Next Extension Header Type，其后跟着
 *   变长的扩展头链，每段长度 = 该段第一字节中的单位数 × 4。
 */
int gtpu_header_len(const uint8_t *buf, size_t len)
{
    size_t hdr;
    uint8_t flags;
    bool has_optional;
    uint8_t ext_type;

    if (!buf || len < GTPU_HDR_MIN_LEN)
        return -1;

    flags = buf[0];

    /* Version 必须是 1，PT 必须是 1（GTP），否则不是 GTP-U */
    if (((flags >> 5) & 0x07) != 1 || ((flags >> 4) & 0x01) != 1)
        return -1;

    has_optional = (flags & 0x07) != 0;   /* E | S | PN 任一位 */
    hdr = GTPU_HDR_MIN_LEN;

    if (has_optional) {
        if (len < hdr + 4)
            return -1;
        hdr += 4;
        ext_type = buf[hdr - 1];

        /* 扩展头链：0 表示没有更多 */
        while (ext_type != 0) {
            size_t ext_len;
            if (len < hdr + 1)
                return -1;
            /* 扩展头第一字节低 6 位 = 本段长度，单位是 4 字节 */
            ext_len = (size_t)(buf[hdr] & 0x3F) * 4;
            if (ext_len == 0 || len < hdr + ext_len)
                return -1;
            ext_type = buf[hdr + ext_len - 1];
            hdr += ext_len;
        }
    }

    return (int)hdr;
}

uint32_t gtpu_get_teid(const uint8_t *buf)
{
    if (!buf)
        return 0;
    return ((uint32_t)buf[4] << 24) | ((uint32_t)buf[5] << 16) |
           ((uint32_t)buf[6] << 8) | (uint32_t)buf[7];
}

int gtpu_encap(uint8_t *out, size_t out_cap, uint32_t teid,
               const uint8_t *payload, size_t payload_len)
{
    uint16_t gtp_len;

    if (!out || !payload)
        return -1;

    /* Length = 载荷 + 4（TEID 计入）；16 位字段，故载荷上限 65531 */
    if (payload_len > 65535u - 4u)
        return -1;

    if (out_cap < GTPU_HDR_MIN_LEN + payload_len)
        return -1;

    gtp_len = (uint16_t)(payload_len + 4u);

    out[0] = 0x30;                            /* v1, PT=1, E/S/PN 全 0 */
    out[1] = GTPU_MSG_G_PDU;
    out[2] = (uint8_t)(gtp_len >> 8);
    out[3] = (uint8_t)(gtp_len & 0xFF);
    out[4] = (uint8_t)((teid >> 24) & 0xFF);
    out[5] = (uint8_t)((teid >> 16) & 0xFF);
    out[6] = (uint8_t)((teid >> 8) & 0xFF);
    out[7] = (uint8_t)(teid & 0xFF);

    memcpy(out + GTPU_HDR_MIN_LEN, payload, payload_len);

    return (int)(GTPU_HDR_MIN_LEN + payload_len);
}
