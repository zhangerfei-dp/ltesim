/*
 * bearer.c —— 见 bearer.h 的接口说明
 */

#include "bearer.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

int ltesim_parse_transport_addr(const uint8_t *buf, size_t size,
                                int bits_unused, ltesim_ip_t *out)
{
    if (!buf || !out) {
        errno = EINVAL;
        return -1;
    }
    if (bits_unused < 0 || bits_unused > 7) {
        errno = EINVAL;
        return -1;
    }
    if (bits_unused != 0) {
        /* 地址是整字节的；有条数未用位说明字段读错了 */
        errno = EPROTO;
        return -1;
    }

    memset(out, 0, sizeof(*out));

    if (size == 4) {
        out->af = AF_INET;
        memcpy(out->addr, buf, 4);
        return 0;
    }
    if (size == 16) {
        out->af = AF_INET6;
        memcpy(out->addr, buf, 16);
        return 0;
    }

    errno = EPROTO;
    return -1;
}

int ltesim_parse_gtp_teid(const uint8_t *buf, size_t size, uint32_t *teid)
{
    if (!buf || !teid) {
        errno = EINVAL;
        return -1;
    }
    if (size != 4) {
        errno = EPROTO;
        return -1;
    }

    *teid = ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
            ((uint32_t)buf[2] << 8)  |  (uint32_t)buf[3];
    return 0;
}

const char *ltesim_ip_to_str(const ltesim_ip_t *ip, char *out, size_t out_len)
{
    if (!out || out_len == 0)
        return "";

    if (!ip || ip->af == 0) {
        snprintf(out, out_len, "none");
        return out;
    }
    if (!inet_ntop(ip->af, ip->addr, out, (socklen_t)out_len))
        snprintf(out, out_len, "?");
    return out;
}
