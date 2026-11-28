/*
 * tun.c —— tun 设备管理实现（纯 ioctl）
 */

#include "tun.h"

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/if_tun.h>
#endif

/*
 * 把接口名拷进 ifreq。
 *
 * 为什么不用 strncpy：IFNAMSIZ 是 16，strncpy 既不保证 NUL，也会被
 * -Wstringop-truncation 拦下。而**静默截断本身是错的** —— 两个名字只差
 * 末字符的 UE 会撞到同一个 tun，症状是「A 的包从 B 的设备发出去」。
 * 这里显式拒绝，errno=ENAMETOOLONG。
 */
static int set_ifr_name(struct ifreq *ifr, const char *name)
{
    size_t n = strlen(name);

    if (n == 0 || n >= IFNAMSIZ) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memset(ifr->ifr_name, 0, IFNAMSIZ);
    memcpy(ifr->ifr_name, name, n);
    return 0;
}

/*
 * 拿一个用于接口配置的 socket（不是 tun 本身）。
 * SIOCSIF* 这类 ioctl 要求一个 AF_INET 的 SOCK_DGRAM。
 */
static int cfg_socket(void)
{
    return socket(AF_INET, SOCK_DGRAM, 0);
}

int tun_create(const char *name, char *actual)
{
    struct ifreq ifr;
    int fd;

    if (!name || !actual) {
        errno = EINVAL;
        return -1;
    }

    fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK);
    if (fd < 0)
        return -1;              /* ENOENT = 容器没挂 /dev/net/tun */

    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    if (set_ifr_name(&ifr, name) < 0)
        return -1;

    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }

    strncpy(actual, ifr.ifr_name, IFNAMSIZ - 1);
    actual[IFNAMSIZ - 1] = '\0';

    return fd;
}

int tun_set_ipv4(const char *name, uint32_t addr_be, int prefix_len)
{
    struct ifreq ifr;
    struct sockaddr_in *sin;
    uint32_t mask_be;
    int s, r = 0;

    if (!name || prefix_len < 0 || prefix_len > 32) {
        errno = EINVAL;
        return -1;
    }

    s = cfg_socket();
    if (s < 0)
        return -1;

    memset(&ifr, 0, sizeof(ifr));
    if (set_ifr_name(&ifr, name) < 0)
        return -1;

    /* 地址 */
    sin = (struct sockaddr_in *)&ifr.ifr_addr;
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = addr_be;
    if (ioctl(s, SIOCSIFADDR, &ifr) < 0) {
        r = -1;
        goto out;
    }

    /* 掩码：前缀长度 -> 网络序掩码。prefix_len=0 也要处理（掩码全 0） */
    mask_be = prefix_len == 0
        ? 0
        : htonl(prefix_len == 32 ? 0xFFFFFFFFu : ~(0xFFFFFFFFu >> prefix_len));

    memset(&ifr, 0, sizeof(ifr));
    if (set_ifr_name(&ifr, name) < 0)
        return -1;
    sin = (struct sockaddr_in *)&ifr.ifr_netmask;
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = mask_be;
    if (ioctl(s, SIOCSIFNETMASK, &ifr) < 0) {
        r = -1;
        goto out;
    }

out:
    {
        int e = errno;
        close(s);
        errno = e;
    }
    return r;
}

int tun_up(const char *name)
{
    struct ifreq ifr;
    int s, r;

    if (!name) {
        errno = EINVAL;
        return -1;
    }

    s = cfg_socket();
    if (s < 0)
        return -1;

    memset(&ifr, 0, sizeof(ifr));
    if (set_ifr_name(&ifr, name) < 0)
        return -1;

    if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0) {
        int e = errno;
        close(s);
        errno = e;
        return -1;
    }

    ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
    r = ioctl(s, SIOCSIFFLAGS, &ifr);
    {
        int e = errno;
        close(s);
        errno = e;
    }
    return r;
}

int tun_set_mtu(const char *name, int mtu)
{
    struct ifreq ifr;
    int s, r;

    if (!name || mtu <= 0) {
        errno = EINVAL;
        return -1;
    }

    s = cfg_socket();
    if (s < 0)
        return -1;

    memset(&ifr, 0, sizeof(ifr));
    if (set_ifr_name(&ifr, name) < 0)
        return -1;
    ifr.ifr_mtu = mtu;

    r = ioctl(s, SIOCSIFMTU, &ifr);
    {
        int e = errno;
        close(s);
        errno = e;
    }
    return r;
}

int tun_name(const char *name, char *out)
{
    struct ifreq ifr;
    int index, s, r, e;

    if (!name || !out) {
        errno = EINVAL;
        return -1;
    }

    s = cfg_socket();
    if (s < 0)
        return -1;

    /* 名字 -> ifindex：同时确认设备真的存在。
     * SIOCGIFNAME 要的是 ifindex，直接拿名字去问会把 ifr_name 的前 4 字节
     * 当成索引读，得到一个与设备无关的结果。 */
    memset(&ifr, 0, sizeof(ifr));
    if (set_ifr_name(&ifr, name) < 0 || ioctl(s, SIOCGIFINDEX, &ifr) < 0) {
        e = errno;
        close(s);
        errno = e;
        return -1;
    }
    index = ifr.ifr_ifindex;

    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_ifindex = index;
    r = ioctl(s, SIOCGIFNAME, &ifr);
    if (r == 0) {
        memset(out, 0, IFNAMSIZ);
        memcpy(out, ifr.ifr_name, IFNAMSIZ - 1);
    }

    e = errno;
    close(s);
    errno = e;
    return r;
}

int tun_disable_ipv6(const char *name)
{
    char path[96];
    int fd, n, e;

    if (!name) {
        errno = EINVAL;
        return -1;
    }

    snprintf(path, sizeof(path), "/proc/sys/net/ipv6/conf/%s/disable_ipv6",
             name);
    fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;      /* ENOENT = 内核没有 IPv6，调用方可以忽略 */

    n = (int)write(fd, "1\n", 2);
    e = errno;
    close(fd);
    errno = e;
    if (n != 2) {
        if (errno == 0)
            errno = EIO;
        return -1;
    }
    return 0;
}

int tun_set_ipv6(const char *name, const uint8_t addr16[16], int prefix_len)
{
    /* 未实现 —— 见 tun.h 的说明。显式 ENOSYS 而不是静默成功。 */
    (void)name;
    (void)addr16;
    (void)prefix_len;
    errno = ENOSYS;
    return -1;
}

/* ══════════════════════════════════════════════════════════════════════
 * 策略路由：每个 UE 一个独立路由表
 *
 * 为什么必须有这一步（2026-11-28 实测）：
 *   建了 tun、配了地址、置了 UP —— 但 UE 还是发不出任何包。因为内核选路
 *   看的是**目的地址**：10.20.0.1 在 10.20.0.0/24 直连网段里，于是包从
 *   物理网卡直接出去了，根本经过不到 tun。
 *
 * 为什么不能用 `ip route add default dev ltesim0`（全局默认路由）：
 *   在 --network host 下那是**全主机的**路由表。uplane 自己也要
 *   sendto(SGW-U:2152)，一旦 10.20.0.1 被路由回 tun，那些 GTP-U 包会被
 *   uplane 自己读回来、再封装一层、再发出去 —— 形成无限封装环。
 *   实测：一分钟内 tun 的 TX 冲到 258 万包 / 1.58 GB，qdisc 开始丢包。
 *
 * 正确做法是策略路由：只对**源地址是该 UE**的包查独立表。
 *   ip rule add from <ue_ip> lookup <table>
 *   ip route add default dev <tun> table <table>
 *   ⇒ uplane 的包源地址是宿主的（10.20.0.x），完全不匹配这条 rule。
 *
 * 为什么用 netlink 而不是 `ip` 命令：
 *   与 tun 的其它操作一致 —— 错误是 errno 而不是 stderr 文本。
 *   见 tun.h 文件头。
 * ══════════════════════════════════════════════════════════════════════ */

#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <time.h>

struct nl_req_s {
    struct nlmsghdr n;
    struct rtmsg    r;
    char            buf[256];
};

static int opt_verbose_cleanup;   /* 由 tun_route_verbose(1) 打开 */

void tun_route_verbose(int on)
{
    opt_verbose_cleanup = on ? 1 : 0;
}

static int nl_open(void)
{
    struct sockaddr_nl sa;
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);

    if (fd < 0)
        return -1;

    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

static int nl_addattr(struct nlmsghdr *n, size_t maxlen, int type,
                      const void *data, size_t len)
{
    size_t attr_len = RTA_LENGTH(len);
    size_t new_len  = NLMSG_ALIGN(n->nlmsg_len) + RTA_ALIGN(attr_len);
    struct rtattr *rta;

    if (new_len > maxlen) {
        errno = EMSGSIZE;
        return -1;
    }
    rta = (struct rtattr *)((char *)n + NLMSG_ALIGN(n->nlmsg_len));
    rta->rta_type = (unsigned short)type;
    rta->rta_len  = (unsigned short)attr_len;
    if (len)
        memcpy(RTA_DATA(rta), data, len);
    n->nlmsg_len = (uint32_t)new_len;
    return 0;
}

/* 发一条 rtnetlink 请求并等 ACK。返回 0 成功；-1 时 errno = 内核错误码。 */
static int nl_talk(struct nlmsghdr *nlh)
{
    struct sockaddr_nl sa;
    char rbuf[4096];
    int fd, rv = -1, e;

    fd = nl_open();
    if (fd < 0)
        return -1;

    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;

    nlh->nlmsg_seq = (uint32_t)time(NULL) ^ (uint32_t)getpid();
    nlh->nlmsg_flags |= NLM_F_REQUEST | NLM_F_ACK;

    if (sendto(fd, nlh, nlh->nlmsg_len, 0,
               (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        e = errno;
        close(fd);
        errno = e;
        return -1;
    }

    for (;;) {
        struct nlmsghdr *h;
        ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        for (h = (struct nlmsghdr *)rbuf; NLMSG_OK(h, (unsigned int)n);
             h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(h);
                if (err->error == 0) {
                    rv = 0;
                } else {
                    errno = -err->error;
                }
                goto out;
            }
        }
    }

out:
    e = errno;
    close(fd);
    errno = e;
    return rv;
}

int tun_route_add_ue(uint32_t addr_be, const char *tun_name,
                     int table_id, int priority)
{
    struct nl_req_s req;
    uint32_t table = (uint32_t)table_id;
    uint32_t prio  = (uint32_t)priority;
    unsigned int ifindex;

    if (!tun_name || table_id <= 0 || priority <= 0) {
        errno = EINVAL;
        return -1;
    }

    ifindex = if_nametoindex(tun_name);
    if (ifindex == 0) {
        errno = ENODEV;
        return -1;
    }

    /* ① rule：源地址 = UE 的地址时才查 table_id */
    memset(&req, 0, sizeof(req));
    req.n.nlmsg_len   = NLMSG_LENGTH(sizeof(struct rtmsg));
    req.n.nlmsg_type  = RTM_NEWRULE;
    req.n.nlmsg_flags = NLM_F_CREATE | NLM_F_EXCL;
    req.r.rtm_family   = AF_INET;
    req.r.rtm_src_len  = 32;
    req.r.rtm_table    = RT_TABLE_UNSPEC;
    req.r.rtm_protocol = RTPROT_BOOT;
    req.r.rtm_scope    = RT_SCOPE_UNIVERSE;
    req.r.rtm_type     = RTN_UNICAST;

    if (nl_addattr(&req.n, sizeof(req), RTA_SRC, &addr_be, 4) < 0 ||
        nl_addattr(&req.n, sizeof(req), RTA_TABLE, &table, 4) < 0 ||
        nl_addattr(&req.n, sizeof(req), RTA_PRIORITY, &prio, 4) < 0)
        return -1;

    if (nl_talk(&req.n) < 0 && errno != EEXIST)
        return -1;

    /* ② route：该表里 default 走这个 tun */
    memset(&req, 0, sizeof(req));
    req.n.nlmsg_len   = NLMSG_LENGTH(sizeof(struct rtmsg));
    req.n.nlmsg_type  = RTM_NEWROUTE;
    req.n.nlmsg_flags = NLM_F_CREATE | NLM_F_REPLACE;
    req.r.rtm_family   = AF_INET;
    req.r.rtm_dst_len  = 0;            /* default */
    req.r.rtm_table    = RT_TABLE_UNSPEC;
    req.r.rtm_protocol = RTPROT_BOOT;
    req.r.rtm_scope    = RT_SCOPE_LINK;
    req.r.rtm_type     = RTN_UNICAST;

    if (nl_addattr(&req.n, sizeof(req), RTA_OIF, &ifindex, sizeof(ifindex)) < 0 ||
        nl_addattr(&req.n, sizeof(req), RTA_TABLE, &table, 4) < 0)
        return -1;

    if (nl_talk(&req.n) < 0) {
        int e = errno;
        /* 路由没装上就把 rule 撤掉，不留半套配置 —— 半套配置的后果是
         * 这个 UE 所有包被判 unreachable，而日志里只说「装路由失败」。 */
        struct nl_req_s rb;

        memset(&rb, 0, sizeof(rb));
        rb.n.nlmsg_len  = NLMSG_LENGTH(sizeof(struct rtmsg));
        rb.n.nlmsg_type = RTM_DELRULE;
        rb.r.rtm_family   = AF_INET;
        rb.r.rtm_src_len  = 32;
        rb.r.rtm_table    = RT_TABLE_UNSPEC;
        rb.r.rtm_protocol = RTPROT_BOOT;
        rb.r.rtm_scope    = RT_SCOPE_UNIVERSE;
        rb.r.rtm_type     = RTN_UNICAST;
        nl_addattr(&rb.n, sizeof(rb), RTA_SRC, &addr_be, 4);
        nl_addattr(&rb.n, sizeof(rb), RTA_TABLE, &table, 4);
        nl_addattr(&rb.n, sizeof(rb), RTA_PRIORITY, &prio, 4);
        (void)nl_talk(&rb.n);

        errno = e;
        return -1;
    }

    return 0;
}

int tun_route_del_ue(uint32_t addr_be, const char *tun_name,
                     int table_id, int priority)
{
    struct nl_req_s req;
    uint32_t table = (uint32_t)table_id;
    uint32_t prio  = (uint32_t)priority;
    unsigned int ifindex;
    int e;

    if (table_id <= 0 || priority <= 0) {
        errno = EINVAL;
        return -1;
    }

    /* 先删路由（表里的 default），再删 rule。
     * 反过来的话 rule 会短暂指向一张空表 —— 那段时间 UE 的包会被内核
     * 直接拒（unreachable），在 churn 场景下就是「偶发 ping 不通」。 */
    ifindex = tun_name ? if_nametoindex(tun_name) : 0;
    if (ifindex) {
        memset(&req, 0, sizeof(req));
        req.n.nlmsg_len  = NLMSG_LENGTH(sizeof(struct rtmsg));
        req.n.nlmsg_type = RTM_DELROUTE;
        req.r.rtm_family  = AF_INET;
        req.r.rtm_dst_len = 0;
        req.r.rtm_table   = RT_TABLE_UNSPEC;
        req.r.rtm_scope   = RT_SCOPE_LINK;
        req.r.rtm_type    = RTN_UNICAST;

        nl_addattr(&req.n, sizeof(req), RTA_OIF, &ifindex, sizeof(ifindex));
        nl_addattr(&req.n, sizeof(req), RTA_TABLE, &table, 4);
        (void)nl_talk(&req.n);       /* 不存在就算了 */
    }

    memset(&req, 0, sizeof(req));
    req.n.nlmsg_len  = NLMSG_LENGTH(sizeof(struct rtmsg));
    req.n.nlmsg_type = RTM_DELRULE;
    req.r.rtm_family   = AF_INET;
    req.r.rtm_src_len  = 32;
    req.r.rtm_table    = RT_TABLE_UNSPEC;
    req.r.rtm_protocol = RTPROT_BOOT;
    req.r.rtm_scope    = RT_SCOPE_UNIVERSE;
    req.r.rtm_type     = RTN_UNICAST;

    nl_addattr(&req.n, sizeof(req), RTA_SRC, &addr_be, 4);
    nl_addattr(&req.n, sizeof(req), RTA_TABLE, &table, 4);
    nl_addattr(&req.n, sizeof(req), RTA_PRIORITY, &prio, 4);

    if (nl_talk(&req.n) < 0 && errno != ENOENT && errno != ESRCH) {
        e = errno;
        errno = e;
        return -1;
    }
    return 0;
}

/* 从 rtnetlink 的 attribute 链里找某个 type 的属性。 */
static const struct rtattr *nl_findattr(const struct nlmsghdr *n, int type)
{
    int len = (int)(n->nlmsg_len - NLMSG_LENGTH(sizeof(struct rtmsg)));
    const struct rtattr *rta =
        (const struct rtattr *)((const char *)NLMSG_DATA(n) +
                                NLMSG_ALIGN(sizeof(struct rtmsg)));

    for (; RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
        if (rta->rta_type == type)
            return rta;
    }
    return NULL;
}

int tun_route_cleanup(uint8_t host_tag)
{
    struct {
        struct nlmsghdr n;
        struct rtmsg    r;
    } req;
    struct sockaddr_nl sa;
    char rbuf[16384];
    int fd, had_error = 0;

    if (host_tag == 0) {
        /* last_octet 为 0（如 10.20.0.0）时前缀会与系统小表号重叠，
         * 宁可不清理也不误删别人的规则。 */
        errno = EINVAL;
        return -1;
    }

    fd = nl_open();
    if (fd < 0)
        return -1;

    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;

    memset(&req, 0, sizeof(req));
    req.n.nlmsg_len   = NLMSG_LENGTH(sizeof(struct rtmsg));
    req.n.nlmsg_type  = RTM_GETRULE;
    req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.n.nlmsg_seq   = (uint32_t)time(NULL) ^ (uint32_t)getpid();
    req.r.rtm_family  = AF_INET;

    if (sendto(fd, &req, req.n.nlmsg_len, 0,
               (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }

    for (;;) {
        struct nlmsghdr *h;
        ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);

        if (n <= 0) {
            if (n < 0 && errno == EINTR)
                continue;
            break;
        }

        for (h = (struct nlmsghdr *)rbuf; NLMSG_OK(h, (unsigned int)n);
             h = NLMSG_NEXT(h, n)) {
            const struct rtattr *a_tbl, *a_src, *a_prio;
            const struct rtmsg *r;
            uint32_t table, prio;
            uint32_t src;

            if (h->nlmsg_type == NLMSG_DONE)
                goto done;
            if (h->nlmsg_type == NLMSG_ERROR) {
                had_error = 1;
                goto done;
            }
            if (h->nlmsg_type != RTM_NEWRULE)
                continue;

            r = (const struct rtmsg *)NLMSG_DATA(h);
            table = r->rtm_table;
            a_tbl = nl_findattr(h, RTA_TABLE);
            if (a_tbl)
                table = *(const uint32_t *)RTA_DATA(a_tbl);

            /* 只认自己这片：table 高 16 位 == host_tag 且 >= 10000 */
            if (table < 10000 || (table >> 16) != (uint32_t)host_tag)
                continue;

            a_src = nl_findattr(h, RTA_SRC);
            if (!a_src || RTA_PAYLOAD(a_src) != 4)
                continue;
            src = *(const uint32_t *)RTA_DATA(a_src);

            a_prio = nl_findattr(h, RTA_PRIORITY);
            prio = a_prio ? *(const uint32_t *)RTA_DATA(a_prio) : 0;

            {
                struct nl_req_s del;

                memset(&del, 0, sizeof(del));
                del.n.nlmsg_len  = NLMSG_LENGTH(sizeof(struct rtmsg));
                del.n.nlmsg_type = RTM_DELRULE;
                del.r.rtm_family   = AF_INET;
                del.r.rtm_src_len  = 32;
                del.r.rtm_table    = RT_TABLE_UNSPEC;
                del.r.rtm_protocol = RTPROT_BOOT;
                del.r.rtm_scope    = RT_SCOPE_UNIVERSE;
                del.r.rtm_type     = RTN_UNICAST;

                nl_addattr(&del.n, sizeof(del), RTA_SRC, &src, 4);
                nl_addattr(&del.n, sizeof(del), RTA_TABLE, &table, 4);
                if (prio)
                    nl_addattr(&del.n, sizeof(del), RTA_PRIORITY, &prio, 4);

                if (nl_talk(&del.n) < 0 && opt_verbose_cleanup)
                    fprintf(stderr, "[route-cleanup] 删 rule 失败: %s\n",
                            strerror(errno));
            }
        }
    }

done:
    {
        int e = errno;
        close(fd);
        errno = e;
    }
    return had_error ? -1 : 0;
}
