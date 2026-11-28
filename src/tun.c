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
