#include "NativeProbes.h"
#include "NativeJSONBuffer.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <dns_sd.h>
#include <poll.h>
#include <time.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

static bool probe_tcp_port(int port, int timeout_ms, char *banner, size_t banner_cap, bool *confirmed, bool *unknown) {
    *unknown = false;
    banner[0] = '\0';
    *confirmed = false;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { *unknown = true; return false; }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fd >= FD_SETSIZE || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        close(fd);
        *unknown = true;
        return false;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    int r = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    bool open_ok = false;
    if (r == 0) {
        open_ok = true;
    } else if (errno == EINPROGRESS) {
        fd_set wset;
        FD_ZERO(&wset);
        FD_SET(fd, &wset);
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        if (select(fd + 1, NULL, &wset, NULL, &tv) > 0) {
            int so_err = 0;
            socklen_t len = sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) != 0) *unknown = true;
            else if (so_err == 0) open_ok = true;
            else if (so_err != ECONNREFUSED) *unknown = true;
        } else { *unknown = true; }
    } else if (errno != ECONNREFUSED) { *unknown = true; }

    if (open_ok) {
        // Read only a greeting offered by the local listener. Do not send
        // commands or authentication data to an unidentified service.
        fd_set rset;
        FD_ZERO(&rset);
        FD_SET(fd, &rset);
        struct timeval rtv = { 0, 80000 };
        if (select(fd + 1, &rset, NULL, NULL, &rtv) > 0) {
            ssize_t n = recv(fd, banner, banner_cap - 1, 0);
            if (n > 0) {
                banner[n] = '\0';
                if (strncmp(banner, "SSH-", 4) == 0 || strncmp(banner, "RFB 003.", 8) == 0) {
                    *confirmed = true;
                }
            }
        }
    }

    close(fd);
    return open_ok;
}

char *env_local_ports_probe_json(int timeout_ms) {
    struct target { int port; const char *label; };
    static const struct target kTargets[] = {
        { 22, "ssh" }, { 44, "ssh_alt" }, { 2222, "ssh_2222" },
        { 27042, "frida" }, { 27043, "frida_alt" },
        { 6666, "cycript" }, { 1234, "debug_1234" }, { 4444, "debug_4444" }, { 2345, "lldb_2345" },
        { 8100, "wda" }, { 8200, "appium" }, { 9100, "mjpeg" },
        { 5900, "vnc" }, { 5901, "vnc_alt" },
        { 0, NULL }
    };
    if (timeout_ms <= 0) timeout_ms = 120;

    strbuf_t nb, open_list;
    sb_init(&nb);
    sb_init(&open_list); sb_append(&open_list, "[");
    bool fo = true;
    int open_count = 0, confirmed_count = 0, unknown_count = 0;

    for (int i = 0; kTargets[i].label; i++) {
        char banner[192];
        bool confirmed = false, unknown = false;
        if (probe_tcp_port(kTargets[i].port, timeout_ms, banner, sizeof(banner), &confirmed, &unknown)) {
            open_count++;
            if (confirmed) confirmed_count++;
            if (!fo) sb_append(&open_list, ",");
            fo = false;
            char item[128];
            snprintf(item, sizeof(item), "{\"port\":%d,\"label\":\"%s\",\"confirmed\":%s}",
                     kTargets[i].port, kTargets[i].label, confirmed ? "true" : "false");
            sb_append(&open_list, item);
        }
        if (unknown) unknown_count++;
    }
    sb_append(&open_list, "]");

    char head[96];
    snprintf(head, sizeof(head), "{\"open_count\":%d,\"confirmed_count\":%d,\"unknown_count\":%d,\"ports\":",
             open_count, confirmed_count, unknown_count);
    sb_append(&nb, head);
    sb_append(&nb, open_list.buf);
    sb_append(&nb, "}");
    free(open_list.buf);
    return sb_finish(&nb);
}

static bool is_routable_ip(const struct sockaddr *sa, char *out, size_t cap) {
    out[0] = '\0';
    if (!sa) return false;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        inet_ntop(AF_INET, &sin->sin_addr, out, (socklen_t)cap);
        uint32_t h = ntohl(sin->sin_addr.s_addr);
        /* Non-zero, non-loopback, non-APIPA */
        return (h != 0 && (h >> 24) != 127 && (h >> 16) != 0xA9FEu);
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        inet_ntop(AF_INET6, &sin6->sin6_addr, out, (socklen_t)cap);
        /* Ignore fe80:: link-local and ::1 loopback */
        if (IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr) || IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr) ||
            IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr)) {
            return false;
        }
        return true;
    }
    return false;
}

char *env_interfaces_audit_json(void) {
    strbuf_t nb, ifaces;
    sb_init(&nb);
    sb_init(&ifaces); sb_append(&ifaces, "[");
    bool fi = true;

    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) != 0) { free(ifaces.buf); free(nb.buf); return NULL; }
    if (list) {
        for (struct ifaddrs *p = list; p; p = p->ifa_next) {
            if (!p->ifa_name) continue;
            bool up = (p->ifa_flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING);
            bool loop = (p->ifa_flags & IFF_LOOPBACK) != 0;
            if (!up || loop) continue;
            if (!p->ifa_addr || (p->ifa_addr->sa_family != AF_INET && p->ifa_addr->sa_family != AF_INET6)) continue;

            char ip[INET6_ADDRSTRLEN] = {0};
            bool routable = is_routable_ip(p->ifa_addr, ip, sizeof(ip));
            bool is_utun = (strncmp(p->ifa_name, "utun", 4) == 0);
            bool is_tunnel = (strncmp(p->ifa_name, "tun", 3) == 0 ||
                              strncmp(p->ifa_name, "tap", 3) == 0 ||
                              strncmp(p->ifa_name, "ppp", 3) == 0 ||
                              strncmp(p->ifa_name, "ipsec", 5) == 0 ||
                              strncmp(p->ifa_name, "wg", 2) == 0);
            bool is_bridge = (strncmp(p->ifa_name, "bridge", 6) == 0);

            if (!fi) sb_append(&ifaces, ",");
            fi = false;
            sb_append(&ifaces, "{\"name\":"); sb_append_json_str(&ifaces, p->ifa_name);
            sb_append(&ifaces, ",\"ip\":"); sb_append_json_str(&ifaces, ip);
            char flags_buf[128];
            snprintf(flags_buf, sizeof(flags_buf),
                     ",\"routable\":%s,\"utun\":%s,\"tunnel\":%s,\"bridge\":%s}",
                     routable ? "true" : "false", is_utun ? "true" : "false",
                     is_tunnel ? "true" : "false", is_bridge ? "true" : "false");
            sb_append(&ifaces, flags_buf);
        }
        freeifaddrs(list);
    }
    sb_append(&ifaces, "]");
    sb_append(&nb, "{\"interfaces\":");
    sb_append(&nb, ifaces.buf);
    sb_append(&nb, "}");
    free(ifaces.buf);
    return sb_finish(&nb);
}

typedef struct {
    strbuf_t addresses;
    unsigned int count;
    bool fakeip, loopback, private_ip;
    bool settled;
    DNSServiceErrorType last_error;
} dns_result_t;

static void collect_address(dns_result_t *result, const struct sockaddr *address) {
    if (!address || result->count >= 32) return;
    char ip[INET6_ADDRSTRLEN] = {0};
    if (address->sa_family == AF_INET) {
        const struct sockaddr_in *v4 = (const struct sockaddr_in *)address;
        if (!inet_ntop(AF_INET, &v4->sin_addr, ip, sizeof(ip))) return;
        uint32_t h = ntohl(v4->sin_addr.s_addr);
        result->fakeip |= (h & 0xFFFE0000u) == 0xC6120000u;
        result->loopback |= (h >> 24) == 127 || h == 0;
        result->private_ip |= (h >> 24) == 10 || (h & 0xFFF00000u) == 0xAC100000u ||
                              (h & 0xFFFF0000u) == 0xC0A80000u;
    } else if (address->sa_family == AF_INET6) {
        const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)address;
        if (!inet_ntop(AF_INET6, &v6->sin6_addr, ip, sizeof(ip))) return;
        result->loopback |= IN6_IS_ADDR_LOOPBACK(&v6->sin6_addr) || IN6_IS_ADDR_UNSPECIFIED(&v6->sin6_addr);
        result->private_ip |= (v6->sin6_addr.s6_addr[0] & 0xFEu) == 0xFCu;
    } else return;
    if (result->count++) sb_append(&result->addresses, ",");
    sb_append_json_str(&result->addresses, ip);
}

static void dns_reply(DNSServiceRef ref, DNSServiceFlags flags, uint32_t index, DNSServiceErrorType error,
                      const char *name, const struct sockaddr *address, uint32_t ttl, void *context) {
    (void)ref; (void)index; (void)name; (void)ttl;
    dns_result_t *result = context;
    if (error) result->last_error = error;
    else if (flags & kDNSServiceFlagsAdd) collect_address(result, address);
    result->settled = !(flags & kDNSServiceFlagsMoreComing) && result->count > 0;
}

// Process callbacks on this worker only. Stop the system query when the scan
// is superseded or the monotonic deadline expires. No detached resolver thread.
char *env_dns_probe_json(const char *hostname, bool (*cancelled)(void)) {
    if (!hostname || !hostname[0] || (cancelled && cancelled())) return NULL;
    dns_result_t result = {0};
    sb_init(&result.addresses);
    sb_append(&result.addresses, "[");
    DNSServiceErrorType status = 0;
    struct sockaddr_in v4 = { .sin_family = AF_INET };
    struct sockaddr_in6 v6 = { .sin6_family = AF_INET6 };
    if (inet_pton(AF_INET, hostname, &v4.sin_addr) == 1) {
        collect_address(&result, (struct sockaddr *)&v4);
    } else if (inet_pton(AF_INET6, hostname, &v6.sin6_addr) == 1) {
        collect_address(&result, (struct sockaddr *)&v6);
    } else {
        DNSServiceRef ref = NULL;
        uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
        status = DNSServiceGetAddrInfo(&ref, 0, 0, 0, hostname, dns_reply, &result);
        if (!status && ref) {
            struct pollfd pfd = {.fd = DNSServiceRefSockFD(ref), .events = POLLIN};
            if (pfd.fd < 0) status = kDNSServiceErr_BadReference;
            while (!status && !result.settled) {
                if (cancelled && cancelled()) { status = ECANCELED; break; }
                if (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - start >= 3000000000ULL) {
                    status = result.last_error ? result.last_error : ETIMEDOUT;
                    break;
                }
                int n = poll(&pfd, 1, 50);
                if (n < 0 && errno == EINTR) continue;
                if (!n) continue;
                if (n < 0 || !(pfd.revents & POLLIN)) { status = kDNSServiceErr_Unknown; break; }
                status = DNSServiceProcessResult(ref);
            }
            DNSServiceRefDeallocate(ref);
        }
    }
    sb_append(&result.addresses, "]");
    strbuf_t out;
    sb_init(&out);
    char head[160];
    snprintf(head, sizeof(head),
             "{\"gai_ret\":%d,\"fakeip\":%s,\"loopback\":%s,\"private\":%s,\"ips\":",
             status, result.fakeip ? "true" : "false", result.loopback ? "true" : "false",
             result.private_ip ? "true" : "false");
    sb_append(&out, head);
    sb_append(&out, result.addresses.buf);
    sb_append(&out, "}");
    free(result.addresses.buf);
    return sb_finish(&out);
}
