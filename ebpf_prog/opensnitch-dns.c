/*   Copyright (C) 2022      calesanz
//                 2023-2024 Gustavo Iñiguez Goya
//
//   This file is part of OpenSnitch.
//
//   OpenSnitch is free software: you can redistribute it and/or modify
//   it under the terms of the GNU General Public License as published by
//   the Free Software Foundation, either version 3 of the License, or
//   (at your option) any later version.
//
//   OpenSnitch is distributed in the hope that it will be useful,
//   but WITHOUT ANY WARRANTY; without even the implied warranty of
//   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//   GNU General Public License for more details.
//
//   You should have received a copy of the GNU General Public License
//   along with OpenSnitch.  If not, see <http://www.gnu.org/licenses/>.
*/


#define KBUILD_MODNAME "opensnitch-dns"

#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <net/sock.h>
#include <uapi/linux/bpf.h>
#include <uapi/linux/tcp.h>
#include "common_defs.h"
#include "bpf_headers/bpf_helpers.h"
#include "bpf_headers/bpf_tracing.h"

//-----------------------------------

// random values
#define MAX_ALIASES 5
#define MAX_IPS 30

struct nameLookupEvent {
    u32 addr_type;
    u8 ip[16];
    char host[252];
} __attribute__((packed));

struct hostent {
    char *h_name;       /* Official name of host.  */
    char **h_aliases;   /* Alias list.  */
    int h_addrtype;     /* Host address type.  */
    int h_length;       /* Length of address.  */
    char **h_addr_list; /* List of addresses from name server.  */
#ifdef __USE_MISC
#define h_addr h_addr_list[0] /* Address, for backward compatibility.*/
#endif
};

struct addrinfo {
    int ai_flags;             /* Input flags.  */
    int ai_family;            /* Protocol family for socket.  */
    int ai_socktype;          /* Socket type.  */
    int ai_protocol;          /* Protocol for socket.  */
    size_t ai_addrlen;        /* Length of socket address.  */
    struct sockaddr *ai_addr; /* Socket address for socket.  */
    char *ai_canonname;       /* Canonical name for service location.  */
    struct addrinfo *ai_next; /* Pointer to next in list.  */
};

struct addrinfo_args_cache {
    struct addrinfo **addrinfo_ptr;
    char node[256];
};
// define temporary array for data
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u32);
    __type(value, struct addrinfo_args_cache);
    __uint(max_entries, 256); // max entries at any time
} addrinfo_args_hash SEC(".maps");

// Names looked up by each process. The hooks add them before the lookup function
// returns to the program, so they're here before it connects to the IP.
struct lookupKey {
    u32 pid;
    u32 ip[4]; // IPv4 (also mapped to IPv6): only the first 4 bytes, the rest is 0
} __attribute__((packed));

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct lookupKey);
    __type(value, char[252]); // nameLookupEvent.host
    // LRU keyed by (process, address), sized to MAPSIZE, the per-protocol
    // connection-tracking capacity: each tracked connection may need a
    // looked-up name, and older entries are evicted beyond that. The previous
    // 4096 was evicted while connections were still pending under load, so a
    // name was missed and matching fell back to the global list.
    __uint(max_entries, MAPSIZE);
} lookups SEC(".maps");

// Arguments of gethostbyname_r. The result only has the target, if it's a CNAME.
struct hostbyname_args_cache {
    struct hostent **result;
    char node[252];
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u32);
    __type(value, struct hostbyname_args_cache);
    __uint(max_entries, 256);
} hostbyname_args SEC(".maps");

// is_ip returns 1 if the host is an IP: only digits and dots, or with a colon.
static __always_inline int is_ip(char *host) {
    int other = 0;
#pragma clang loop unroll(full)
    for (int i = 0; i < 16; i++) {
        if (host[i] == ':')
            return 1;
        if (host[i] == '\0')
            return !other;
        if (host[i] != '.' && (host[i] < '0' || host[i] > '9'))
            other = 1;
    }
    return 0;
}

static __always_inline void add_lookup(struct nameLookupEvent *data, char *host) {
    struct lookupKey key = {0};
    key.pid = bpf_get_current_pid_tgid() >> 32;
    if (data->addr_type == AF_INET) {
        __builtin_memcpy(&key.ip, &data->ip, 4);
    } else {
        __builtin_memcpy(&key.ip, &data->ip, 16);
        // ::ffff:1.2.3.4
        if (key.ip[0] == 0 && key.ip[1] == 0 && key.ip[2] == __constant_htonl(0xffff)) {
            key.ip[0] = key.ip[3];
            key.ip[2] = key.ip[3] = 0;
        }
    }
    bpf_map_update_elem(&lookups, &key, host, BPF_ANY);
}

// BPF output events
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);

    // max_entries must be:
    // - no 0
    // - multiple of 4096
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

// The 5th argument is on the stack on 32-bit ARM and x86.
#if !defined(__arm__) && !defined(__i386__)
// Capture the domain passed to gethostbyname_r and gethostbyname: in glibc,
// gethostbyname calls gethostbyname_r.
SEC("uprobe/gethostbyname_r")
int uprobe__gethostbyname_r(struct pt_regs *ctx) {
    struct hostbyname_args_cache args = {0};
    u32 tid = (u32)bpf_get_current_pid_tgid();

    if (!PT_REGS_PARM1(ctx) || !PT_REGS_PARM5(ctx))
        return 0;
    args.result = (struct hostent **)PT_REGS_PARM5(ctx);
    bpf_probe_read_user_str(&args.node, sizeof(args.node), (char *)PT_REGS_PARM1(ctx));
    bpf_map_update_elem(&hostbyname_args, &tid, &args, BPF_ANY);

    return 0;
}

SEC("uretprobe/gethostbyname_r")
int uretprobe__gethostbyname_r(struct pt_regs *ctx) {
    struct nameLookupEvent data = {0};
    u32 tid = (u32)bpf_get_current_pid_tgid();

    struct hostbyname_args_cache *args = bpf_map_lookup_elem(&hostbyname_args, &tid);
    if (args == NULL) {
        return 0;
    }
    if ((int)PT_REGS_RC(ctx) != 0 || is_ip(args->node)) {
        goto out;
    }

    struct hostent *host = {0};
    bpf_probe_read_user(&host, sizeof(host), args->result);
    if (host == NULL) {
        goto out;
    }
    char **ips = {0};
    bpf_probe_read_user(&ips, sizeof(ips), &host->h_addr_list);
    bpf_probe_read_user(&data.addr_type, sizeof(data.addr_type), &host->h_addrtype);

#pragma clang loop unroll(full)
    for (int i = 0; i < MAX_IPS; i++) {
        char *ip={0};
        bpf_probe_read_user(&ip, sizeof(ip), &ips[i]);
        if (ip == NULL) {
            goto out;
        }
        bpf_probe_read_user(&data.ip, data.addr_type == AF_INET ? 4 : 16, ip);
        add_lookup(&data, args->node);
    }

out:
    bpf_map_delete_elem(&hostbyname_args, &tid);

    return 0;
}
#endif

/**
 * Hooks gethostbyname calls and emits multiple nameLookupEvent events.
 * It supports at most MAX_IPS many addresses.
 */
SEC("uretprobe/gethostbyname")
int uretprobe__gethostbyname(struct pt_regs *ctx) {
    // bpf_tracing_prinkt("Called gethostbyname %d\n",1);
    struct nameLookupEvent data = {0};

    if (!PT_REGS_RC(ctx))
        return 0;

    struct hostent *host = (struct hostent *)PT_REGS_RC(ctx);
    char * hostnameptr = {0};
    bpf_probe_read(&hostnameptr, sizeof(hostnameptr), &host->h_name);
    bpf_probe_read_str(&data.host, sizeof(data.host), hostnameptr);

    char **ips = {0};
    bpf_probe_read(&ips, sizeof(ips), &host->h_addr_list);

#pragma clang loop unroll(full)
    for (int i = 0; i < MAX_IPS; i++) {
        char *ip={0};
        bpf_probe_read(&ip, sizeof(ip), &ips[i]);

        if (ip == NULL) {
            return 0;
        }
        bpf_probe_read_user(&data.addr_type, sizeof(data.addr_type),
                            &host->h_addrtype);

        if (data.addr_type == AF_INET) {
            // Only copy the 4 relevant bytes
            bpf_probe_read_user(&data.ip, 4, ip);
        } else {
            bpf_probe_read_user(&data.ip, sizeof(data.ip), ip);
        }

        bpf_ringbuf_output(&events, &data, sizeof(data), 0);

        // char **alias = host->h_aliases;
        char **aliases = {0};
        bpf_probe_read(&aliases, sizeof(aliases), &host->h_aliases);

#pragma clang loop unroll(full)
        for (int j = 0; j < MAX_ALIASES; j++) {
            char *alias = {0};
            bpf_probe_read(&alias, sizeof(alias), &aliases[j]);

            if (alias == NULL) {
                return 0;
            }
            bpf_probe_read_user(&data.host, sizeof(data.host), alias);
            bpf_ringbuf_output(&events, &data, sizeof(data), 0);
        }
    }

    return 0;
}

// capture getaddrinfo call and store the relevant arguments to a hash.
SEC("uprobe/getaddrinfo")
int uprobe__getaddrinfo(struct pt_regs *ctx) {
    struct addrinfo_args_cache addrinfo_args = {0};
    if (!PT_REGS_PARM1(ctx))
        return 0;
    if (!PT_REGS_PARM4(ctx))
        return 0;

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tid = (u32)pid_tgid;

    addrinfo_args.addrinfo_ptr = (struct addrinfo **)PT_REGS_PARM4(ctx);

    bpf_probe_read_user_str(&addrinfo_args.node, sizeof(addrinfo_args.node),
                            (char *)PT_REGS_PARM1(ctx));

    bpf_map_update_elem(&addrinfo_args_hash, &tid, &addrinfo_args,
                        0 /* flags */);

    return 0;
}

SEC("uretprobe/getaddrinfo")
int uretprobe__getaddrinfo(struct pt_regs *ctx) {
    struct nameLookupEvent data = {0};
    struct addrinfo_args_cache *addrinfo_args = {0};

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tid = (u32)pid_tgid;

    addrinfo_args = bpf_map_lookup_elem(&addrinfo_args_hash, &tid);

    if (addrinfo_args == 0) {
        return 0; // missed start
    }
    if ((int)PT_REGS_RC(ctx) != 0) {
        goto out; // failed, there's no result
    }
    // keep the name of a previous lookup if the program passes its IP
    int is_name = !is_ip(addrinfo_args->node);

    struct addrinfo **res_p={0};
    bpf_probe_read(&res_p, sizeof(res_p), &addrinfo_args->addrinfo_ptr);

#pragma clang loop unroll(full)
    for (int i = 0; i < MAX_IPS; i++) {
        struct addrinfo *res={0};
        bpf_probe_read(&res, sizeof(res), res_p);
        if (res == NULL) {
            goto out;
        }
        bpf_probe_read(&data.addr_type, sizeof(data.addr_type),
                       &res->ai_family);

        if (data.addr_type == AF_INET) {
            struct sockaddr_in *ipv4={0};
            bpf_probe_read(&ipv4, sizeof(ipv4), &res->ai_addr);
            // Only copy the 4 relevant bytes
            bpf_probe_read_user(&data.ip, 4, &ipv4->sin_addr);
        } else if(data.addr_type == AF_INET6) {
            struct sockaddr_in6 *ipv6={0};
            bpf_probe_read(&ipv6, sizeof(ipv6), &res->ai_addr);

            bpf_probe_read_user(&data.ip, sizeof(data.ip), &ipv6->sin6_addr);
        } else {
            goto out;
        }

        bpf_probe_read_kernel_str(&data.host, sizeof(data.host),
                                  &addrinfo_args->node);

        if (is_name) {
            add_lookup(&data, data.host);
        }
        bpf_ringbuf_output(&events, &data, sizeof(data), 0);

        struct addrinfo * next={0};
        bpf_probe_read(&next, sizeof(next), &res->ai_next);
        if (next == NULL){
            goto out;
        }
        res_p = &next;
    }

out:
    bpf_map_delete_elem(&addrinfo_args_hash, &tid);

    return 0;
}

char _license[] SEC("license") = "GPL";
u32 _version SEC("version") = 0xFFFFFFFE;
