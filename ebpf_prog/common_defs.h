#ifndef OPENSNITCH_COMMON_DEFS_H
#define OPENSNITCH_COMMON_DEFS_H

#include "vmlinux.h"
#include "bpf_headers/bpf_helpers.h"
#include "bpf_headers/bpf_core_read.h"
#include "bpf_headers/bpf_tracing.h"

#define BUF_SIZE_MAP_NS 256
#define MAPSIZE 12000

// Size of the BPF ring buffers that carry events to userspace. Must be a power
// of two and a multiple of the page size. 4 MiB holds thousands of pending
// events; raise RINGBUF_SIZE at build time if events are dropped under load.
#ifndef RINGBUF_SIZE
#define RINGBUF_SIZE (1 << 22)
#endif

#ifndef htonll
  #if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    #define htonll(x) __builtin_bswap64(x)
  #else
    #define htonll(x) (x)
  #endif
#endif

#define debug(fmt, ...) \
    ( \
     { \
     char __fmt[] = fmt; \
     bpf_trace_printk(__fmt, sizeof(__fmt), ##__VA_ARGS__); \
     })

// even though we only need 32 bits of pid, on x86_32 ebpf verifier complained when pid type was set to u32
typedef u64 pid_size_t;
typedef u64 uid_size_t; 

enum bpf_pin_type {
    PIN_NONE = 0,
    PIN_OBJECT_NS,
    PIN_GLOBAL_NS,
    PIN_CUSTOM_NS,
};
//-----------------------------------

#endif

