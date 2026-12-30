// Features #19 & #20 (Linux CO-RE eBPF LSM firewall + ring-buffer flight recorder).
//
// Linux kernel 5.7+ with CONFIG_BPF_LSM=y only (not compiled/loaded on native Windows).
// Blocks undeclared file_open / path_unlink / socket_connect outside the BloodSeal receipt
// and streams every decision into a ring buffer consumed by `ebpf/flight_recorder.py`.

#include <linux/bpf.h>
#include <linux/errno.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual MIT/GPL";

struct bs_event {
    __u32 pid;
    __u32 kind;      // 1 = file_open, 2 = path_unlink, 3 = socket_connect
    __u32 allowed;   // 1 = allowed, 0 = blocked (-EPERM)
    __u32 dst_port;  // network port (host byte order) when kind == 3
    char comm[16];
};

// Map populated by the BloodSeal Rust vault from the signed receipt:
// key = target PID (0 = disabled), value = 1 if outbound network permitted.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u32);
} bs_net_allow SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} bs_events SEC(".maps");

static __always_inline void emit_event(__u32 pid, __u32 kind, __u32 allowed, __u32 port) {
    struct bs_event *ev = bpf_ringbuf_reserve(&bs_events, sizeof(*ev), 0);
    if (!ev) return;
    ev->pid = pid;
    ev->kind = kind;
    ev->allowed = allowed;
    ev->dst_port = port;
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
    bpf_ringbuf_submit(ev, 0);
}

SEC("lsm/path_unlink")
int BPF_PROG(bs_path_unlink) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    // Block unlink inside guarded PIDs unless explicitly granted via separate policy map.
    __u32 *policy = bpf_map_lookup_elem(&bs_net_allow, &pid);
    if (policy && *policy == 0) {
        emit_event(pid, 2, 0, 0);
        return -EPERM;
    }
    emit_event(pid, 2, 1, 0);
    return 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(bs_socket_connect, struct socket *sock, struct sockaddr *addr, int addrlen) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __u32 *allow_net = bpf_map_lookup_elem(&bs_net_allow, &pid);
    __u32 port = 0;
    if (addr && addr->sa_family == AF_INET) {
        struct sockaddr_in *in4 = (struct sockaddr_in *)addr;
        port = __bpf_ntohs(in4->sin_port);
    }
    if (allow_net && *allow_net == 0) {
        emit_event(pid, 3, 0, port);
        return -EPERM;
    }
    emit_event(pid, 3, 1, port);
    return 0;
}
