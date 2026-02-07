#include <linux/ptrace.h>
#include <vmlinux.h>
#include <bcc/proto.h>

// This map will store the byte count per PID
// Key: PID (u32), Value: Byte Count (u64)
BPF_HASH(stats, u32, u64);

int kprobe__tcp_sendmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, size_t size) {
    u32 pid = bpf_get_current_pid_tgid() >> 32; // Get the current Process ID
    u64 *val, zero = 0;

    // Look up the current byte count for this PID in our map
    val = stats.lookup_or_try_init(&pid, &zero);
    if (val) {
        // Increment the byte count by the size of the current message
        *val += size;
    }

    return 0;
}