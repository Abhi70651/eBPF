from bcc import BPF
import time
import psutil

# ────────────────────────────────────────────────────────────────
# eBPF program
# ────────────────────────────────────────────────────────────────
bpf_text = """
#include <uapi/linux/ptrace.h>
#include <net/sock.h>
#include <bcc/proto.h>

BPF_HASH(bytes_sent, u32, u64);  // TGID → total bytes sent
BPF_HASH(bytes_recv, u32, u64);  // TGID → total bytes received

// Signature: int tcp_sendmsg(struct sock *sk, struct msghdr *msg, size_t size);
int kprobe__tcp_sendmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, size_t size) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = pid_tgid >> 32;          // Thread Group ID = process ID

    if (size == 0) return 0;

    u64 *val = bytes_sent.lookup(&tgid);
    if (val) {
        __sync_fetch_and_add(val, (u64)size);
    } else {
        u64 initial = (u64)size;
        bytes_sent.update(&tgid, &initial);
    }

    return 0;
}

// Signature: int tcp_recvmsg(struct sock *sk, struct msghdr *msg, size_t len, int flags, int *addr_len);
int kprobe__tcp_recvmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, size_t len, int flags, int *addr_len) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = pid_tgid >> 32;

    if (len == 0) return 0;

    u64 *val = bytes_recv.lookup(&tgid);
    if (val) {
        __sync_fetch_and_add(val, (u64)len);
    } else {
        u64 initial = (u64)len;
        bytes_recv.update(&tgid, &initial);
    }

    return 0;
}
"""

# Load & attach
try:
    b = BPF(text=bpf_text)
except Exception as e:
    print("Failed to load BPF program:")
    print(e)
    exit(1)

print("Monitoring TCP sent & received bytes per process (by TGID)... Press Ctrl+C to stop.\n")

while True:
    try:
        sent_table = b["bytes_sent"]
        recv_table = b["bytes_recv"]

        # Get items
        sent_items = list(sent_table.items())
        recv_items = list(recv_table.items())

        # Build combined dict: tgid → (sent_bytes, recv_bytes)
        stats = {}
        for k, v in sent_items:
            tgid = k.value
            stats[tgid] = [v.value, 0]  # [sent, recv]

        for k, v in recv_items:
            tgid = k.value
            if tgid in stats:
                stats[tgid][1] = v.value
            else:
                stats[tgid] = [0, v.value]

        # Filter and sort (by sent bytes descending, only show if sent or recv > threshold)
        active_stats = []
        for tgid, (sent_b, recv_b) in stats.items():
            sent_mb = sent_b / (1024.0 * 1024.0)
            recv_mb = recv_b / (1024.0 * 1024.0)
            if sent_mb >= 0.001 or recv_mb >= 0.001:
                active_stats.append((tgid, sent_mb, recv_mb))

        active_stats.sort(key=lambda x: x[1], reverse=True)  # sort by sent MB

        if not active_stats:
            print("No significant network activity yet...")
        else:
            print(f"{'TGID':>6} | {'Process Name':<25} | {'Sent (MB)':>12} | {'Recv (MB)':>12}")
            print("-" * 70)
            for tgid, sent_mb, recv_mb in active_stats:
                try:
                    proc = psutil.Process(tgid)  # TGID is usually the main thread PID
                    name = proc.name()[:24]
                except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError):
                    name = "[exited or denied]"

                print(f"{tgid:>6} | {name:<25} | {sent_mb:>12.2f} | {recv_mb:>12.2f}")

        # Cleanup dead processes from both maps
        to_delete = []
        for table in [sent_table, recv_table]:
            for k in list(table.keys()):
                tgid = k.value
                if not psutil.pid_exists(tgid):
                    to_delete.append((table, k))

        for table, k in to_delete:
            try:
                del table[k]
            except KeyError:
                pass

        time.sleep(2)

    except KeyboardInterrupt:
        print("\nStopped by user.")
        break
    except Exception as e:
        print(f"Polling error: {e}")
        time.sleep(5)