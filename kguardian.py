from bcc import BPF
from collections import defaultdict
from datetime import datetime
bpf_text = """
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

#define ARGSIZE   128
#define MAXARG    20

enum event_type {
    EVENT_ARG,
    EVENT_RET,
    EVENT_OPEN,
};

struct data_t {
    u32 pid;
    u32 uid;
    char comm[TASK_COMM_LEN];
    enum event_type type;
    char argv[ARGSIZE];
    long retval;
};

BPF_PERF_OUTPUT(events);

static int __submit_arg(void *ctx, void *ptr, struct data_t *data)
{
    bpf_probe_read_user(data->argv, sizeof(data->argv), ptr);
    events.perf_submit(ctx, data, sizeof(*data));
    return 1;
}

TRACEPOINT_PROBE(syscalls, sys_enter_execve)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 uid = bpf_get_current_uid_gid();

    struct data_t data = {};
    data.pid = pid;
    data.uid = uid;
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    data.type = EVENT_ARG;

    __submit_arg(args, (void *)args->filename, &data);

    const char *const *argv = args->argv;
#pragma unroll
    for (int i = 1; i < MAXARG; i++) {
        const char *argp = NULL;
        bpf_probe_read_user(&argp, sizeof(argp), &argv[i]);
        if (!argp) goto out;
        __submit_arg(args, (void *)argp, &data);
    }

    char ellipsis[] = "...";
    __submit_arg(args, (void *)ellipsis, &data);

out:
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_execve)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u32 uid = bpf_get_current_uid_gid();

    struct data_t data = {};
    data.pid = pid;
    data.uid = uid;
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    data.type = EVENT_RET;
    data.retval = args->ret;

    events.perf_submit(args, &data, sizeof(data));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u32 uid = bpf_get_current_uid_gid();

    struct data_t data = {};
    data.pid = pid;
    data.uid = uid;
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    data.type = EVENT_OPEN;

    bpf_probe_read_user(data.argv, sizeof(data.argv), (void *)args->filename);

    events.perf_submit(args, &data, sizeof(data));
    return 0;
}
"""

b = BPF(text=bpf_text)

# Attach tracepoints


print("K-Guardian: Tracing execve and openat... Press Ctrl-C to stop.")

argv_dict = defaultdict(list)

def print_event(cpu, data, size):
    event = b["events"].event(data)
    ts = datetime.now().strftime("[%Y-%m-%d %H:%M:%S]")
    comm = event.comm.decode('utf-8', errors='ignore')

    if event.type == 0:  # EVENT_ARG
        argv_dict[event.pid].append(event.argv)
    elif event.type == 1:  # EVENT_RET
        cmdline = ' '.join(arg.decode('utf-8', errors='ignore') for arg in argv_dict[event.pid])
        action = "EXEC" if event.retval == 0 else "EXEC (failed)"
        print(f"{ts} | USER: {event.uid} | PID: {event.pid} | COMM: {comm} | ACTION: {action} | CMD: {cmdline}")
        if event.pid in argv_dict:
            del argv_dict[event.pid]
    elif event.type == 2:  # EVENT_OPEN
        filename = event.argv.decode('utf-8', errors='ignore')
        print(f"{ts} | USER: {event.uid} | PID: {event.pid} | COMM: {comm} | ACTION: OPEN | FILE: {filename}")

# Poll perf buffer
while True:
    b["events"].open_perf_buffer(print_event)
    try:
        while True:
            b.perf_buffer_poll()
    except KeyboardInterrupt:
        print("Exiting K-Guardian.")
        exit()