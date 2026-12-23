#!/usr/bin/python
#
# probe_write_user  Example of rewriting a syscall argument with bpf_probe_write_user.
#                   For Linux, uses BCC, eBPF. Embedded C.
#
# WARNING: bpf_probe_write_user() is unsafe and meant for experiments.
#
# This example rewrites the path passed to openat(2) from /etc/hosts to
# /etc/hostx. Run this script, then in another shell run:
#     cat /etc/hosts
# The command should fail with "No such file or directory".
#
# REQUIRES: Linux 4.11+ (bpf_probe_write_user and bpf_probe_read_str support).
#
# Licensed under the Apache License, Version 2.0 (the "License")

from __future__ import print_function
from bcc import BPF
from time import sleep

# define BPF program
bpf_text = """
#include <uapi/linux/ptrace.h>

int syscall__openat(struct pt_regs *ctx, int dfd, const char __user *filename,
                    int flags)
{
    char path[11];

    bpf_probe_read_str(path, sizeof(path), filename);
    if (path[0] == '/' && path[1] == 'e' && path[2] == 't' && path[3] == 'c' &&
        path[4] == '/' && path[5] == 'h' && path[6] == 'o' && path[7] == 's' &&
        path[8] == 't' && path[9] == 's' && path[10] == 0) {
        char x = 'x';
        bpf_probe_write_user((char *)filename + 9, &x, 1);
    }
    return 0;
}
"""

# load BPF program
b = BPF(text=bpf_text)
b.attach_kprobe(event=b.get_syscall_fnname("openat"), fn_name="syscall__openat")

print("Tracing openat(2). Rewriting /etc/hosts to /etc/hostx. Hit Ctrl-C to end.")

# sleep until Ctrl-C
try:
    sleep(99999999)
except KeyboardInterrupt:
    pass
