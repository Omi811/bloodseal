# BloodSeal Linux eBPF LSM Firewall & Flight Recorder (Features #19 & #20)

> **Linux kernel 5.7+ with `CONFIG_BPF_LSM=y` only.** Cannot compile or attach on native Windows.

```sh
# Build on Ubuntu/Debian Linux (requires clang, libbpf-dev, linux-headers)
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c bloodseal_lsm.c -o bloodseal_lsm.o
# Verify & attach via libbpf / bpftool / Rust `aya` loader, then stream ringbuf JSON lines into:
python3 flight_recorder.py events.jsonl ../run_out/audit.jsonl
```
