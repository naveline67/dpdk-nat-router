#!/usr/bin/env python3
"""How the lcores of a running router idle.

    tests/idle-report.py [PID [SECONDS]]       default: the natrouter process, 5 seconds

For each lcore thread of the process, over that time: the processor time it
took, how often it came back from a wait or a sleep (the kernel's count of
the times the thread gave its processor up), and the idle states its
processor was in. A worker that waits for an interrupt comes back about 100
times a second when nothing arrives, one that sleeps between two rounds
about 9500 times (idle-sleep 100), one that polls never and takes 100 %.

Reads /proc and /sys only: no root needed, nothing is changed. The idle
states are those of the whole processor, so anything else that runs on it
counts too.
"""
import glob, os, subprocess, sys, time

LCORE = ("dpdk-worker", "rte-worker", "lcore-worker")


def threads(pid):
    """name -> (thread id, nanoseconds on a processor, voluntary switches, processor)"""
    out = {}
    for task in glob.glob(f"/proc/{pid}/task/*"):
        try:
            name = open(task + "/comm").read().strip()
            if not name.startswith(LCORE):
                continue
            ran = int(open(task + "/schedstat").read().split()[0])
            cpu = int(open(task + "/stat").read().rsplit(") ", 1)[1].split()[36])
            vol = next(int(l.split()[1]) for l in open(task + "/status") if l.startswith("voluntary_ctxt_switches"))
        except (OSError, StopIteration, ValueError, IndexError):
            continue
        out[name] = (os.path.basename(task), ran, vol, cpu)
    return out


def idle_states(cpus):
    """(processor, state name) -> microseconds in it"""
    out = {}
    for cpu in cpus:
        for st in glob.glob(f"/sys/devices/system/cpu/cpu{cpu}/cpuidle/state*"):
            try:
                out[(cpu, open(st + "/name").read().strip())] = int(open(st + "/time").read())
            except (OSError, ValueError):
                pass
    return out


def main():
    args = sys.argv[1:]
    if args and args[0] in ("-h", "--help"):
        print(__doc__.strip()); return 0
    if args:
        pid = args[0]
    else:
        found = subprocess.run(["pidof", "natrouter"], capture_output=True, text=True).stdout.split()
        if len(found) != 1:
            print(f"{len(found)} natrouter processes: give the PID", file=sys.stderr); return 2
        pid = found[0]
    seconds = float(args[1]) if len(args) > 1 else 5.0
    a = threads(pid)
    if not a:
        print(f"process {pid} has no lcore threads (or is not there)", file=sys.stderr); return 1
    cpus = sorted({t[3] for t in a.values()})
    ia, t0 = idle_states(cpus), time.monotonic()
    time.sleep(seconds)
    b = threads(pid)
    ib, span = idle_states(cpus), time.monotonic() - t0
    print(f"lcore threads of process {pid} over {span:.1f} s:")
    print(f"  {'thread':<15} {'cpu':>3}  {'of a core':>9}  {'back from a wait':>16}   idle states of its processor, share of the time")
    for name in sorted(a, key=lambda n: (len(n), n)):
        if name not in b:
            continue
        cpu = a[name][3]
        busy = (b[name][1] - a[name][1]) / 1e9 / span * 100
        back = (b[name][2] - a[name][2]) / span
        states = sorted(((ib[k] - ia[k]) / 1e6 / span * 100, k[1]) for k in ia if k[0] == cpu and k in ib)
        shown = ", ".join(f"{s} {share:.0f} %" for share, s in reversed(states) if share >= 0.5) or "none"
        print(f"  {name:<15} {cpu:>3}  {busy:>7.2f} %  {back:>12.0f} /s   {shown}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
