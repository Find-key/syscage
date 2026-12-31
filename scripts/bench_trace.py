"""Measure end-to-end trace overhead with a controlled number of real syscalls."""
import argparse
from pathlib import Path
from statistics import median
import subprocess
import tempfile
from time import perf_counter_ns


def measure(command):
    start = perf_counter_ns()
    result = subprocess.run(command, capture_output=True, check=True, timeout=30)
    elapsed = (perf_counter_ns() - start) / 1e6
    if b"probe done" not in result.stdout:
        raise RuntimeError(f"probe did not finish: {command}")
    return elapsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=7)
    parser.add_argument("--binary", type=Path, default=Path("target/release/syscage"))
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    with tempfile.TemporaryDirectory() as tmp:
        probe = str(Path(tmp) / "probe")
        subprocess.run(["cc", "-O2", "-x", "c", "-", "-o", probe], check=True, text=True,
                       input="""
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 2) return 1;
    int count = atoi(argv[1]);
    for (int i = 0; i < count; ++i)
        if (syscall(SYS_getpid) < 0) return 1;
    return write(1, "probe done", 10) != 10;
}
""")
        print(f"Median of {args.runs} runs (ms)")
        print("    calls     direct      trace    trace -t 0")
        for count in (0, 1000, 10000):
            direct = [probe, str(count)]
            trace = [str(args.binary.resolve()), "trace"]
            target = [probe, "--", str(count)]
            commands = [direct, trace + target, trace + ["-t", "0"] + target]
            samples = [[], [], []]
            for command in commands:
                measure(command)
            for run in range(args.runs):
                for i in range(3):
                    index = (run + i) % 3
                    samples[index].append(measure(commands[index]))
            print(f"{count:9d}" + "".join(f"{median(group):11.3f}" for group in samples))


if __name__ == "__main__":
    main()
