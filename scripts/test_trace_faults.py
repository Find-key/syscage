"""Optional Linux/glibc smoke tests for trace errors. Requires strace with injection."""
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "target/release/syscage"
    cases = [
        ("wait4:error=EIO:when=1", "failed to wait for child startup"),
        ("ptrace:error=EINVAL:when=3", "failed to fetch syscall info"),
        ("clone3:error=EAGAIN:when=1", "failed to start timeout watchdog"),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "calls"
        for fault, message in cases:
            result = subprocess.run(
                ["strace", "-o", str(log), "-e", "trace=ptrace,clone,clone3,wait4",
                 "-e", f"inject={fault}", binary, "trace", "/bin/echo", "--", "audit_marker"],
                capture_output=True, text=True, timeout=5,
            )
            calls = log.read_text()
            if "(INJECTED)" not in calls:
                raise RuntimeError(f"strace did not inject {fault}. Check strace and libc support.")
            reaped = any("wait4(" in line and ("WIFEXITED" in line or "WIFSIGNALED" in line)
                         for line in calls.splitlines())
            if (result.returncode != 1 or "audit_marker" in result.stdout
                    or message not in result.stderr or not reaped):
                raise RuntimeError(f"{fault}: {result}\n{calls}")
            print(f"PASS {fault}")


if __name__ == "__main__":
    main()
