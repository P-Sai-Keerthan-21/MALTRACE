"""Run one analyzer in a limited child process.

Parent side: ``run_in_child``. Child side: ``python -m backend.worker <request.json>``.

This contains crashes, runaway memory and hangs in parsers of untrusted data. It is not
a security sandbox: the child runs as the same operating-system user.

The child must not import ``backend.config``, which would read the server's ``.env``.
"""
import json
import logging
import os
import subprocess
import sys
import threading
import traceback
from pathlib import Path

log = logging.getLogger("ps02.worker")

ROOT = Path(__file__).resolve().parent.parent
MAX_RESULT_BYTES = 20 * 1024 * 1024
_EXIT_MEMORY = 3
_INHERITED_VARIABLES = (
    "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "PATH", "PATHEXT", "NUMBER_OF_PROCESSORS", "LANG", "LC_ALL",
)

_running = set()
_running_lock = threading.Lock()


class WorkerError(Exception):
    """The message is safe to show to API clients."""


# ------------------------------------------------------------------------ parent

def _child_environment(work_dir: Path) -> dict:
    """Only what Python needs: no secrets from the server's environment."""
    env = {name: os.environ[name] for name in _INHERITED_VARIABLES if name in os.environ}
    env.update(TEMP=str(work_dir), TMP=str(work_dir), TMPDIR=str(work_dir), PYTHONDONTWRITEBYTECODE="1")
    # run_server.py may add the virtual environment's packages to sys.path itself
    env["PYTHONPATH"] = os.pathsep.join(p for p in sys.path if "site-packages" in p)
    return env


def _kill(process: subprocess.Popen) -> None:
    """End the process and its children (on Windows the venv launcher starts a second one)."""
    if process.poll() is not None:
        return
    if os.name == "nt":
        taskkill = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "taskkill.exe"
        subprocess.run([str(taskkill), "/T", "/F", "/PID", str(process.pid)], capture_output=True)
    else:
        os.killpg(process.pid, 9)
    process.kill()


def terminate_all() -> None:
    with _running_lock:
        processes = list(_running)
    for process in processes:
        _kill(process)


def run_in_child(spec: str, input_path: Path, declared_name: str, options: dict, work_dir: Path,
                 timeout: int, memory_mb: int) -> dict:
    """Run ``spec`` ("module:Class") on a file and return its result."""
    result_path = work_dir / "result.json"
    request_path = work_dir / "request.json"
    request_path.write_text(json.dumps({
        "spec": spec, "input": str(input_path), "declared_name": declared_name, "options": options,
        "memory_mb": memory_mb, "result": str(result_path),
    }), encoding="utf-8")
    output_path = work_dir / "output.log"

    with open(output_path, "wb") as output:
        process = subprocess.Popen(
            [sys.executable, "-m", "backend.worker", str(request_path)], cwd=ROOT,
            env=_child_environment(work_dir), stdin=subprocess.DEVNULL, stdout=output, stderr=output,
            start_new_session=os.name != "nt",
        )
        with _running_lock:
            _running.add(process)
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill(process)
            process.wait(timeout=30)
            raise WorkerError("Analysis exceeded its time limit.") from None
        finally:
            with _running_lock:
                _running.discard(process)

    if process.returncode != 0:
        with open(output_path, "rb") as fh:
            fh.seek(max(0, output_path.stat().st_size - 4000))
            tail = fh.read().decode("utf-8", errors="replace")
        log.error("Worker %s exited with code %s: %s", spec, process.returncode, tail)
        if process.returncode == _EXIT_MEMORY:
            raise WorkerError("Analysis exceeded its memory limit.")
        raise WorkerError("Analysis failed.")
    if not result_path.is_file() or result_path.stat().st_size > MAX_RESULT_BYTES:
        raise WorkerError("Analysis produced no result, or one that is too large.")
    try:
        return json.loads(result_path.read_text(encoding="utf-8"))
    except ValueError:
        raise WorkerError("Analysis produced an unreadable result.") from None


# ------------------------------------------------------------------------- child

def _limit_memory(memory_mb: int) -> None:
    """Cap this process's memory. Raises if the cap cannot be applied."""
    limit = memory_mb * 1024 * 1024
    if os.name != "nt":
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
        return

    import ctypes
    from ctypes import wintypes

    class BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER), ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
            ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD),
        ]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BasicLimits), ("IoInfo", ctypes.c_ulonglong * 6),
            ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]

    info = ExtendedLimits()
    info.BasicLimitInformation.LimitFlags = 0x100          # JOB_OBJECT_LIMIT_PROCESS_MEMORY
    info.ProcessMemoryLimit = limit
    job = kernel32.CreateJobObjectW(None, None)
    if not (job
            and kernel32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info))
            and kernel32.AssignProcessToJobObject(job, kernel32.GetCurrentProcess())):
        raise ctypes.WinError(ctypes.get_last_error())


def main(argv) -> int:
    request = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    try:
        _limit_memory(request["memory_mb"])
        from backend.analyzers import load_spec

        analyzer = load_spec(request["spec"])
        result = analyzer.run(Path(request["input"]), request["declared_name"], request["options"])
        Path(request["result"]).write_text(json.dumps(result), encoding="utf-8")
    except MemoryError:
        return _EXIT_MEMORY
    except Exception:
        traceback.print_exc()
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
