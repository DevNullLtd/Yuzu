"""Native dispatcher smoke test. Run from a configured Yuzu worktree after building processes and plugin-capture."""
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
from contextlib import ExitStack

platform, extension = {"linux": ("linux", "so"), "win32": ("windows", "dll"),
                       "darwin": ("macos", "dylib")}[sys.platform]
build = Path(sys.argv[1] if len(sys.argv) > 1 else "build-" + platform).resolve()
os.environ["PATH"] = str(build / "agents/core") + os.pathsep + os.environ["PATH"]
exe = str(build / "tools/plugin-capture/plugin-capture") + (".exe" if platform == "windows" else "")
command = [exe, str(build / f"agents/plugins/processes/processes.{extension}"), "--os", platform,
           "--host-class", "vm" if platform == "linux" else "bare-metal", "--action", "connections"]

def capture(*params):
    args = command + [item for value in params for item in ("--param",value)]
    result = subprocess.run(args, capture_output=True, timeout=25, check=True)
    output = result.stdout.decode("utf-8", "replace").splitlines()
    return [r.split("|") for r in output if r.startswith("observed|") and "|" in r], output

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

with ExitStack() as stack:
    use = stack.enter_context
    expected = set()
    for af, host, suffix in [(socket.AF_INET,"127.0.0.1",""),(socket.AF_INET6,"::1","6")]:
        listener = use(socket.socket(af))
        listener.bind((host,0))
        listener.listen()
        client = use(socket.create_connection(listener.getsockname()[:2], timeout=5))
        peer = use(listener.accept()[0])
        datagram = use(socket.socket(af,socket.SOCK_DGRAM))
        datagram.bind((host,0))
        expected.add(("tcp"+suffix,host,str(listener.getsockname()[1]),"0","LISTEN"))
        for sock in (client,peer):
            expected.add(("tcp"+suffix,host,str(sock.getsockname()[1]),
                          str(sock.getpeername()[1]),"ESTABLISHED"))
        expected.add(("udp"+suffix,host,str(datagram.getsockname()[1]),"0",""))
    rows, messages = capture(f"pid={os.getpid()}")
    require(any(m.startswith("[result_status] CONSTRAINED / PARTIAL / processes:connections:snapshot")
                for m in messages), "missing partial status")
    require(rows and all(len(r)==18 and int(r[9])==os.getpid() for r in rows), "PID or row width")
    actual={(r[3],r[4],r[5],r[7],r[8] if r[3].startswith("tcp") else "") for r in rows
            if r[7]=="0" or r[6]==r[4]}
    require(expected <= actual, f"missing {expected-actual}")
    image = Path(sys.executable)
    if platform == "macos":
        # Framework Python may re-exec Python.app after launching.
        import ctypes
        buf = ctypes.create_string_buffer(4096)
        size = ctypes.c_uint32(len(buf))
        require(ctypes.CDLL(None)._NSGetExecutablePath(buf, ctypes.byref(size)) == 0,
                "cannot determine the active executable")
        image = Path(os.fsdecode(buf.value))
    digest=hashlib.sha256(image.read_bytes()).hexdigest()
    for r in rows:
        require(r[1]=="snapshot" and r[10]=="stable" and r[11] and r[12] and
                r[13]==str(os.getppid()) and r[14], "owner or parent mismatch")
        require(os.path.samefile(image,r[15]) and r[16]==digest and
                r[17]=="snapshot+partial", "image or coverage mismatch")
    for invalid in ("pid=0","pid=-1","window_ms=5001","window_ms=3ms"):
        bad, messages=capture(invalid)
        require(not bad and any("error|filter_invalid|" + invalid.split("=")[0] in m for m in messages),invalid)
    bad, messages = capture("name=unsupported")
    require(not bad and "error|filter_not_supported|name" in messages, "ignored name filter")
    empty, messages = capture("pid=2147483647")
    require(not empty and any(m.startswith("coverage|partial|") for m in messages),
            "missing empty coverage")
    print(platform, "owner, parent, SHA-256, IPv4/IPv6 TCP+UDP and invalid parameters passed")

    for args in (("history_seconds=0",), ("history_seconds=301",),
                 ("history_seconds=1", "window_ms=1")):
        _, messages = capture(*args)
        require("error|filter_invalid|history_seconds" in messages, "invalid history accepted")
    _, messages = capture("history_seconds=10")
    require("coverage|partial|history+disabled+partial" in messages, "monitor enabled by a read")

    if "--monitor" in sys.argv:
        import time
        probe = str(build / "tools/plugin-capture/check-connection-monitor")
        if platform == "windows":
            probe += ".exe"
        with use(socket.socket()) as server:
            server.bind(("127.0.0.1", 0))
            server.listen()
            server.settimeout(2)
            with subprocess.Popen([probe, command[1], str(server.getsockname()[1])]) as process:
                try:
                    for _ in range(25):
                        time.sleep(0.1)
                        with socket.create_connection(server.getsockname(), timeout=2):
                            server.accept()[0].close()
                    require(process.wait(timeout=20) == 0, "live monitor fixture failed")
                finally:
                    if process.poll() is None:
                        process.kill()
