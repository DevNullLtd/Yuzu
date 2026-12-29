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
    result = subprocess.run(args, capture_output=True, timeout=25)
    output = result.stdout.decode("utf-8", "replace").splitlines()
    return [r.split("|") for r in output if r[:1].isdigit() and "|" in r], output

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
        for sock in (listener,client,datagram):
            expected.add((("udp" if sock is datagram else "tcp")+suffix,str(sock.getsockname()[1])))
    rows, _ = capture(f"pid={os.getpid()}")
    assert rows and all(len(r)==18 and int(r[9])==os.getpid() for r in rows)
    actual={(r[3],r[5]) for r in rows}
    print(platform, "snapshot rows",len(rows),"missing fixture sockets",len(expected-actual))
    assert expected <= actual
    assert all(r[7] == "0" for r in rows if r[8] == "LISTEN")
    assert all(r[10]=="stable" and r[11] and r[12] and r[13]==str(os.getppid()) and r[14] for r in rows)
    image=Path(rows[0][15])
    digest=hashlib.sha256(image.read_bytes()).hexdigest()
    assert all(r[16]==digest and r[17]=="snapshot" for r in rows)
    for invalid in ("pid=0","pid=-1","window_ms=5001","window_ms=3ms"):
        bad, messages=capture(invalid)
        assert not bad and any("invalid pid or window_ms" in m for m in messages),invalid
    print("owner, parent, SHA-256, IPv4/IPv6 TCP+UDP and invalid parameters passed")
