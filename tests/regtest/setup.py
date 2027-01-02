"""Set up live guardians through the coordinator on a fresh Bitcoin Core regtest."""

from contextlib import ExitStack, closing, contextmanager
from hashlib import sha256
import base64
import hmac
import json
import os
from pathlib import Path
from queue import Empty, Queue
import re
import secrets
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
from types import SimpleNamespace
from urllib.request import ProxyHandler, Request, build_opener


REPO = Path(__file__).resolve().parents[2]
SAMPLE = REPO / "crates/policy-operator/tests/data/setup.json"
NORMAL = "normal-regtest-only"
DURESS = "duress-regtest-only"
urlopen = build_opener(ProxyHandler({})).open
CHECK = re.compile(r"[Cc]heck code ([A-Z2-7]{4}(?:-[A-Z2-7]{4}){3})")


def free_port(host="127.0.0.1"):
    with closing(socket.socket()) as listener:
        listener.bind((host, 0))
        return listener.getsockname()[1]


@contextmanager
def child(command, **kwargs):
    proc = subprocess.Popen(command, **kwargs)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(3)
            except subprocess.TimeoutExpired:
                proc.kill()
        proc.wait()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                stream.close()


def lines(stream):
    queue = Queue()

    def collect():
        try:
            for line in stream:
                queue.put(line.rstrip("\n"))
        finally:
            queue.put(None)

    Thread(target=collect, daemon=True).start()
    return queue


def seen(queue, predicate, timeout=60):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            line = queue.get(timeout=max(0, end - time.monotonic()))
        except Empty:
            break
        if line is None:
            break
        if predicate(line):
            return line
    raise AssertionError("the process did not show the expected setup step")


def guardian(stack, binary, endpoint, backend, login, index, *, rust):
    args = ["--v2", "--chain-backend", backend] if rust else ["--backend", backend]
    proc = stack.enter_context(child(
        [binary, *args, "--endpoint", endpoint, "--allow-weak-kdf"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ))
    screen, output = lines(proc.stderr), lines(proc.stdout)
    proc.stdin.write(login + "\n")
    proc.stdin.close()
    code = seen(output, lambda line: line.startswith("btcpolicy1/"))
    # The other implementation shows the configuration on standard output, after its pairing code.
    return SimpleNamespace(process=proc, code=code, screen=screen if rust else output, spawn_index=index, endpoint=endpoint)


def coordinator_key(binary, path):
    made = subprocess.check_output([binary, "key", "new", "--out", path], text=True, timeout=10)
    return made.splitlines()[0].removeprefix("pubkey ")


def configure(binary, key, out, spec, guardians, *, accept=True, read_out=None, umask=0o077):
    """Give the input to --input on an anonymous pipe, and compare live displays before the PINs."""
    spec = spec | {"guardians": [guardian.code for guardian in guardians]}
    source, sink = os.pipe()
    args = [binary, "setup", "--key", key, "--out", out, "--input", f"/proc/self/fd/{source}"]
    if read_out is not None:
        args += ["--read-credential-out", read_out]
    with child(
        args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, pass_fds=(source,), umask=umask,
    ) as proc:
        os.close(source)
        with os.fdopen(sink, "w") as feed:
            json.dump(spec, feed)
        output, screen = lines(proc.stdout), lines(proc.stderr)
        seen(screen, lambda line: "to confirm:" in line)
        proc.stdin.write("yes\n")
        proc.stdin.flush()
        if spec["policy"]["hold_secs"] < spec["policy"]["duress_delay_secs"]:
            seen(screen, lambda line: "Type yes to go on:" in line)
            proc.stdin.write("yes\n")
            proc.stdin.flush()
        shown = []
        def check_line(line):
            shown.append(line)
            return CHECK.fullmatch(line)
        code = CHECK.fullmatch(seen(output, check_line))[1]
        if "older(65536)" in spec["escape_descriptor"]:
            assert "escape descriptor older(65536) enforces no wait" in shown
        for member in guardians:
            assert CHECK.fullmatch(seen(member.screen, CHECK.fullmatch))[1] == code
        warned = []
        seen(screen, lambda line: warned.append(line) or "compare this check code" in line)
        if "older(65536)" in spec["escape_descriptor"]:
            found = "it can be spent without a relative lock of fourteen days"
            assert f"WARNING: mainnet refuses this escape wallet: {found}." in warned
        proc.stdin.write("yes\n" if accept else "no\n")
        proc.stdin.flush()
        if accept:
            proc.stdin.write(f"{NORMAL}\n{NORMAL}\n{DURESS}\n{DURESS}\n")
            proc.stdin.flush()
            seen(output, lambda line: line == "Vault is ready.", timeout=320)
        status = proc.wait(timeout=10)
        assert status == (0 if accept else 1), status
        remaining = []
        while not screen.empty():
            remaining.append(screen.get_nowait() or "")
        stderr = "\n".join(remaining)
        assert NORMAL not in stderr and DURESS not in stderr
        if not accept:
            assert "PIN:" not in stderr and not out.exists()
            return None
    sealed = out / "sealed"
    manifest = json.loads((sealed / "manifest.json").read_text())
    return sealed, manifest


class RpcError(RuntimeError):
    def __init__(self, method, code):
        super().__init__(f"{method}: RPC error {code}")
        self.code = code


def rpc(port, login, method, *params, wallet=None, timeout=10):
    authorization = base64.b64encode(login.encode()).decode()
    path = "" if wallet is None else f"wallet/{wallet}"
    request = Request(
        f"http://127.0.0.1:{port}/{path}",
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
        headers={"Authorization": f"Basic {authorization}", "Content-Type": "application/json"},
    )
    with urlopen(request, timeout=timeout) as reply:
        payload = json.load(reply)
        if error := payload.get("error"):
            raise RpcError(method, error.get("code"))
        return payload["result"]


def wait_core(port, login, proc):
    end = time.monotonic() + 20
    while time.monotonic() < end:
        assert proc.poll() is None, "Bitcoin Core ended before setup"
        try:
            rpc(port, login, "getblockchaininfo")
            return
        except RpcError as error:
            if error.code != -28:
                raise
            time.sleep(0.1)
        except OSError:
            time.sleep(0.1)
    raise AssertionError("Bitcoin Core never started")


def health(endpoint):
    with urlopen(f"http://{endpoint}/healthz", timeout=5) as response:
        return json.load(response)


def run(bin_dir, bitcoind, hosts=None):
    with TemporaryDirectory(prefix="coordinator-regtest-") as temp, ExitStack() as stack:
        folder = Path(temp)
        backend = folder / "core"
        backend.mkdir(mode=0o700)
        port = free_port()
        password = secrets.token_hex(16)
        login = f"regtest-user:{password}"
        salt = secrets.token_hex(16)
        auth = hmac.new(salt.encode(), password.encode(), sha256).hexdigest()
        core = stack.enter_context(child(
            [bitcoind, "-regtest", "-nosettings", f"-datadir={backend}", "-server", "-listen=0",
             "-txindex=1", "-rpcbind=127.0.0.1", f"-rpcport={port}", f"-rpcauth=regtest-user:{salt}${auth}",
             "-printtoconsole=0", "-fallbackfee=0.00002"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
        wait_core(port, login, core)
        rpc(port, login, "createwallet", "miner")
        address = rpc(port, login, "getnewaddress", wallet="miner")
        rpc(port, login, "generatetoaddress", 101, address, timeout=45)
        assert not rpc(port, login, "getblockchaininfo")["initialblockdownload"]
        deadline = time.monotonic() + 10
        while not rpc(port, login, "getindexinfo").get("txindex", {}).get("synced", False):
            assert time.monotonic() < deadline, "the regtest transaction index did not sync"
            time.sleep(0.05)
        operator = bin_dir / "btc-policy-operator-rs"
        key = folder / "coordinator.key"
        public = coordinator_key(operator, key)
        assert key.stat().st_mode & 0o777 == 0o600
        for umask in ((0o777,) if hosts else (0o000, 0o777)):
            with ExitStack() as nodes:
                guardians = [
                    guardian(nodes, bin_dir / "btc-policy-node-rs", f"{host}:{free_port(host)}",
                             f"127.0.0.1:{port}", login, node, rust=True)
                    for node, host in enumerate(hosts or ["127.0.0.1"] * 3)
                ]
                spec = json.loads(SAMPLE.read_text())
                spec.update(network="regtest", read_auth=bool(hosts), coordinator_auth_pubkey=public)
                spec.pop("escape_operator")
                spec["policy"]["max_derivation_index"] = 2
                unlocked = spec["escape_descriptor"].removeprefix("wsh(sortedmulti(2,").removesuffix("))")
                spec["escape_descriptor"] = f"wsh(and_v(v:multi(2,{unlocked}),older(65536)))"
                out = folder / f"vault-{umask:o}"
                if umask == 0:
                    configure(operator, key, out, spec, guardians, accept=False)
                read_out = folder / "read-credentials" if hosts else None
                sealed, manifest = configure(operator, key, out, spec, guardians, read_out=read_out, umask=umask)
                assert manifest["network"] == "regtest" and manifest["n"] == len(guardians)
                if read_out is None:
                    reports = [health(member.endpoint) for member in guardians]
                    attempts = {report["setup_attempt"] for report in reports if report["serving"]}
                    assert len(attempts) == 1 and re.fullmatch("[0-9a-f]{64}", attempts.pop())
                    assert all(report["serving"] for report in reports)
                    bearer_values = []
                else:
                    assert read_out.stat().st_mode & 0o777 == 0o600
                    credentials = read_out.read_text().splitlines()
                    assert len(credentials) == len(guardians)
                    for index, line in enumerate(credentials):
                        assert re.fullmatch(rf"{index} [0-9a-f]{{64}}", line)
                    bearer_values = [line.split()[1] for line in credentials]
                    assert len(set(bearer_values)) == len(guardians)
                    journal = folder / "journal"
                    journal.touch(mode=0o600)
                    result = subprocess.run([operator, "pending", "--sealed", sealed, "--journal", journal,
                                             "--bearers", read_out], capture_output=True, timeout=30)
                    assert result.returncode == 0 and not result.stderr
                    assert all(f"node {node}: pending 0\n".encode() in result.stdout for node in range(len(guardians)))
                expected = {
                    "manifest.json", "descriptor.txt", "wallet-id.txt", "manifest-hash.txt",
                    "coordinator-auth.pubkey", "configuration.toml", "descriptor-backup.json",
                    "backup-index.json",
                }
                assert {path.name for path in sealed.iterdir()} == expected
                for path in [out, *out.rglob("*")]:
                    assert path.stat().st_mode & 0o777 == (0o700 if path.is_dir() else 0o600), path.name
                    if path.is_file():
                        text = path.read_text()
                        assert all(secret not in text for secret in [login, NORMAL, DURESS, *bearer_values])
                        assert all(member.code not in text and member.code.split("/")[3] not in text for member in guardians)
                proof = subprocess.run([operator, "backup", "verify", sealed], capture_output=True, timeout=15)
                assert proof.returncode == 3 and b"backup: INCOMPLETE" in proof.stdout
                assert all(member.process.poll() is None for member in guardians)
    print("REGTEST COORDINATOR SETUP PASS.")


if __name__ == "__main__":
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda number, _: sys.exit(128 + number))
    run(Path(sys.argv[1]), sys.argv[2], sys.argv[3:] or None)
