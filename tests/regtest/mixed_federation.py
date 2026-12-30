"""Check a single mixed 3-of-5 federation against Bitcoin Core regtest."""

from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import time
from types import SimpleNamespace

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils


ROOT, REFERENCE, LEAN, RUST, BITCOIND = map(Path, sys.argv[1:])
sys.path.insert(0, str(REFERENCE / "tests/node"))

import ceremony as ceremony
import journey as journey
import kit
import lifecycle as node
import tls


# These ports are private to the network namespace created by the launcher.
node.port = iter(range(23000, 24000)).__next__
RUST_SPAWN = {0, 1}
HOLD = 15
DURESS = 12
SLACK = 20
RECOVERY_LOCK = 0x00400004
TIMING = {
    "hold_secs": HOLD, "duress_delay_secs": DURESS, "combine_slack_secs": SLACK,
    "epsilon_secs": 0, "delivery_horizon_secs": 5,
}


base_check = node.check_health
SYNC_STATES = {"ready", "stalled", "scanning", "catching_up", "never_synced"}


def check_health(health, locked, wallet=None):
    """The reference kit's check, with `vault_chain_sync` optional: not every build serves it."""
    health = dict(health)
    sync = health.get("vault_chain_sync")
    if "vault_chain_sync" not in node.HEALTH:
        health.pop("vault_chain_sync", None)
    base_check(health, locked, wallet=wallet)
    if sync is not None:
        assert set(sync) == {"state", "percent", "automatic_escape_chain_ready"}, sync
        assert sync["state"] in SYNC_STATES, sync
        assert sync["percent"] is None or type(sync["percent"]) is int and 0 <= sync["percent"] <= 100, sync
        assert sync["automatic_escape_chain_ready"] is (sync["state"] == "ready"), sync


node.check_health = check_health
base_run = kit.run


def confirmed_run(args, stdin=b"", **more):
    """The Rust assembler asks its Operator whether a recovery timelock this short is meant."""
    asked = [str(word) for word in args[1:3]] == ["ceremony", "assemble"]
    return base_run(args, b"yes\n" if asked else stdin, **more)


kit.run = confirmed_run


def chain_sync(ports, rust):
    """Wait for every guardian that reports its cache, and name those that do not."""
    for index, port in enumerate(ports):
        sync = node.read_surface(port, "/healthz").get("vault_chain_sync")
        if sync is None:
            assert index not in rust, "a Rust guardian does not serve vault_chain_sync"
            journey.log(f"Guardian {index} does not serve vault_chain_sync: its cache state is unknown")
            continue
        journey.until(
            lambda: node.read_surface(port, "/healthz")["vault_chain_sync"]["automatic_escape_chain_ready"],
            20, f"guardian {index} to read the vault's coins")
        journey.log(f"Guardian {index} reports a cache at the tip")


class Core(journey.Core):
    def command(self):
        return [str(BITCOIND), f"-datadir={self.path}", "-nosettings"]

    def miner(self):
        self("createwallet", "miner")
        self.address = self("getnewaddress", wallet="miner")
        self.mine(101)
        version = subprocess.check_output([*self.command(), "-version"], text=True).splitlines()[0]
        journey.log(version)


def guardian_command(index, _folder, command):
    if index in RUST_SPAWN:
        return [RUST / "btc-policy-node-rs", "--v2", *command[1:]]
    return command


@contextmanager
def suspended(guardians, members):
    paused = []
    try:
        for index in members:
            child = guardians[index].process
            assert child.poll() is None
            child.send_signal(signal.SIGSTOP)
            pid, status = os.waitpid(child.pid, os.WUNTRACED)
            assert pid == child.pid and os.WIFSTOPPED(status)
            paused.append(child)
        yield
    finally:
        for child in paused:
            child.send_signal(signal.SIGCONT)


def verify_witness(core, vault, txid, coin, expected):
    tx = core("getrawtransaction", txid, True)
    assert tx["confirmations"] >= 1 and len(tx["vin"]) == 1
    vin = tx["vin"][0]
    assert (vin["txid"], vin["vout"]) == coin[:2]
    outputs = [
        node.txout(int(out["value"] * journey.COIN), bytes.fromhex(out["scriptPubKey"]["hex"]))
        for out in tx["vout"]
    ]
    raw, (digest,) = journey.unsigned(vault, [coin], outputs)
    assert node.hash256(raw)[::-1].hex() == txid
    stack = [bytes.fromhex(item) for item in vin["txinwitness"]]
    assert len(stack) == 7 and stack[0] == b"" and stack[5] == b"\x01"
    assert stack[6] == node.witness(vault)
    keys = [
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), bytes.fromhex(row["signing_pubkey"]))
        for row in vault.manifest["nodes"]
    ]
    signed = []
    for signature in stack[1:4]:
        assert signature[-1:] == b"\x01"
        matches = []
        for member, key in enumerate(keys):
            try:
                key.verify(signature[:-1], digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
                matches.append(member)
            except InvalidSignature:
                continue
        assert len(matches) == 1, matches
        signed.extend(matches)
    assert signed == sorted(expected), (signed, expected)


def pending(ports, ids):
    return all(node.read_surface(port, "/pending") == {"pending": ids} for port in ports)


def refusal(vault, port, fields, code, check):
    body = node.signed(vault, "spend", pin=vault.pins[0], **fields)
    return journey.refused(port, body, code, check)


def hot(core, vault, coin, ports, expected, submitter):
    inactive = set(range(5)) - set(expected)
    active = [ports[index] for index in expected]
    primary, txid = journey.psbt(vault, [coin], [
        node.txout(coin[2] - 5000, journey.wpkh(vault.destinations[1])),
    ])
    escape, _ = journey.psbt(vault, [coin], [
        node.txout(coin[2] - 4000, journey.wpkh(vault.destinations[0])),
    ])
    fields = {"primary": primary, "escape": escape}
    with suspended(vault.guardians, inactive):
        expiry = int(time.time()) + HOLD + SLACK + 10
        before = [node.read_surface(port, "/events?since=0") for port in active]
        reply = journey.accepted(ports[submitter], node.signed(vault, "spend", pin=vault.pins[0], expiry=expiry, **fields), HOLD)
        journey.until(lambda: pending(active, [reply["commitment_id"]]), 10, "the three Hot commitments")
        assert all(node.read_surface(port, "/events?since=0") == prior
                   for port, prior in zip(active, before, strict=True))
        journey.health(active, False)
        assert txid not in core.pool()
        journey.until(lambda: txid in core.pool(), HOLD + 20, "mixed Hot quorum broadcast")
        assert core.entered(txid) >= reply["first_seen"] + HOLD
        core.mine()
        verify_witness(core, vault, txid, coin, expected)
        journey.until(lambda: pending(active, []), 15, "Hot commitments to settle")
    # Resumed peers may still have a Carrier from the preceding partition in flight.
    # Let that request expire and give every peer time to catch up before the next quorum.
    time.sleep(max(0, expiry + 1 - time.time()))
    journey.until(lambda: pending(ports, []), 15, "all five guardians to settle after the partition")
    journey.log(f"Hot spend confirmed {txid}, guardian signatures {sorted(expected)}")


def duress(core, vault, coin, ports, initiator):
    events = [node.read_surface(port, "/events?since=0") for port in ports]
    fields, hot_txid, escape = journey.pair(vault, coin, 10_000_000, 4000)
    request = node.signed(vault, "spend", pin=vault.pins[1], **fields)
    reply = journey.accepted(ports[initiator], request, HOLD)
    deadline = reply["first_seen"] + DURESS
    journey.until(lambda: pending(ports, [reply["commitment_id"]]), 8, "cross-implementation Carrier")
    samples = 0
    while time.time() < deadline - 2:
        journey.health(ports, False)
        assert all(node.read_surface(port, "/events?since=0") == prior
                   for port, prior in zip(ports, events, strict=True))
        assert pending(ports, [reply["commitment_id"]])
        assert not ({hot_txid, escape} & core.pool())
        samples += 1
        time.sleep(0.5)
    assert samples > 0
    journey.log(f"Rust guardian {initiator} relayed Duress to all peers, SILENCE at {samples} samples before the horizon")
    journey.wait_lockdown(ports, deadline)
    fresh, _, _ = journey.pair(vault, coin, 1_000_000, 4000)
    for port in ports:
        refusal(vault, port, fresh, "FRAUD_SUSPECTED", "lockdown")
    journey.until(lambda: escape in core.pool(), SLACK, "standalone Escape broadcast")
    assert deadline <= core.entered(escape) <= deadline + SLACK
    assert hot_txid not in core.pool()
    core.mine()
    assert core.confirmed(escape)
    journey.witness_quorum(core, escape, SimpleNamespace(v=vault))
    journey.log(f"All five blocked Hot after Lockdown, Escape confirmed {escape}")


def cold_recovery(core, vault, coin, ports):
    output = node.txout(
        coin[2] - 10_000,
        bytes.fromhex(core("getaddressinfo", core.address, wallet="miner")["scriptPubKey"]),
    )
    raw, (digest,) = journey.unsigned(vault, [coin], [output], RECOVERY_LOCK)
    witness = [b"", *(node.low_s(key, digest) + b"\x01" for key in vault.recovery[::2]),
               b"", node.witness(vault)]
    raw_witness = node.le(len(witness), 1) + b"".join(node.blob(item) for item in witness)
    tx = (raw[:4] + b"\x00\x01" + raw[4:-4] + raw_witness + raw[-4:]).hex()
    txid = node.hash256(raw)[::-1].hex()
    before = core("testmempoolaccept", [tx])[0]
    assert before["txid"] == txid and before["allowed"] is False, before
    assert before["reject-reason"] == "non-BIP68-final", before
    stamp = max(int(time.time()), core("getblockchaininfo")["mediantime"])
    core("setmocktime", stamp + 512 * (RECOVERY_LOCK & 0xffff) + 60)
    try:
        core.mine(11)
    finally:
        core("setmocktime", 0)
    assert core("sendrawtransaction", tx) == txid
    core.mine()
    assert core.confirmed(txid)

    def alerted(port):
        alerts = node.read_surface(port, "/events?since=0")["alerts"]
        return any(alert.get("spend_txid") == txid and alert["kind"] == "RECOVERY_PATH_SPEND"
                   and alert["outpoint"] == f"{coin[0]}:{coin[1]}" for alert in alerts)

    journey.until(lambda: all(alerted(port) for port in ports), 25, "cold recovery watchtower alerts")
    journey.log(f"Cold 2-of-3 recovery refused before BIP68 maturity and confirmed afterward {txid}")


def route_checks(port):
    assert node.request(port, "GET", "/sign")[0] == 405
    assert node.request(port, "POST", "/pending", b"")[0] == 405
    with socket.create_connection(("127.0.0.1", port), timeout=5) as link:
        # The size is rejected before any body can be read.
        link.sendall(b"POST /sign HTTP/1.1\r\nContent-Length: 1048577\r\n\r\n")
        with link.makefile("rb") as response:
            assert response.readline().startswith(b"HTTP/1.1 413 ")
    status, body = node.request(port, "POST", "/channel", b"{}")
    assert status == 400 and json.loads(body) == {"status": "REJECTED", "reason": "MALFORMED_JSON"}


def loopback(core, inventory):
    with node.stopping_guardians():
        folder = ROOT / "ceremony"
        folder.mkdir(mode=0o700)
        ports = [node.port() for _ in range(5)]
        vault = kit.ceremony(
            folder, LEAN / "btc-policy-node", RUST / "btc-policy-operator-rs", inventory,
            ports=ports, backends=[core.backend["rpc_addr"]] * 5, recovery_lock=RECOVERY_LOCK,
            policy=kit.POLICY | TIMING, secrets_for=lambda _: {"auth": core.auth},
            inside=guardian_command,
        )
        kit.run([LEAN / "btc-policy-verify", "verify", vault.sealed])
        # These Rust commands initialize the Lean artifact bridge in their own process.
        env = os.environ | {"LEAN_ABORT_ON_PANIC": "1"}
        # The second one ends with 3, because this run gives it neither of its two proofs.
        for command, status in (([RUST / "btc-policy-verify-rs", "ceremony-v2", vault.sealed], 0),
                                ([RUST / "btc-policy-operator-rs", "backup", "verify", vault.sealed], 3)):
            done = subprocess.run(command, env=env, stdout=subprocess.DEVNULL, timeout=15)
            assert done.returncode == status, (command, done.returncode)
        assert vault.manifest["t"] == 3 and vault.manifest["n"] == 5
        rust = [index for index, g in enumerate(vault.guardians) if g.spawn_index in RUST_SPAWN]
        lean = [index for index in range(5) if index not in rust]
        ports = [ports[g.spawn_index] for g in vault.guardians]
        journey.log(f"Sealed and verified one 3-of-5 vault {vault.manifest['manifest_hash']}, Rust members {rust}, Lean members {lean}")
        # The coverage check conservatively counts retained Escape candidates from
        # prior pairs. The last deposit covers 95% even with both spent inputs counted.
        coins = [core.fund(vault, amount) for amount in (15_000_000, 15_000_000, 800_000_000)]
        core.mine()
        assert all(core.confirmed(coin[0]) for coin in coins)
        journey.log("Confirmed three deposits " + " ".join(f"{txid}:{out}" for txid, out, _ in coins))
        for guardian, config in zip(vault.guardians, vault.configs, strict=True):
            guardian.start(config)
        journey.health(ports, False)
        chain_sync(ports, rust)
        for index in rust:
            route_checks(ports[index])
        hot(core, vault, coins[0], ports, rust + lean[:1], rust[0])
        hot(core, vault, coins[1], ports, rust[:1] + lean[1:], lean[1])
        duress(core, vault, coins[2], ports, rust[0])
        # Escape covers the entire remaining vault. Fund the same descriptor again to
        # exercise recovery independently of any unlocked guardian or pending spend.
        cold = core.fund(vault, 20_000_000)
        core.mine()
        assert core.confirmed(cold[0])
        cold_recovery(core, vault, cold, ports)
        children = [guardian.process for guardian in vault.guardians]
    assert all(child.poll() is not None for child in children)
    return children


def routable(core, inventory):
    """Check F74 on live mixed guardians and prove a signed request relays over TLS."""
    host = "192.0.2.1"
    subprocess.run(["ip", "address", "add", f"{host}/32", "dev", "lo"], check=True, timeout=10)
    folder = ROOT / "routable"
    folder.mkdir(mode=0o700)
    ports = [node.port() for _ in range(5)]
    bearer = ceremony.secret(inventory).hex()
    with node.stopping_guardians():
        vault = kit.ceremony(
            folder, LEAN / "btc-policy-node", LEAN / "btc-policy-operator", inventory,
            ports=ports, backends=[core.backend["rpc_addr"]] * 5, hosts=(host,) * 5,
            recovery_lock=RECOVERY_LOCK, policy=kit.POLICY | TIMING,
            secrets_for=lambda _: {"auth": core.auth, "bearer_hex": bearer},
            inside=guardian_command,
        )
        ports = [ports[g.spawn_index] for g in vault.guardians]
        initiator = next(index for index, g in enumerate(vault.guardians) if g.spawn_index in RUST_SPAWN)
        mh = vault.manifest["manifest_hash"]
        coordinator = tls.Identity(folder, "coordinator-tls", mh, tls.COORDINATOR, vault.coordinator).context()
        stranger = tls.Identity(folder, "stranger-tls", mh, tls.COORDINATOR, ceremony.secret(inventory)).context()

        def connect(index, context=coordinator):
            point = bytes.fromhex(vault.manifest["nodes"][index]["channel_pubkey"])
            return tls.Pinned(host, ports[index], context,
                              lambda cert: len(cert) == 324 and tls.bound(cert, mh, tls.CHANNEL, point))

        coin = core.fund(vault, 80_000_000)
        core.mine()
        for guardian, config in zip(vault.guardians, vault.configs, strict=True):
            guardian.start(config)
        for index in range(5):
            with closing(connect(index)) as connection:
                connection.connect()
                assert connection.sock.version() == "TLSv1.3"
                assert connection.sock.cipher()[0] in {
                    "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"
                }
            assert tls.exchange(connect(index), "GET", "/pending") == (200, b'{"pending":[]}')
        assert tls.exchange(connect(initiator, stranger), "GET", "/healthz") == (401, b"")
        auth = {"Authorization": f"Bearer {bearer}"}
        assert tls.exchange(connect(initiator, stranger), "GET", "/pending", headers=auth)[0] == 200
        address = (host, ports[initiator])
        for context, path in [(stranger, "/sign"), (coordinator, "/channel")]:
            assert tls.dropped(context, address, tls.POST.format(path, "").encode())
        assert tls.dropped(coordinator, address, tls.POST.format("/sign", f"Authorization: Bearer {bearer}\r\n").encode())
        old = tls.context()
        old.minimum_version = ssl.TLSVersion.TLSv1_2
        old.maximum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection(address, timeout=5) as plain:
            try:
                with old.wrap_socket(plain):
                    raise AssertionError("TLS 1.2 reached a routable guardian")
            except ssl.SSLError:
                pass

        fields, txid, _ = journey.pair(vault, coin, 10_000_000, 4000)
        request = node.signed(vault, "spend", pin=vault.pins[0], **fields)
        status, response = tls.exchange(connect(initiator), "POST", "/sign", request)
        assert status == 200 and "accepted" in json.loads(response), response
        commitment = json.loads(response)["accepted"]["commitment_id"]
        journey.until(lambda: all(tls.exchange(connect(i), "GET", "/pending") ==
                                  (200, b'{"pending":["' + commitment.encode() + b'"]}') for i in range(5)),
                      10, "mixed TLS Carrier to reach every peer")
        journey.until(lambda: txid in core.pool(), HOLD + 20, "mixed TLS Hot broadcast")
        core.mine()
        assert core.confirmed(txid)
        journey.witness_quorum(core, txid, SimpleNamespace(v=vault))
        children = [guardian.process for guardian in vault.guardians]
    assert all(child.poll() is not None for child in children)
    journey.log(f"F74 TLS 1.3 bindings, route restrictions and mixed Carrier verified, Hot confirmed {txid}")
    return children


def run():
    inventory = []
    loopback_only = os.environ.get("BTC_POLICY_MIXED_ONLY") == "loopback"
    core = Core(ROOT, inventory)
    with core.running():
        children = [core.child]
        children.extend(loopback(core, inventory))
        if not loopback_only:
            children.extend(routable(core, inventory))
    assert all(child.poll() is not None for child in children)
    journey.log(f"All {len(children) - 1} guardians and bitcoind reaped")


if __name__ == "__main__":
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda number, _: sys.exit(128 + number))
    run()
