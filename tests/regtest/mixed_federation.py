"""Check a single mixed 3-of-5 federation against Bitcoin Core regtest."""

from contextlib import ExitStack, closing, contextmanager
import base64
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
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils


ROOT, REFERENCE, LEAN, RUST, BITCOIND = map(Path, sys.argv[1:])
sys.path.insert(0, str(REFERENCE / "tests/node"))

import ceremony as ceremony
import journey as journey
import kit
import lifecycle as node
import tls

sys.path.insert(0, str(Path(__file__).resolve().parent))
from setup import CHECK, DURESS as DURESS_PIN, NORMAL, configure, coordinator_key, guardian, seen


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
    used = health.get("history_used")
    if "history_used" not in node.HEALTH:
        health.pop("history_used", None)
    if used is not None:
        assert type(used) is int and used in (0, 50, 80, 95), used
    base_check(health, locked, wallet=wallet)
    if sync is not None:
        assert set(sync) == {"state", "percent", "automatic_escape_chain_ready"}, sync
        assert sync["state"] in SYNC_STATES, sync
        assert sync["percent"] is None or type(sync["percent"]) is int and 0 <= sync["percent"] <= 100, sync
        assert sync["automatic_escape_chain_ready"] is (sync["state"] == "ready"), sync


node.check_health = check_health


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


def point(secret):
    return ec.derive_private_key(int.from_bytes(secret, "big"), ec.SECP256K1()).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )


def configure_lean(operator, key, out, spec, guardians, *, read_out=None):
    """The same setup by the other coordinator, which takes its answers in advance."""
    spec = spec | {"guardians": [member.code for member in guardians]}
    typed = f"yes\nyes\n{NORMAL}\n{NORMAL}\n{DURESS_PIN}\n{DURESS_PIN}\n".encode()
    done = kit.setup_run(operator, out.parent, key, out, spec, typed, bearer_file=read_out, timeout=320)
    assert done.returncode == 0, done.stderr.decode()[-900:]
    codes = {match[1] for line in done.stdout.decode().splitlines() if (match := CHECK.fullmatch(line))}
    shown = {CHECK.fullmatch(seen(member.screen, CHECK.fullmatch))[1] for member in guardians}
    assert len(codes) == 1 and shown == codes, (codes, shown)
    return out / "sealed", json.loads((out / "sealed/manifest.json").read_text())


def live_setup(stack, folder, core, inventory, ports, host=None, *, lean=False, timing=TIMING):
    operator = LEAN / "btc-policy-operator" if lean else RUST / "btc-policy-operator-rs"
    key_path = folder / "coordinator.key"
    public = coordinator_key(operator, key_path)
    coordinator = bytes.fromhex(key_path.read_text().strip())
    user = ceremony.secret(inventory)
    recovery = [ceremony.secret(inventory) for _ in range(3)]
    escape, hot = (ceremony.destination(inventory, kit.POLICY["max_derivation_index"]) for _ in range(2))
    nodes = [
        guardian(
            stack, (RUST / "btc-policy-node-rs") if index in RUST_SPAWN else (LEAN / "btc-policy-node"),
            f"{host or '127.0.0.1'}:{port}", core.backend["rpc_addr"], base64.b64decode(core.auth).decode(), index,
            rust=index in RUST_SPAWN,
        )
        for index, port in enumerate(ports)
    ]
    spec = {
        "network": "regtest", "coordinator_auth_pubkey": public, "user_pubkey": point(user).hex(),
        "recovery_pubkeys": [point(key).hex() for key in recovery], "recovery_timelock": RECOVERY_LOCK,
        "escape_descriptor": escape.descriptor, "hot_allowlist": [hot.descriptor], "policy": kit.POLICY | timing,
        "read_auth": host is not None,
    }
    read_path = folder / "read-credentials" if host is not None else None
    run_setup = configure_lean if lean else configure
    sealed, manifest = run_setup(operator, key_path, folder / "vault", spec, nodes, read_out=read_path)
    by_endpoint = {member.endpoint: member for member in nodes}
    ordered = [by_endpoint[member["transport_endpoints"][0]] for member in manifest["nodes"]]
    bearers = {
        int(node): value for node, value in
        (line.split(" ") for line in read_path.read_text().splitlines())
    } if read_path is not None else {}
    return SimpleNamespace(
        manifest=manifest, sealed=sealed, guardians=ordered, user=user, recovery=recovery,
        coordinator=coordinator, destinations=(escape, hot), pins=(NORMAL.encode(), DURESS_PIN.encode()),
        bearers=bearers,
    )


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


def other_coordinator(core, inventory):
    """The other coordinator sets up the same mix, and both verifiers accept the set it sealed."""
    with ExitStack() as stack:
        folder = ROOT / "other-coordinator"
        folder.mkdir(mode=0o700)
        ports = [node.port() for _ in range(5)]
        vault = live_setup(stack, folder, core, inventory, ports, lean=True)
        kit.run([LEAN / "btc-policy-verify", "verify", vault.sealed])
        subprocess.run([RUST / "btc-policy-verify-rs", "ceremony-v2", vault.sealed], check=True,
                       env=os.environ | {"LEAN_ABORT_ON_PANIC": "1"}, stdout=subprocess.DEVNULL, timeout=15)
        journey.health([ports[g.spawn_index] for g in vault.guardians], False)
        journey.log(f"The other coordinator set up one 3-of-5 vault {vault.manifest['manifest_hash']}")
        children = [member.process for member in vault.guardians]
    assert all(child.poll() is not None for child in children)
    return children


def refreshes(core, inventory):
    """`SPN-45`: only a pending Spend holds a Refresh off. A refused Spend that reached its quorum does
    not, nor does a settled one, and with the Duress PIN every guardian answers as with the Normal one.

    The Duress delay is far longer than these steps take, so that all of them come before the cutoff."""
    timing = TIMING | {"max_commitment_age_secs": 900, "duress_delay_secs": 900, "hold_secs": 30, "combine_slack_secs": 30,
                       "refresh_min_interval_secs": 60}
    with ExitStack() as stack:
        folder = ROOT / "refreshes"
        folder.mkdir(mode=0o700)
        ports = [node.port() for _ in range(5)]
        vault = live_setup(stack, folder, core, inventory, ports, timing=timing)
        ports = [ports[g.spawn_index] for g in vault.guardians]
        rust = [index for index, g in enumerate(vault.guardians) if g.spawn_index in RUST_SPAWN]
        quorum = rust + [index for index in range(5) if index not in rust][:1]
        normal, pressed = vault.pins
        expiry = int(time.time()) + 590
        coins = [core.fund(vault, amount) for amount in (80_000_000, 81_000_000, 82_000_000, 83_000_000, 84_000_000)]
        core.mine()
        # A Refresh counts its coin's age in the chain's own time, which an earlier step may have moved ahead.
        core("setmocktime", max(int(time.time()), core("getblockchaininfo")["mediantime"]) + 600)
        try:
            core.mine(11)
        finally:
            core("setmocktime", 0)
        chain_sync(ports, rust)

        def paid(coin, fee):
            return journey.psbt(vault, [coin], [node.txout(coin[2] - fee, journey.vault_script(vault))])

        def refresh(coin, name):
            # A fee over the cap is read after the Spends, so its refusal says that none holds a Refresh
            # off. Until the Spend's quorum is known to a guardian, its in-flight marker still does.
            dear, _ = paid(coin, 5_000_000)

            def free(port):
                reply = journey.sign(port, node.signed(vault, "refresh", primary=dear))["refusal"]
                assert reply["code"] in ("REFRESH_SUBORDINATED", "REFRESH_FEE_EXCEEDS_CAP"), reply
                return reply["code"] == "REFRESH_FEE_EXCEEDS_CAP"

            for port in ports:
                journey.until(lambda: free(port), 60, f"the quorum of {name}")
            body, txid = paid(coin, 10_000)
            # These three make a quorum only with both of this implementation's guardians.
            with suspended(vault.guardians, set(range(5)) - set(quorum)):
                ids = {journey.accepted(ports[index], node.signed(vault, "refresh", primary=body, expiry=expiry), 0)
                       ["commitment_id"] for index in quorum}
                journey.until(lambda: txid in core.pool(), timing["combine_slack_secs"], f"the Refresh after {name}")
            assert len(ids) == 1, ids
            core.mine()
            verify_witness(core, vault, txid, coin, quorum)
            journey.health(ports, False)
            journey.log(f"Refresh after {name} accepted and confirmed {txid}")

        def refused(coin, pin):
            fields, _, _ = journey.pair(vault, coin, kit.POLICY["hot_max_per_tx"] + 1, 4000)
            for port in ports:
                journey.refused(port, node.signed(vault, "spend", pin=pin, **fields), "HOT_BUDGET_EXCEEDED")

        refused(coins[0], normal)
        refresh(coins[0], "a refused Spend, Normal PIN")

        fields, txid, _ = journey.pair(vault, coins[1], 10_000_000, 4000)
        hold = timing["hold_secs"]
        reply = journey.accepted(ports[0], node.signed(vault, "spend", pin=normal, expiry=expiry, **fields), hold)
        journey.until(lambda: pending(ports, [reply["commitment_id"]]), 15, "the Spend on every guardian")
        body, _ = paid(coins[2], 10_000)
        for port in ports:
            journey.refused(port, node.signed(vault, "refresh", primary=body), "REFRESH_SUBORDINATED")
        journey.until(lambda: txid in core.pool(), hold + 20, "the Hot broadcast")
        core.mine()
        journey.until(lambda: pending(ports, []), 30, "the Spend to settle")
        refresh(coins[2], "a settled Spend, Normal PIN")

        # A settled Hot caps the cutoff until its window closes (`DUR-13`); after that the whole delay runs.
        time.sleep(max(0, reply["first_seen"] + hold + timing["combine_slack_secs"] + 2 - time.time()))
        for port in ports:
            again = node.signed(vault, "spend", pin=pressed, expiry=expiry, **fields)
            assert journey.accepted(port, again, 0)["commitment_id"] == reply["commitment_id"]
        refresh(coins[3], "a settled Spend, Duress PIN")
        refused(coins[4], pressed)
        refresh(coins[4], "a refused Spend, Duress PIN")
        children = [guardian.process for guardian in vault.guardians]
    assert all(child.poll() is not None for child in children)
    return children


def loopback(core, inventory):
    with ExitStack() as stack:
        folder = ROOT / "loopback"
        folder.mkdir(mode=0o700)
        ports = [node.port() for _ in range(5)]
        vault = live_setup(stack, folder, core, inventory, ports)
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


def routable(core, inventory, *, lean=False):
    """Check F74 on live mixed guardians and prove a signed request relays over TLS."""
    host = "192.0.2.1"
    subprocess.run(["ip", "address", "replace", f"{host}/32", "dev", "lo"], check=True, timeout=10)
    folder = ROOT / f"routable-{'other' if lean else 'own'}"
    folder.mkdir(mode=0o700)
    ports = [node.port() for _ in range(5)]
    with ExitStack() as stack:
        vault = live_setup(stack, folder, core, inventory, ports, host, lean=lean)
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
        for index in range(5):
            with closing(connect(index)) as connection:
                connection.connect()
                assert connection.sock.version() == "TLSv1.3"
                assert connection.sock.cipher()[0] in {
                    "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"
                }
            assert tls.exchange(connect(index), "GET", "/pending") == (200, b'{"pending":[]}')
        assert tls.exchange(connect(initiator, stranger), "GET", "/healthz") == (401, b"")
        bearer = vault.bearers[initiator]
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
    steps = {
        "loopback": lambda: loopback(core, inventory), "refreshes": lambda: refreshes(core, inventory),
        "other": lambda: other_coordinator(core, inventory), "routable": lambda: routable(core, inventory),
        "routable-other": lambda: routable(core, inventory, lean=True),
    }
    wanted = os.environ.get("BTC_POLICY_MIXED_ONLY", " ".join(steps)).split()
    core = Core(ROOT, inventory)
    with core.running():
        children = [core.child]
        for name in wanted:
            children.extend(steps[name]())
    assert all(child.poll() is not None for child in children)
    journey.log(f"All {len(children) - 1} guardians and bitcoind reaped")


if __name__ == "__main__":
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda number, _: sys.exit(128 + number))
    run()
