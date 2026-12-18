#!/usr/bin/env python3

# Copyright (C) 2026 Open Information Security Foundation
#
# Permission is hereby granted, free of charge, to any person
# obtaining a copy of this software and associated documentation files
# (the "Software"), to deal in the Software without restriction,
# including without limitation the rights to use, copy, modify, merge,
# publish, distribute, sublicense, and/or sell copies of the Software,
# and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

from __future__ import annotations

import argparse
import copy
import fcntl
import glob
import ipaddress
import os
import platform
import re
import shlex
import signal
import stat
import string
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

import tempfile
import threading
import time
from collections import namedtuple
from dataclasses import dataclass
from typing import IO

import yaml

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
VERIFY_DIR = os.path.dirname(SCRIPT_DIR)
if VERIFY_DIR not in sys.path:
    sys.path.insert(0, VERIFY_DIR)

from lib.common import (
    FilterCheck,
    ShellCheck,
    StatsCheck,
    UnsatisfiedRequirementError,
    check_required_commands as check_common_required_commands,
    check_requires as check_common_requires,
    check_skip as check_common_skip,
)

CLIENT_NS = "client0"
SERVER_NS = "server0"
DUT_NS = "dut"

MTU = "1500"

CLIENT_IF = "client"
SERVER_IF = "server"
DUT_CLIENT_IF = "client0"
DUT_SERVER_IF = "server0"
DUT_BRIDGE_IF = "br0"

TMP_CLIENT_IF = "sv-ptp-client"
TMP_SERVER_IF = "sv-ptp-server"
TMP_DUT_CLIENT_IF = "sv-ptp-client0"
TMP_DUT_SERVER_IF = "sv-ptp-server0"

L2_CLIENT_IP = "10.200.0.2/24"
L2_SERVER_IP = "10.200.0.1/24"

NFQ_CLIENT_IP = "10.200.1.2/24"
NFQ_DUT_CLIENT_IP = "10.200.1.254/24"
NFQ_SERVER_IP = "10.200.0.1/24"
NFQ_DUT_SERVER_IP = "10.200.0.254/24"
NFQ_CLIENT_GW = "10.200.1.254"
NFQ_SERVER_GW = "10.200.0.254"
NFQ_QUEUE_NUM = "0"

ALL_NAMESPACES = (CLIENT_NS, SERVER_NS, DUT_NS)
ROOT_LINKS = (TMP_CLIENT_IF, TMP_SERVER_IF, TMP_DUT_CLIENT_IF, TMP_DUT_SERVER_IF)
ENVIRONMENTS = ("inline", "tap", "nfq")

verbose = False
base_suricata_config = None
suricata_config_cache = {}

RUNNER_RUNTIME_DIR = "/run/suricata-verify-live"
RUNNER_LOCK_PATH = os.path.join(RUNNER_RUNTIME_DIR, "runner.lock")


BOND_MODES = {
    "balance-rr",
    "active-backup",
    "balance-xor",
    "broadcast",
    "802.3ad",
    "balance-tlb",
    "balance-alb",
}


@dataclass(frozen=True)
class TopologyNetwork:
    client: str
    server: str
    bond: bool
    bond_mode: str | None


@dataclass(frozen=True)
class TestTopology:
    mtu: int
    networks: tuple[TopologyNetwork, ...]


def parse_topology(
    config: dict, environment: str, path: str = "test.yaml"
) -> TestTopology | None:
    """Parse the optional custom inline topology from a test definition."""
    raw = config.get("topology")
    if raw is None:
        return None
    if environment != "inline":
        raise ValueError(f'{path}: custom "topology" is only supported in the inline environment')
    if not isinstance(raw, dict):
        raise ValueError(f'{path}: "topology" must be a mapping')

    unknown = set(raw) - {"mtu", "networks"}
    if unknown:
        raise ValueError(
            f"{path}: unknown topology key(s): {', '.join(sorted(map(str, unknown)))}"
        )

    mtu = raw.get("mtu", 1500)
    if not isinstance(mtu, int) or isinstance(mtu, bool) or not 68 <= mtu <= 65535:
        raise ValueError(f'{path}: topology "mtu" must be an integer from 68 to 65535')

    raw_networks = raw.get("networks")
    if not isinstance(raw_networks, list) or not raw_networks:
        raise ValueError(f'{path}: topology "networks" must contain at least one entry')

    networks = []
    for index, raw_network in enumerate(raw_networks):
        prefix = f'{path}: topology network {index}'
        if not isinstance(raw_network, dict):
            raise ValueError(f"{prefix} must be a mapping")
        unknown = set(raw_network) - {"client", "server", "bond", "bond-mode"}
        if unknown:
            raise ValueError(
                f"{prefix} has unknown key(s): {', '.join(sorted(map(str, unknown)))}"
            )
        if "client" not in raw_network or "server" not in raw_network:
            raise ValueError(f'{prefix} requires explicit "client" and "server" CIDRs')
        bond = raw_network.get("bond", False)
        if not isinstance(bond, bool):
            raise ValueError(f'{prefix} "bond" must be true or false')
        bond_mode = raw_network.get("bond-mode")
        if bond:
            if bond_mode not in BOND_MODES:
                modes = ", ".join(sorted(BOND_MODES))
                raise ValueError(
                    f'{prefix} "bond-mode" must be present and one of: {modes}'
                )
        elif bond_mode is not None:
            raise ValueError(f'{prefix} "bond-mode" requires "bond: true"')
        try:
            client = ipaddress.ip_interface(raw_network["client"])
            server = ipaddress.ip_interface(raw_network["server"])
        except (TypeError, ValueError) as err:
            raise ValueError(f"{prefix} has an invalid CIDR: {err}") from err
        if client.version != 4 or server.version != 4:
            raise ValueError(f"{prefix} only supports IPv4 CIDRs")
        if client.network != server.network:
            raise ValueError(f"{prefix} client and server must be in the same subnet")
        if client.ip == server.ip:
            raise ValueError(f"{prefix} client and server addresses must differ")

        for iface in (f"client{index}-b", f"server{index}-b"):
            if len(iface) > 15:
                raise ValueError(f"{prefix} would create an interface name longer than 15 characters")
        networks.append(
            TopologyNetwork(
                client=str(client),
                server=str(server),
                bond=bond,
                bond_mode=bond_mode,
            )
        )

    return TestTopology(mtu=mtu, networks=tuple(networks))


class RunnerLock:
    """Non-blocking process lock for the shared live-test namespaces."""

    def __init__(self, path: str = RUNNER_LOCK_PATH) -> None:
        self.path = path
        self.file = None

    def _open(self):
        runtime_dir, filename = os.path.split(self.path)
        if not runtime_dir or not filename:
            raise RuntimeError(f"invalid runner lock path: {self.path}")

        try:
            os.mkdir(runtime_dir, mode=0o700)
        except FileExistsError:
            pass

        dir_flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
        try:
            dir_fd = os.open(runtime_dir, dir_flags)
        except OSError as err:
            raise RuntimeError(
                f"unable to safely open runner runtime directory {runtime_dir}: {err}"
            ) from err

        lock_fd = None
        try:
            dir_stat = os.fstat(dir_fd)
            if dir_stat.st_uid != os.geteuid():
                raise RuntimeError(
                    f"runner runtime directory is not owned by uid {os.geteuid()}: "
                    f"{runtime_dir}"
                )
            if stat.S_IMODE(dir_stat.st_mode) != 0o700:
                raise RuntimeError(
                    f"runner runtime directory permissions are not 0700: {runtime_dir}"
                )

            lock_flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW
            try:
                lock_fd = os.open(filename, lock_flags, 0o600, dir_fd=dir_fd)
            except OSError as err:
                raise RuntimeError(
                    f"unable to safely open runner lock {self.path}: {err}"
                ) from err
        finally:
            os.close(dir_fd)

        try:
            lock_stat = os.fstat(lock_fd)
            if not stat.S_ISREG(lock_stat.st_mode):
                raise RuntimeError(f"runner lock is not a regular file: {self.path}")
            if lock_stat.st_uid != os.geteuid():
                raise RuntimeError(
                    f"runner lock is not owned by uid {os.geteuid()}: {self.path}"
                )
            if stat.S_IMODE(lock_stat.st_mode) != 0o600:
                raise RuntimeError(
                    f"runner lock permissions are not 0600: {self.path}"
                )
            if lock_stat.st_nlink != 1:
                raise RuntimeError(
                    f"runner lock has an unexpected link count: {self.path}"
                )
            return os.fdopen(lock_fd, "r+", encoding="utf-8")
        except Exception:
            os.close(lock_fd)
            raise

    def __enter__(self):
        self.file = self._open()
        try:
            fcntl.flock(self.file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.file.seek(0)
            holder = self.file.read().strip()
            print(
                "ERROR: another live test runner is already active",
                file=sys.stderr,
            )
            print(f"Lock file: {self.path}", file=sys.stderr)
            if holder:
                print(holder, file=sys.stderr)
            self.file.close()
            sys.exit(1)
        except Exception:
            self.file.close()
            self.file = None
            raise

        self.file.seek(0)
        self.file.truncate()
        self.file.write(f"pid: {os.getpid()}\n")
        self.file.write(f"cwd: {os.getcwd()}\n")
        self.file.write(f"cmd: {shlex.join(sys.argv)}\n")
        self.file.flush()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.file is None:
            return
        self.file.seek(0)
        self.file.truncate()
        fcntl.flock(self.file, fcntl.LOCK_UN)
        self.file.close()
        self.file = None


def configure_script_env() -> None:
    """Expose helper binaries to client/server scripts via environment variables."""
    cwd = os.getcwd()
    candidates = [
        os.path.join(cwd, "rust", "target", "debug", "suricatasc"),
        os.path.join(cwd, "rust", "target", "release", "suricatasc"),
    ]
    for candidate in candidates:
        if os.path.isfile(candidate):
            os.environ["SURICATASC"] = os.path.realpath(candidate)
            return
    os.environ.pop("SURICATASC", None)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Live verification test runner.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="show Suricata stdout/stderr output",
    )

    parser.add_argument(
        "--environment",
        choices=list(ENVIRONMENTS),
        help="only run tests for this environment",
    )
    parser.add_argument(
        "--exact",
        action="store_true",
        help="use supplied names as exact matches",
    )
    parser.add_argument(
        "--skip-tests",
        metavar="PATTERNS",
        help="skip tests matching a comma-separated list of patterns",
    )
    parser.add_argument(
        "patterns",
        nargs="*",
        default=[],
        help="only run tests whose names match these patterns",
    )

    return parser


def need_root() -> None:
    if os.geteuid() == 0:
        return
    print(
        "ERROR: this script must be run as root. Use: sudo run.py ...",
        file=sys.stderr,
    )
    sys.exit(1)


def need_cmd(cmd: str) -> None:
    if shutil.which(cmd) is None:
        print(f"ERROR: missing command: {cmd}", file=sys.stderr)
        sys.exit(1)


def run(
    cmd: list[str], *, quiet: bool = False, capture: bool = False
) -> subprocess.CompletedProcess[str]:
    kwargs: dict[str, object] = {
        "check": True,
        "universal_newlines": True,
    }
    if quiet:
        kwargs["stdout"] = subprocess.DEVNULL
        kwargs["stderr"] = subprocess.DEVNULL
    elif capture:
        kwargs["stdout"] = subprocess.PIPE
        kwargs["stderr"] = subprocess.PIPE
    return subprocess.run(cmd, **kwargs)


def run_quiet(cmd: list[str]) -> None:
    subprocess.run(
        cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False
    )


def ns_exec(
    ns: str, cmd: list[str], *, quiet: bool = False, capture: bool = False
) -> subprocess.CompletedProcess[str]:
    return run(["ip", "netns", "exec", ns, *cmd], quiet=quiet, capture=capture)


def ns_run_quiet(ns: str, cmd: list[str]) -> None:
    run_quiet(["ip", "netns", "exec", ns, *cmd])


def netns_exists(ns: str) -> bool:
    result = run(["ip", "netns", "list"], capture=True)
    for line in result.stdout.splitlines():
        parts = line.split()
        if parts and parts[0] == ns:
            return True
    return False


def kill_ns_processes(ns: str) -> None:
    if not netns_exists(ns):
        return

    result = run(["ip", "netns", "pids", ns], capture=True)
    pids = [pid for pid in result.stdout.split() if pid.isdigit()]
    if not pids:
        return

    run_quiet(["kill", *pids])
    time.sleep(0.1)

    result = run(["ip", "netns", "pids", ns], capture=True)
    pids = [pid for pid in result.stdout.split() if pid.isdigit()]
    if pids:
        run_quiet(["kill", "-9", *pids])


def disable_offloads(ns: str, iface: str) -> None:
    for feature in ("rx", "tx", "tso", "gro", "lro", "gso", "sg", "rxvlan", "txvlan"):
        ns_run_quiet(ns, ["ethtool", "-K", iface, feature, "off"])


def disable_ipv6_autoconfiguration(ns: str) -> None:
    """Keep IPv6 available while suppressing automatic discovery traffic."""
    for setting in (
        "addr_gen_mode=1",
        "autoconf=0",
        "accept_ra=0",
        "router_solicitations=0",
    ):
        ns_exec(
            ns,
            ["sysctl", "-w", f"net.ipv6.conf.default.{setting}"],
            quiet=True,
        )


def setup_namespaces() -> None:
    for ns in ALL_NAMESPACES:
        run(["ip", "netns", "add", ns])
        run(["ip", "-n", ns, "link", "set", "lo", "up"])
        ns_exec(
            ns, ["sysctl", "-w", "net.ipv4.ping_group_range=0 2147483647"], quiet=True
        )
        disable_ipv6_autoconfiguration(ns)


def setup_links() -> None:
    run(
        [
            "ip",
            "link",
            "add",
            TMP_CLIENT_IF,
            "type",
            "veth",
            "peer",
            "name",
            TMP_DUT_CLIENT_IF,
        ]
    )
    run(
        [
            "ip",
            "link",
            "add",
            TMP_SERVER_IF,
            "type",
            "veth",
            "peer",
            "name",
            TMP_DUT_SERVER_IF,
        ]
    )

    run(["ip", "link", "set", TMP_CLIENT_IF, "netns", CLIENT_NS])
    run(["ip", "link", "set", TMP_SERVER_IF, "netns", SERVER_NS])
    run(["ip", "link", "set", TMP_DUT_CLIENT_IF, "netns", DUT_NS])
    run(["ip", "link", "set", TMP_DUT_SERVER_IF, "netns", DUT_NS])

    run(["ip", "-n", CLIENT_NS, "link", "set", TMP_CLIENT_IF, "name", CLIENT_IF])
    run(["ip", "-n", SERVER_NS, "link", "set", TMP_SERVER_IF, "name", SERVER_IF])
    run(["ip", "-n", DUT_NS, "link", "set", TMP_DUT_CLIENT_IF, "name", DUT_CLIENT_IF])
    run(["ip", "-n", DUT_NS, "link", "set", TMP_DUT_SERVER_IF, "name", DUT_SERVER_IF])

    for ns, iface in (
        (CLIENT_NS, CLIENT_IF),
        (SERVER_NS, SERVER_IF),
        (DUT_NS, DUT_CLIENT_IF),
        (DUT_NS, DUT_SERVER_IF),
    ):
        run(["ip", "-n", ns, "link", "set", iface, "mtu", MTU])


def bring_up_interface(ns: str, iface: str) -> None:
    disable_offloads(ns, iface)
    ns_exec(ns, ["ip", "link", "set", iface, "up"])


def add_address(ns: str, iface: str, cidr: str) -> None:
    ns_exec(ns, ["ip", "addr", "add", cidr, "dev", iface])


def replace_default_route(ns: str, via: str) -> None:
    ns_exec(ns, ["ip", "route", "replace", "default", "via", via])


def topology_namespaces(topology: TestTopology) -> tuple[str, ...]:
    namespaces = []
    for index in range(len(topology.networks)):
        namespaces.extend((f"client{index}", f"server{index}"))
    namespaces.append(DUT_NS)
    return tuple(namespaces)


def topology_root_links(topology: TestTopology) -> tuple[str, ...]:
    links = []
    for index, network in enumerate(topology.networks):
        members = "ab" if network.bond else "a"
        for member in members:
            links.extend(
                (
                    f"vc{index}{member}",
                    f"vdc{index}{member}",
                    f"vs{index}{member}",
                    f"vds{index}{member}",
                )
            )
    return tuple(links)


def setup_topology_namespaces(topology: TestTopology) -> None:
    for ns in topology_namespaces(topology):
        run(["ip", "netns", "add", ns])
        run(["ip", "-n", ns, "link", "set", "lo", "up"])
        ns_exec(
            ns, ["sysctl", "-w", "net.ipv4.ping_group_range=0 2147483647"], quiet=True
        )
        disable_ipv6_autoconfiguration(ns)


def setup_topology_side(
    index: int, side: str, network: TopologyNetwork, mtu: int
) -> None:
    endpoint_ns = f"{side}{index}"
    endpoint_if = side
    dut_if = f"{side}{index}"
    members = "ab" if network.bond else "a"

    for member in members:
        root_endpoint = f"v{side[0]}{index}{member}"
        root_dut = f"vd{side[0]}{index}{member}"
        run(
            [
                "ip", "link", "add", root_endpoint, "type", "veth",
                "peer", "name", root_dut,
            ]
        )
        run(["ip", "link", "set", root_endpoint, "netns", endpoint_ns])
        run(["ip", "link", "set", root_dut, "netns", DUT_NS])

        endpoint_member = f"{side}-{member}" if network.bond else endpoint_if
        dut_member = f"{dut_if}-{member}" if network.bond else dut_if
        run(["ip", "-n", endpoint_ns, "link", "set", root_endpoint, "name", endpoint_member])
        run(["ip", "-n", DUT_NS, "link", "set", root_dut, "name", dut_member])
        run(["ip", "-n", endpoint_ns, "link", "set", endpoint_member, "mtu", str(mtu)])
        run(["ip", "-n", DUT_NS, "link", "set", dut_member, "mtu", str(mtu)])

    if network.bond:
        for ns, bond_if, member_prefix in (
            (endpoint_ns, endpoint_if, side),
            (DUT_NS, dut_if, dut_if),
        ):
            assert network.bond_mode is not None
            ns_exec(
                ns,
                [
                    "ip",
                    "link",
                    "add",
                    bond_if,
                    "type",
                    "bond",
                    "mode",
                    network.bond_mode,
                ],
            )
            ns_exec(ns, ["ip", "link", "set", bond_if, "mtu", str(mtu)])
            for member in members:
                member_if = f"{member_prefix}-{member}"
                ns_exec(ns, ["ip", "link", "set", member_if, "master", bond_if])
                ns_exec(ns, ["ip", "link", "set", member_if, "up"])


def inline_topology_up(topology: TestTopology) -> None:
    do_down(topology=topology)
    setup_topology_namespaces(topology)
    for index, network in enumerate(topology.networks):
        setup_topology_side(index, "client", network, topology.mtu)
        setup_topology_side(index, "server", network, topology.mtu)
        add_address(f"client{index}", CLIENT_IF, network.client)
        add_address(f"server{index}", SERVER_IF, network.server)
        for ns, iface in (
            (f"client{index}", CLIENT_IF),
            (f"server{index}", SERVER_IF),
            (DUT_NS, f"client{index}"),
            (DUT_NS, f"server{index}"),
        ):
            bring_up_interface(ns, iface)


def setup_common_topology() -> None:
    do_down()
    setup_namespaces()
    setup_links()


def inline_up() -> None:
    setup_common_topology()

    add_address(CLIENT_NS, CLIENT_IF, L2_CLIENT_IP)
    add_address(SERVER_NS, SERVER_IF, L2_SERVER_IP)

    bring_up_interface(CLIENT_NS, CLIENT_IF)
    bring_up_interface(SERVER_NS, SERVER_IF)
    bring_up_interface(DUT_NS, DUT_CLIENT_IF)
    bring_up_interface(DUT_NS, DUT_SERVER_IF)

def setup_tap_bridge() -> None:
    ns_exec(DUT_NS, ["ip", "link", "add", "name", DUT_BRIDGE_IF, "type", "bridge"])
    ns_exec(DUT_NS, ["ip", "link", "set", DUT_CLIENT_IF, "master", DUT_BRIDGE_IF])
    ns_exec(DUT_NS, ["ip", "link", "set", DUT_SERVER_IF, "master", DUT_BRIDGE_IF])
    ns_exec(DUT_NS, ["ip", "link", "set", DUT_BRIDGE_IF, "up"])


def tap_up() -> None:
    setup_common_topology()

    add_address(CLIENT_NS, CLIENT_IF, L2_CLIENT_IP)
    add_address(SERVER_NS, SERVER_IF, L2_SERVER_IP)

    setup_tap_bridge()

    bring_up_interface(CLIENT_NS, CLIENT_IF)
    bring_up_interface(SERVER_NS, SERVER_IF)
    bring_up_interface(DUT_NS, DUT_CLIENT_IF)
    bring_up_interface(DUT_NS, DUT_SERVER_IF)

def setup_nfq_iptables() -> None:
    ns_exec(DUT_NS, ["iptables", "-F"])
    ns_exec(DUT_NS, ["iptables", "-P", "FORWARD", "DROP"])
    ns_exec(
        DUT_NS,
        [
            "iptables",
            "-A",
            "FORWARD",
            "-i",
            DUT_CLIENT_IF,
            "-o",
            DUT_SERVER_IF,
            "-j",
            "NFQUEUE",
            "--queue-num",
            NFQ_QUEUE_NUM,
        ],
    )
    ns_exec(
        DUT_NS,
        [
            "iptables",
            "-A",
            "FORWARD",
            "-i",
            DUT_CLIENT_IF,
            "-o",
            DUT_SERVER_IF,
            "-j",
            "ACCEPT",
        ],
    )
    ns_exec(
        DUT_NS,
        [
            "iptables",
            "-A",
            "FORWARD",
            "-i",
            DUT_SERVER_IF,
            "-o",
            DUT_CLIENT_IF,
            "-j",
            "NFQUEUE",
            "--queue-num",
            NFQ_QUEUE_NUM,
        ],
    )
    ns_exec(
        DUT_NS,
        [
            "iptables",
            "-A",
            "FORWARD",
            "-i",
            DUT_SERVER_IF,
            "-o",
            DUT_CLIENT_IF,
            "-j",
            "ACCEPT",
        ],
    )


def nfq_up() -> None:
    setup_common_topology()

    add_address(CLIENT_NS, CLIENT_IF, NFQ_CLIENT_IP)
    add_address(SERVER_NS, SERVER_IF, NFQ_SERVER_IP)
    add_address(DUT_NS, DUT_CLIENT_IF, NFQ_DUT_CLIENT_IP)
    add_address(DUT_NS, DUT_SERVER_IF, NFQ_DUT_SERVER_IP)

    bring_up_interface(CLIENT_NS, CLIENT_IF)
    bring_up_interface(SERVER_NS, SERVER_IF)
    bring_up_interface(DUT_NS, DUT_CLIENT_IF)
    bring_up_interface(DUT_NS, DUT_SERVER_IF)

    replace_default_route(CLIENT_NS, NFQ_CLIENT_GW)
    replace_default_route(SERVER_NS, NFQ_SERVER_GW)

    ns_exec(DUT_NS, ["sysctl", "-w", "net.ipv4.ip_forward=1"], quiet=True)
    setup_nfq_iptables()

def framework_namespaces(topology: TestTopology | None = None) -> tuple[str, ...]:
    """Return expected and existing namespaces reserved by the live runner."""
    namespaces = set(ALL_NAMESPACES)
    if topology:
        namespaces.update(topology_namespaces(topology))

    result = run(["ip", "netns", "list"], capture=True)
    for line in result.stdout.splitlines():
        parts = line.split()
        if parts and re.fullmatch(r"(?:client|server)\d+|dut", parts[0]):
            namespaces.add(parts[0])
    return tuple(sorted(namespaces))


def framework_root_links(topology: TestTopology | None = None) -> tuple[str, ...]:
    """Return expected and existing root links reserved by the live runner."""
    links = set(ROOT_LINKS)
    if topology:
        links.update(topology_root_links(topology))

    for link in os.listdir("/sys/class/net"):
        if re.fullmatch(r"v(?:d)?[cs]\d+[ab]", link):
            links.add(link)
    return tuple(sorted(links))


def do_down(*, topology: TestTopology | None = None) -> None:
    namespaces = framework_namespaces(topology)
    root_links = framework_root_links(topology)

    for ns in namespaces:
        kill_ns_processes(ns)

    for link in root_links:
        run_quiet(["ip", "link", "del", link])

    for ns in namespaces:
        run_quiet(["ip", "netns", "del", ns])

UP_FUNCS = {
    "nfq": nfq_up,
    "inline": inline_up,
    "tap": tap_up,
}

SURICATA_READY_MARKER = "Engine started"


def render_test_include(test_dir: str, output_dir: str) -> str | None:
    """Render test include.yaml into the output directory, if present."""
    src = os.path.join(test_dir, "include.yaml")
    if not os.path.isfile(src):
        return None

    with open(src, encoding="utf-8") as f:
        content = f.read()

    content = content.replace("${TESTDIR}", os.path.realpath(test_dir))
    content = content.replace("${OUTDIR}", os.path.realpath(output_dir))

    dst = os.path.join(output_dir, "include.yaml")
    with open(dst, "w", encoding="utf-8") as f:
        f.write(content)
    return dst


def get_include_args(test_include: str | None = None) -> list[str]:
    """Return Suricata --include args for the selected test."""
    args = []
    if test_include:
        args += ["--include", os.path.realpath(test_include)]
    return args


def build_test_env(test_dir: str, output_dir: str) -> dict[str, str]:
    """Return the standard environment exposed to test scripts and checks."""
    env = os.environ.copy()
    env["SRCDIR"] = os.getcwd()
    env["TZ"] = "UTC"
    env["TESTDIR"] = os.path.realpath(test_dir)
    env["TEST_DIR"] = env["TESTDIR"]
    env["OUTDIR"] = os.path.realpath(output_dir)
    env["OUTPUT_DIR"] = env["OUTDIR"]
    return env


def get_test_args(
    config: dict, test_dir: str | None = None, output_dir: str | None = None
) -> list[str]:
    """Return Suricata CLI args from test.yaml."""
    raw_args = config.get("args", [])
    if raw_args is None:
        return []
    if not isinstance(raw_args, list):
        raise ValueError('test.yaml "args" must be an array')

    substitutions = {"SRCDIR": os.getcwd()}
    if test_dir:
        substitutions["TESTDIR"] = os.path.realpath(test_dir)
        substitutions["TEST_DIR"] = substitutions["TESTDIR"]
    if output_dir:
        substitutions["OUTDIR"] = os.path.realpath(output_dir)
        substitutions["OUTPUT_DIR"] = substitutions["OUTDIR"]

    args: list[str] = []
    for arg in raw_args:
        if not isinstance(arg, str):
            raise ValueError('test.yaml "args" entries must be strings')
        rendered = string.Template(arg).safe_substitute(substitutions)
        args.extend(shlex.split(rendered))
    return args


def has_suricata_runmode_arg(args: list[str]) -> bool:
    """Return true if args select a Suricata capture/runmode."""
    for arg in args:
        if arg in ("--af-packet", "--pcap", "--dpdk", "-q", "--unix-socket"):
            return True
        if arg.startswith("--af-packet=") or arg.startswith("--pcap="):
            return True
    return False


def start_suricata(
    environment: str,
    script_dir: str,
    test_dir: str,
    output_dir: str,
    config: dict,
    test_include: str | None = None,
) -> subprocess.Popen[str]:
    """Start Suricata in the DUT namespace and return the Popen handle."""
    cwd = os.getcwd()
    suricata_bin = os.path.join(cwd, "src", "suricata")
    suricata_yaml = os.path.join(cwd, "suricata.yaml")

    cmd = [
        "ip",
        "netns",
        "exec",
        DUT_NS,
        suricata_bin,
        "-c",
        suricata_yaml,
        *get_include_args(test_include),
        "-l",
        output_dir,
        "--set",
        f"unix-command.filename={os.path.join(output_dir, 'suricata.socket')}",
        "--set",
        f"classification-file={os.path.join(cwd, 'etc', 'classification.config')}",
        "--set",
        "reference-config-file=./etc/reference.config",
        "--set",
        "threshold-file=./threshold.config",
    ]

    if environment not in UP_FUNCS:
        raise ValueError(f"start_suricata: unsupported environment '{environment}'")

    test_args = get_test_args(config, test_dir, output_dir)
    if not has_suricata_runmode_arg(test_args):
        raise ValueError(
            'test.yaml "args" must include Suricata runmode args '
            "(--af-packet, --pcap=..., --dpdk, -q ..., or --unix-socket)"
        )
    cmd += test_args

    if verbose:
        print(f"===> Suricata command: {shlex.join(cmd)}")

    return subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )


def tee_stream(pipe, log_file, label: str, ready: threading.Event | None = None) -> None:
    """Read from pipe, write every line to log_file, and print if verbose.

    During shutdown, another thread may close either the pipe or the log file.
    Treat that as normal teardown instead of raising noisy thread exceptions.
    """
    try:
        for line in pipe:
            try:
                log_file.write(line)
                log_file.flush()
                if ready is not None and SURICATA_READY_MARKER in line:
                    ready.set()
            except ValueError:
                return
            if verbose:
                print(f"===> {label}: {line}", end="")
    except ValueError:
        return


def wait_for_suricata(
    proc: subprocess.Popen[str],
    stdout_thread: threading.Thread,
    ready: threading.Event,
    timeout: float = 60,
    expected_exit_code: int = 0,
) -> bool:
    """Wait for engine readiness or an explicitly expected startup failure."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            # Drain stdout before deciding: a short-lived process may have
            # printed the ready marker just before exiting.
            stdout_thread.join(timeout=max(0, deadline - time.monotonic()))
            if stdout_thread.is_alive():
                break
            if expected_exit_code != 0 and rc == expected_exit_code and not ready.is_set():
                return True
            print(f"===> ERROR: Suricata exited during startup with code {rc}", file=sys.stderr)
            return False
        if ready.is_set():
            if expected_exit_code == 0:
                return True
            print("===> ERROR: Suricata started but a startup failure was expected", file=sys.stderr)
            return False
        ready.wait(min(0.05, max(0, deadline - time.monotonic())))
    print("===> ERROR: timed out waiting for Suricata startup", file=sys.stderr)
    return False


def stop_suricata(proc: subprocess.Popen[str], timeout: float = 30) -> int:
    """Send SIGTERM to Suricata and wait for it to exit."""
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        print(
            "===> WARNING: Suricata did not exit in time, sending SIGKILL",
            file=sys.stderr,
        )
        proc.kill()
        proc.wait()
    return proc.returncode


def write_script(script: str) -> str:
    with tempfile.NamedTemporaryFile(mode="w", suffix=".sh", delete=False) as f:
        f.write("#!/bin/bash\nset -e\n")
        f.write(script)
        f.flush()
        script_path = f.name
    os.chmod(script_path, 0o755)
    return script_path


def terminate_process_group(pgid: int, timeout: float = 10) -> None:
    """Terminate a process group and wait briefly for it to disappear."""
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.1)

    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        return

    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.1)


def run_script_logged(
    script: str, cwd: str, stdout_path: str, stderr_path: str, label: str = "script"
) -> int:
    """Run a script, logging stdout/stderr to files and teeing to terminal in real time."""
    script_path = write_script(script)
    try:
        with open(stdout_path, "w") as out_f, open(stderr_path, "w") as err_f:
            proc = subprocess.Popen(
                ["bash", script_path],
                cwd=cwd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            stdout_thread = threading.Thread(
                target=tee_stream,
                args=(proc.stdout, out_f, f"{label} stdout"),
                daemon=True,
            )
            stderr_thread = threading.Thread(
                target=tee_stream,
                args=(proc.stderr, err_f, f"{label} stderr"),
                daemon=True,
            )
            stdout_thread.start()
            stderr_thread.start()
            result = proc.wait()
            terminate_process_group(proc.pid)

            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except Exception:
                        pass

            stdout_thread.join(timeout=5)
            stderr_thread.join(timeout=5)
        return result
    finally:
        os.unlink(script_path)


@dataclass
class ServerScript:
    """Manages a background server script with log capture and cleanup."""

    proc: subprocess.Popen[str]
    script_path: str
    stdout_log: IO[str]
    stderr_log: IO[str]
    stdout_thread: threading.Thread
    stderr_thread: threading.Thread

    def wait_for_start(self, grace_period: float = 1.0) -> bool:
        """Return True if the script stays alive for a brief startup window."""
        deadline = time.monotonic() + grace_period
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                return False
            time.sleep(0.1)
        return self.proc.poll() is None

    def stop(self, timeout: float = 10) -> int:
        """Stop the script, join threads, close logs, and clean up the temp file."""
        try:
            os.killpg(self.proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        else:
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.proc.wait()

        # Reap the script before polling the process group. Otherwise the
        # exited script can remain as a zombie and make os.killpg(pgid, 0)
        # look alive until the timeout expires.
        if self.proc.returncode is None:
            self.proc.wait()
        terminate_process_group(self.proc.pid, timeout=1)

        # Ensure the tee threads see EOF/shutdown before we close their log files.
        for pipe in (self.proc.stdout, self.proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except Exception:
                    pass

        self.stdout_thread.join(timeout=5)
        self.stderr_thread.join(timeout=5)
        self.stdout_log.close()
        self.stderr_log.close()

        try:
            os.unlink(self.script_path)
        except FileNotFoundError:
            pass

        return self.proc.returncode if self.proc.returncode is not None else 0


def start_background_script(
    script: str,
    cwd: str,
    stdout_path: str,
    stderr_path: str,
    label: str = "script",
) -> ServerScript:
    """Start a background server script, logging stdout/stderr to files. Print if verbose."""
    script_path = write_script(script)
    try:
        proc = subprocess.Popen(
            ["bash", script_path],
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
    except Exception:
        os.unlink(script_path)
        raise

    stdout_log = open(stdout_path, "w")
    stderr_log = open(stderr_path, "w")
    stdout_thread = threading.Thread(
        target=tee_stream,
        args=(proc.stdout, stdout_log, f"{label} stdout"),
        daemon=True,
    )
    stderr_thread = threading.Thread(
        target=tee_stream,
        args=(proc.stderr, stderr_log, f"{label} stderr"),
        daemon=True,
    )
    stdout_thread.start()
    stderr_thread.start()
    return ServerScript(
        proc=proc,
        script_path=script_path,
        stdout_log=stdout_log,
        stderr_log=stderr_log,
        stdout_thread=stdout_thread,
        stderr_thread=stderr_thread,
    )


SuricataVersion = namedtuple("SuricataVersion", ["major", "minor", "patch"])


def parse_suricata_version(
    buf: object, expr: str | None = None
) -> SuricataVersion | None:
    m = re.search(
        r"(?:Suricata version |^)(\d+)\.?((?:\d+))?\.?((?:\d+))?.*", str(buf).strip()
    )
    default_v = 0
    if expr == "equal":
        default_v = None
    if not m:
        return None

    major = int(m.group(1)) if m.group(1) else default_v
    minor = int(m.group(2)) if m.group(2) else default_v
    patch = int(m.group(3)) if m.group(3) else default_v
    return SuricataVersion(major=major, minor=minor, patch=patch)


class Version:
    """Class to compare Suricata versions."""

    def is_equal(self, a: SuricataVersion, b: SuricataVersion) -> bool:
        if a.major != b.major:
            return False
        if a.minor is not None and b.minor is not None and a.minor != b.minor:
            return False
        if a.patch is not None and b.patch is not None and a.patch != b.patch:
            return False
        return True

    def is_gte(self, v1: SuricataVersion, v2: SuricataVersion) -> bool:
        if v1.major < v2.major:
            return False
        if v1.major > v2.major:
            return True
        if v1.minor < v2.minor:
            return False
        if v1.minor > v2.minor:
            return True
        if v1.patch < v2.patch:
            return False
        return True

    def is_gt(self, v1: SuricataVersion, v2: SuricataVersion) -> bool:
        if v1.major < v2.major:
            return False
        if v1.major > v2.major:
            return True
        if v1.minor < v2.minor:
            return False
        if v1.minor > v2.minor:
            return True
        if v1.patch < v2.patch:
            return False
        if v1.patch == v2.patch:
            return False
        return True

    def is_lt(self, v1: SuricataVersion, v2: SuricataVersion) -> bool:
        if v1.major > v2.major:
            return False
        if v1.major < v2.major:
            return True
        if v1.minor < v2.minor:
            return True
        if v1.patch < v2.patch:
            return True
        return False


class SuricataConfig:
    def __init__(self, suricata_bin: str, version: SuricataVersion) -> None:
        self.suricata_bin = suricata_bin
        self.version = version
        self.features = set()
        self.config = {}
        self.load_build_info()

    def load_build_info(self) -> None:
        output = subprocess.check_output([self.suricata_bin, "--build-info"])
        start_support = False
        for line in output.splitlines():
            decoded = line.decode()
            if decoded.startswith("Features:"):
                self.features = set(decoded.split()[1:])
            if "Suricata Configuration" in decoded:
                start_support = True
            if start_support and "support:" in decoded:
                fkey, val = decoded.split(" support:")
                fkey = fkey.strip()
                val = val.strip()
                if val.startswith("yes"):
                    self.features.add(fkey)

    def load_config(
        self, config_filename: str, extra_args: list[str] | None = None
    ) -> None:
        cmd = [self.suricata_bin, "-c", config_filename]
        if extra_args:
            cmd.extend(extra_args)
        cmd.append("--dump-config")
        output = subprocess.check_output(cmd)
        self.config = {}
        for line in output.decode("utf-8").split("\n"):
            parts = [p.strip() for p in line.split("=", 1)]
            if parts and parts[0]:
                self.config[parts[0]] = parts[1] if len(parts) > 1 else ""

    def has_feature(self, feature: str) -> bool:
        return feature in self.features


def get_base_suricata_config() -> SuricataConfig:
    """Return the Suricata version and build info, loaded once per run.

    The returned object has no configuration loaded and must not be modified.
    Use get_suricata_config() for a test specific copy with the configuration
    loaded.
    """
    global base_suricata_config
    if base_suricata_config is None:
        suricata_bin = os.path.join(os.getcwd(), "src", "suricata")
        version = parse_suricata_version(
            subprocess.check_output([suricata_bin, "-V"])
        )
        if version is None:
            raise ValueError("failed to determine Suricata version")
        base_suricata_config = SuricataConfig(suricata_bin, version)
    return base_suricata_config


def get_suricata_config(
    environment: str,
    script_dir: str,
    config: dict,
    test_dir: str,
    output_dir: str,
    test_include: str | None = None,
) -> SuricataConfig:
    extra_args = [
        *get_include_args(test_include),
        *get_test_args(config, test_dir, output_dir),
    ]
    cache_key = (
        environment,
        os.path.realpath(test_include) if test_include else None,
        tuple(extra_args),
    )
    if cache_key in suricata_config_cache:
        return suricata_config_cache[cache_key]

    # Copy the base config to reuse the version and build info, load_config()
    # replaces the config dict so the base config is not modified.
    suricata_config = copy.copy(get_base_suricata_config())
    suricata_config.load_config(os.path.join(os.getcwd(), "suricata.yaml"), extra_args)
    suricata_config_cache[cache_key] = suricata_config
    return suricata_config


def is_version_compatible(
    version: str, suri_version: SuricataVersion, expr: str
) -> bool:
    config_version = parse_suricata_version(version, expr)
    if config_version is None:
        return False
    version_obj = Version()
    func = getattr(version_obj, f"is_{expr}")
    return func(suri_version, config_version)


def check_required_commands(requires: dict) -> None:
    check_common_required_commands(requires)


def check_requires(
    requires: dict, suricata_config: SuricataConfig, suri_dir: str | None = None
) -> None:
    check_common_requires(
        requires,
        suricata_config,
        is_version_compatible,
        suri_dir,
        eval_globals=globals(),
        include_script_error=True,
    )


def run_checks(
    config: dict, output_dir: str, environment: str, script_dir: str, test_dir: str
) -> tuple[list[str], list[str]]:
    """Run post-teardown checks.

    Returns (failures, warnings).
    """
    failures = []
    warnings = []
    supported_checks = {"stats", "filter", "shell"}
    suricata_config = None
    test_include = os.path.join(output_dir, "include.yaml")
    if not os.path.isfile(test_include):
        test_include = None

    for i, check in enumerate(config.get("checks", []), start=1):
        if "stats" in check:
            result = StatsCheck(check["stats"], output_dir).run()
            failures.extend(result.failures)
            warnings.extend(result.warnings)
        if "filter" in check or "shell" in check:
            try:
                if suricata_config is None:
                    suricata_config = get_suricata_config(
                        environment, script_dir, config, test_dir, output_dir, test_include
                    )
                if "filter" in check:
                    result = FilterCheck(
                        check["filter"],
                        output_dir,
                        suricata_config=suricata_config,
                        test_dir=test_dir,
                        require_checker=check_requires,
                        skip_as_warning=True,
                    ).run()
                    failures.extend(result.failures)
                    warnings.extend(result.warnings)
                if "shell" in check:
                    result = ShellCheck(
                        check["shell"],
                        build_test_env(test_dir, output_dir),
                        output_dir,
                        suricata_config=suricata_config,
                        test_dir=test_dir,
                        require_checker=check_requires,
                        skip_as_warning=True,
                        use_bash=True,
                    ).run()
                    failures.extend(result.failures)
                    warnings.extend(result.warnings)
            except Exception as err:
                check_type = "filter" if "filter" in check else "shell"
                failures.append(f"{check_type} check #{i} failed: {err}")
        for key in check:
            if key not in supported_checks:
                warnings.append(
                    f"WARNING: unsupported check type '{key}' in check #{i}"
                )
    return failures, warnings


def add_script_log_paths(failures: list[str], output_dir: str, name: str) -> None:
    """Append the stdout/stderr log paths for a script to the failure list."""
    failures.append(f"{name} stdout: {os.path.join(output_dir, f'{name}.stdout')}")
    failures.append(f"{name} stderr: {os.path.join(output_dir, f'{name}.stderr')}")


def log_test_step(test_name: str, message: str) -> None:
    print(f"===> [{test_name}] {message}", flush=True)


def run_test(
    test_name: str,
    environment: str,
    config: dict,
    script_dir: str,
    test_dir: str,
    topology: TestTopology | None = None,
) -> list[str]:
    """Run a single test in the given environment. Returns failure messages."""
    failures = []
    expected_exit_code = config.get("exit-code", 0)
    if type(expected_exit_code) is not int or not 0 <= expected_exit_code <= 255:
        return ['"exit-code" must be an integer between 0 and 255']
    startup_timeout = config.get("startup-timeout", 60)
    if type(startup_timeout) is not int or startup_timeout <= 0:
        return ['"startup-timeout" must be a positive integer in seconds']
    shutdown = config.get("shutdown", "sigterm")
    if shutdown not in ("sigterm", "client"):
        return ['"shutdown" must be "sigterm" or "client"']
    if shutdown == "client" and expected_exit_code != 0:
        return ['"shutdown: client" requires a successful startup']
    client_script = config.get("client")
    if expected_exit_code != 0 and (client_script or config.get("server")):
        return ['startup-failure tests must not define "client" or "server"']
    if expected_exit_code == 0 and not client_script:
        return ["no client script defined"]

    before_script = config.get("before")
    server_script = config.get("server")

    output_dir = os.path.join(test_dir, "output")
    if os.path.exists(output_dir):
        shutil.rmtree(output_dir)
    os.makedirs(output_dir)

    test_env = build_test_env(test_dir, output_dir)
    managed_env_keys = ["SRCDIR", "TZ", "TESTDIR", "TEST_DIR", "OUTDIR", "OUTPUT_DIR"]
    prev_test_env = {key: os.environ.get(key) for key in managed_env_keys}
    for key in managed_env_keys:
        os.environ[key] = test_env[key]
    test_include = render_test_include(test_dir, output_dir)

    stdout_log = None
    stderr_log = None
    suricata = None
    stderr_thread = None
    stdout_thread = None
    server: ServerScript | None = None
    client_rc = -1
    server_rc = 0
    try:
        log_test_step(test_name, f"Setting up {environment} environment")
        if topology:
            inline_topology_up(topology)
        else:
            UP_FUNCS[environment]()

        if before_script:
            log_test_step(test_name, "Running before script")
            before_rc = run_script_logged(
                before_script,
                test_dir,
                os.path.join(output_dir, "before.stdout"),
                os.path.join(output_dir, "before.stderr"),
                label="before",
            )
            if before_rc != 0:
                failures.append(f"before script exited with code {before_rc}")
                add_script_log_paths(failures, output_dir, "before")
                return failures

        log_test_step(test_name, "Starting Suricata")

        stdout_log = open(os.path.join(output_dir, "stdout"), "w")
        stderr_log = open(os.path.join(output_dir, "stderr"), "w")
        try:
            suricata = start_suricata(
                environment, script_dir, test_dir, output_dir, config, test_include
            )
        except ValueError as err:
            failures.append(str(err))
            return failures

        stderr_thread = threading.Thread(
            target=tee_stream,
            args=(suricata.stderr, stderr_log, "suricata stderr"),
            daemon=True,
        )
        stderr_thread.start()

        ready = threading.Event()
        stdout_thread = threading.Thread(
            target=tee_stream,
            args=(suricata.stdout, stdout_log, "suricata stdout", ready),
            daemon=True,
        )
        stdout_thread.start()

        if not wait_for_suricata(
            suricata, stdout_thread, ready, startup_timeout, expected_exit_code
        ):
            failures.append("Suricata did not meet the startup expectation")
            failures.append(f"suricata stdout: {os.path.join(output_dir, 'stdout')}")
            failures.append(f"suricata stderr: {os.path.join(output_dir, 'stderr')}")
            return failures

        if expected_exit_code != 0:
            return failures

        if server_script:
            log_test_step(test_name, "Starting Server")
            server = start_background_script(
                server_script,
                test_dir,
                os.path.join(output_dir, "server.stdout"),
                os.path.join(output_dir, "server.stderr"),
                label="server",
            )
            if not server.wait_for_start():
                server_rc = (
                    server.proc.returncode if server.proc.returncode is not None else 1
                )
                failures.append(
                    f"server script exited during startup with code {server_rc}"
                )
                add_script_log_paths(failures, output_dir, "server")
                return failures

        log_test_step(test_name, "Running Client")
        client_rc = run_script_logged(
            client_script,
            test_dir,
            os.path.join(output_dir, "client.stdout"),
            os.path.join(output_dir, "client.stderr"),
            label="client",
        )
        if client_rc != 0:
            failures.append(f"client script exited with code {client_rc}")
            add_script_log_paths(failures, output_dir, "client")

        if server and server.proc.poll() is not None:
            server_rc = server.proc.returncode
            if server_rc != 0:
                failures.append(f"server script exited with code {server_rc}")
                add_script_log_paths(failures, output_dir, "server")

        if shutdown == "client" and not failures:
            log_test_step(test_name, "Waiting for client-requested Suricata shutdown")
            try:
                suricata.wait(timeout=30)
            except subprocess.TimeoutExpired:
                failures.append("Suricata did not exit within 30 seconds of client shutdown")
    finally:
        if server:
            log_test_step(test_name, "Stopping Server")
            server.stop()
        if suricata:
            log_test_step(test_name, "Stopping Suricata")
            rc = stop_suricata(suricata)
            if rc != expected_exit_code:
                failures.append(
                    f"Suricata exited with code {rc}, expected {expected_exit_code}"
                )
        if stdout_thread:
            stdout_thread.join(timeout=5)
        if stderr_thread:
            stderr_thread.join(timeout=5)
        if stdout_log:
            stdout_log.close()
        if stderr_log:
            stderr_log.close()
        do_down(topology=topology)
        for key, value in prev_test_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    return failures


def get_environment_requires(requires: dict, environment: str) -> dict:
    """ Get requirements, taking the environment into consideration.

    For example, a test can't depend on NFQ, but NFQ is required to run tests in
    the NFQ environment, so slip NFQ into the requirements as needed.

    Adding this requirement here keeps NFQ-specific build checks out of
    otherwise generic test definitions.
    """
    if environment != "nfq" or not isinstance(requires, dict):
        return requires

    environment_requires = dict(requires)
    features = list(environment_requires.get("features", []))
    if "NFQ" not in features:
        features.append("NFQ")
    environment_requires["features"] = features
    return environment_requires


def check_test_requires(requires: dict, environment: str, test_dir: str) -> None:
    """Validate test-level requirements before setting up namespaces."""
    requires = get_environment_requires(requires, environment)
    check_required_commands(requires)
    if not (set(requires) - {"command"}):
        return

    check_requires(requires, get_base_suricata_config(), os.getcwd())


def check_test_skip(
    config: dict, environment: str, script_dir: str, test_dir: str
) -> None:
    """Check test-level skips before setting up namespaces or running scripts."""
    skip = config.get("skip", False)
    suricata_config = None
    if isinstance(skip, list):
        if any(isinstance(item, dict) and "config" in item for item in skip):
            # Config based skips need the configuration as the test will run
            # it. This is cached and reused by the post-run checks.
            output_dir = os.path.join(test_dir, "output")
            os.makedirs(output_dir, exist_ok=True)
            test_include = render_test_include(test_dir, output_dir)
            suricata_config = get_suricata_config(
                environment, script_dir, config, test_dir, output_dir, test_include
            )
        elif any(isinstance(item, dict) and "feature" in item for item in skip):
            suricata_config = get_base_suricata_config()

    check_common_skip(skip, suricata_config)


def do_run(
    *,
    only_environment: str | None = None,
    patterns: list[str] | None = None,
    exact: bool = False,
    skip_tests: str | None = None,
) -> bool:
    """Run tests. Returns True if all tests passed."""
    passed = 0
    failed = 0
    skipped = 0
    failing_tests = []
    patterns = patterns or []
    skip_patterns = [pattern for pattern in (skip_tests or "").split(",") if pattern]
    script_dir = os.path.dirname(os.path.realpath(__file__))
    tests_dir = os.path.join(script_dir, "tests")
    for root, dirs, files in os.walk(tests_dir):
        dirs.sort()
        if "test.yaml" not in files:
            continue

        test_name = os.path.basename(root)
        relative_name = os.path.relpath(root, tests_dir)
        if patterns and not any(
            pattern in relative_name
            if not exact
            else pattern in (relative_name, test_name)
            for pattern in patterns
        ):
            continue
        if any(
            pattern in relative_name
            if not exact
            else pattern in (relative_name, test_name)
            for pattern in skip_patterns
        ):
            continue
        test_yaml = os.path.join(root, "test.yaml")
        with open(test_yaml) as f:
            config = yaml.safe_load(f)

        environment = config.get("environment")
        if not isinstance(environment, str):
            print(f"ERROR: invalid environment in {test_yaml}: {environment!r}", file=sys.stderr)
            failed += 1
            failing_tests.append(test_name)
            continue
        if only_environment and environment != only_environment:
            continue
        if environment not in UP_FUNCS:
            print(f"ERROR: unknown environment '{environment}' in {test_yaml}", file=sys.stderr)
            failed += 1
            failing_tests.append(test_name)
            continue

        try:
            topology = parse_topology(config, environment, test_yaml)
        except ValueError as err:
            print(f"ERROR: {err}", file=sys.stderr)
            failed += 1
            failing_tests.append(test_name)
            continue

        requires = config.get("requires", {}) or {}
        try:
            check_test_skip(config, environment, script_dir, root)
            check_test_requires(requires, environment, root)
        except UnsatisfiedRequirementError as err:
            skipped += 1
            log_test_step(test_name, f"SKIP ⏭️: {err}")
            continue
        except ValueError as err:
            print(f"ERROR: {test_yaml}: {err}", file=sys.stderr)
            failed += 1
            failing_tests.append(test_name)
            continue

        failures = run_test(test_name, environment, config, script_dir, root, topology)
        warnings = []
        if not failures:
            output_dir = os.path.join(root, "output")
            failures, warnings = run_checks(config, output_dir, environment, script_dir, root)
        ok = not failures
        log_test_step(test_name, "OK ✅" if ok else "FAIL ❌")
        if ok:
            passed += 1
        else:
            failed += 1
            failing_tests.append(test_name)
        for msg in warnings:
            print(f"  {msg}")
        for msg in failures:
            print(f"  {msg}")

    print("")
    print(f"PASS: {passed}")
    print(f"FAIL: {failed}")
    print(f"SKIP: {skipped}")
    if failing_tests:
        print("")
        print("Failing tests:")
        for test in failing_tests:
            print(f"- {test}")
    return failed == 0


def main() -> None:
    global verbose

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(line_buffering=True)

    parser = build_parser()
    args = parser.parse_args()
    verbose = args.verbose
    configure_script_env()

    need_root()
    for cmd in ["ip", "ethtool", "sysctl", "kill", "iptables"]:
        need_cmd(cmd)
    with RunnerLock():
        if not do_run(
            only_environment=args.environment,
            patterns=args.patterns,
            exact=args.exact,
            skip_tests=args.skip_tests,
        ):
            sys.exit(1)


if __name__ == "__main__":
    main()
