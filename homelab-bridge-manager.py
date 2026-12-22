#!/usr/bin/env python3
"""Discover UTM Host Only bridges and optionally apply safe VLAN attachments."""

import argparse
import contextlib
import fcntl
import json
import os
import plistlib
import re
import socket
import stat
import subprocess
import sys
import uuid as uuid_module
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set


DEFAULT_UTM_DOCUMENTS = (
    Path.home() / "Library/Containers/com.utmapp.UTM/Data/Documents"
)
DEFAULT_APPLY_LOCK = Path("/var/run/homelab-bridge-manager.lock")
IFCONFIG_TIMEOUT_SECONDS = 10
APPLY_TIMEOUT_SECONDS = 5
BRIDGE_PATTERN = re.compile(r"bridge\d+")
VLAN_INTERFACE_PATTERN = re.compile(r"vlan\d+")
VMNET_PATTERN = re.compile(r"vmenet\d+")
MAC_PATTERN = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")
INTERFACE_NAME_PATTERN = re.compile(r"[A-Za-z0-9_.-]+")
INTERFACE_HEADER_PATTERN = re.compile(r"^([^:\s]+): flags=")
FDB_ENTRY_PATTERN = re.compile(
    r"^\s*(?P<mac>(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})"
    r"\s+Vlan(?P<vlan>\d+)\s+(?P<port>\S+)\s+"
    r"(?P<expires>\d+|static)(?:\s+flags=.*)?\s*$",
    re.IGNORECASE,
)
VLAN_INFO_PATTERN = re.compile(
    r"\bvlan:\s*(\d+)\s+parent interface:\s*([^\s]+)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class FdbEntry:
    mac: str
    vlan: int
    port: str
    expires: int
    is_static: bool = False


@dataclass(frozen=True)
class VlanInfo:
    vlan_id: int
    parent: str


@dataclass
class InterfaceSnapshot:
    interfaces: Set[str] = field(default_factory=set)
    bridge_members: Dict[str, Set[str]] = field(default_factory=dict)
    fdb_entries: Dict[str, List[FdbEntry]] = field(default_factory=dict)
    vlans: Dict[str, VlanInfo] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)


@dataclass
class DiscoveryResult:
    matches: Dict[str, List[str]]
    errors: List[str] = field(default_factory=list)
    invalid_fdb_ports: Dict[str, List[str]] = field(default_factory=dict)

    @property
    def complete(self):
        return not self.errors


@dataclass(frozen=True)
class NetworkConfig:
    name: str
    host_net_uuid: str
    interface: str
    parent: str
    vlan_id: int


@dataclass(frozen=True)
class PlanResult:
    action: str
    reason: str
    bridge: Optional[str] = None


@dataclass(frozen=True)
class ExecutionFingerprint:
    host_net_uuid: str
    bridge: str
    bridge_ifindex: int
    interface: str
    interface_ifindex: int
    parent: str
    parent_ifindex: int
    vlan_id: int
    bridge_members: tuple
    fdb_entries: tuple


@dataclass(frozen=True)
class ExecutionResult:
    status: str
    reason: str
    bridge: Optional[str] = None


class LockUnavailable(Exception):
    pass


def ifconfig(*args):
    return subprocess.check_output(
        ["/sbin/ifconfig", *args],
        text=True,
        timeout=IFCONFIG_TIMEOUT_SECONDS,
    )


def normalize_uuid(value):
    if not isinstance(value, str):
        return None
    try:
        return str(uuid_module.UUID(value)).upper()
    except (ValueError, AttributeError):
        return None


def config_files(vm_directories, strict=False):
    paths = set()
    for directory in vm_directories:
        if not directory.exists():
            raise FileNotFoundError(f"UTM VM directory not found: {directory}")
        if directory.is_file():
            if directory.name != "config.plist":
                raise ValueError(f"Expected a config.plist file: {directory}")
            paths.add(directory.resolve())
        elif directory.name.endswith(".utm"):
            config = directory / "config.plist"
            if config.is_file():
                paths.add(config.resolve())
            elif strict:
                raise FileNotFoundError(f"UTM configuration file not found: {config}")
        else:
            for bundle in directory.glob("*.utm"):
                config = bundle / "config.plist"
                if config.is_file():
                    paths.add(config.resolve())
                elif strict:
                    raise FileNotFoundError(
                        f"UTM configuration file not found: {config}"
                    )
    return sorted(paths)


def get_vm_networks(vm_directories, strict=False):
    networks = {}
    for config_path in config_files(vm_directories, strict=strict):
        with config_path.open("rb") as config_file:
            data = plistlib.load(config_file)

        if not isinstance(data, dict):
            raise ValueError(f"UTM configuration is not a dictionary: {config_path}")
        nic_entries = data.get("Network", [])
        if not isinstance(nic_entries, list):
            raise ValueError(f"UTM Network setting is not a list: {config_path}")

        for nic in nic_entries:
            if not isinstance(nic, dict):
                if strict:
                    raise ValueError(f"invalid NIC entry in {config_path}")
                continue
            mode = nic.get("Mode")
            if mode != "Host":
                if strict and ("HostNetUuid" in nic or "Mode" not in nic):
                    raise ValueError(
                        f"Host NIC is missing Mode='Host' in {config_path}"
                    )
                continue

            host_net_uuid = normalize_uuid(nic.get("HostNetUuid"))
            mac = nic.get("MacAddress")
            if not host_net_uuid:
                if strict:
                    raise ValueError(
                        f"Host NIC has an invalid HostNetUuid in {config_path}"
                    )
                continue
            if not isinstance(mac, str) or not MAC_PATTERN.fullmatch(mac):
                if strict:
                    raise ValueError(
                        f"Host NIC has an invalid MacAddress in {config_path}"
                    )
                continue

            networks.setdefault(host_net_uuid, set()).add(mac.lower())
    return networks


def parse_fdb_entries(output):
    entries = []
    for line in output.splitlines():
        match = FDB_ENTRY_PATTERN.fullmatch(line)
        if not match:
            continue
        expires = match.group("expires")
        is_static = expires.lower() == "static"
        entries.append(
            FdbEntry(
                mac=match.group("mac").lower(),
                vlan=int(match.group("vlan")),
                port=match.group("port"),
                expires=0 if is_static else int(expires),
                is_static=is_static,
            )
        )
    return entries


def parse_bridge_fdb(output):
    return {
        entry.mac
        for entry in parse_fdb_entries(output)
        if VMNET_PATTERN.fullmatch(entry.port)
    }


def parse_bridge_members(section):
    members = set()
    for line in section.splitlines():
        match = re.search(r"\bmember:\s*(\S+)", line)
        if match:
            members.add(match.group(1))
    return members


def parse_vlan_info(section):
    match = VLAN_INFO_PATTERN.search(section)
    if not match:
        return None
    return VlanInfo(vlan_id=int(match.group(1)), parent=match.group(2))


def _interface_sections(output):
    sections = {}
    current_name = None
    current_lines = []

    for line in output.splitlines():
        match = INTERFACE_HEADER_PATTERN.match(line)
        if match:
            if current_name is not None:
                sections[current_name] = "\n".join(current_lines)
            current_name = match.group(1)
            current_lines = [line]
        elif current_name is not None:
            current_lines.append(line)

    if current_name is not None:
        sections[current_name] = "\n".join(current_lines)
    return sections


def parse_interface_snapshot(output):
    sections = _interface_sections(output)
    snapshot = InterfaceSnapshot(interfaces=set(sections))

    if not sections:
        snapshot.errors.append("ifconfig -a returned no interface records")
        return snapshot

    for name, section in sections.items():
        if BRIDGE_PATTERN.fullmatch(name):
            snapshot.bridge_members[name] = parse_bridge_members(section)
            snapshot.fdb_entries[name] = []

        if VLAN_INTERFACE_PATTERN.fullmatch(name):
            vlan_info = parse_vlan_info(section)
            if vlan_info is None:
                snapshot.errors.append(f"{name}: could not parse VLAN ID and parent")
            else:
                snapshot.vlans[name] = vlan_info

    return snapshot


def get_interface_snapshot():
    snapshot = parse_interface_snapshot(ifconfig("-a"))
    for bridge in sorted(snapshot.bridge_members):
        try:
            output = ifconfig(bridge, "addr")
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            snapshot.errors.append(f"{bridge}: could not read FDB: {error}")
            continue

        entries = parse_fdb_entries(output)
        snapshot.fdb_entries[bridge] = entries
        for line in output.splitlines():
            if MAC_PATTERN.match(line.strip()) and not FDB_ENTRY_PATTERN.fullmatch(line):
                snapshot.errors.append(
                    f"{bridge}: could not parse FDB entry: {line.strip()}"
                )
    return snapshot


def get_bridge_fdb():
    bridges = {}
    for interface in ifconfig("-l").split():
        if not BRIDGE_PATTERN.fullmatch(interface):
            continue
        try:
            bridges[interface] = parse_bridge_fdb(ifconfig(interface, "addr"))
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            # Keep the legacy discovery command resilient to a bridge disappearing.
            print(
                f"warning: bridge disappeared or FDB could not be read for "
                f"{interface}: {error}",
                file=sys.stderr,
            )
            continue
    return bridges


def discover_bridges(networks, bridges):
    matches = {}
    for host_net_uuid, macs in networks.items():
        matches[host_net_uuid] = sorted(
            bridge
            for bridge, fdb in bridges.items()
            if macs & fdb
        )
    return matches


def resolve_discovery(networks, snapshot):
    matches = {host_net_uuid: set() for host_net_uuid in networks}
    invalid_fdb_ports = {}

    for bridge, entries in snapshot.fdb_entries.items():
        members = snapshot.bridge_members.get(bridge, set())
        for entry in entries:
            for host_net_uuid, macs in networks.items():
                if entry.mac not in macs:
                    continue
                if entry.port not in members:
                    invalid_fdb_ports.setdefault(host_net_uuid, []).append(
                        f"{bridge}/{entry.port}"
                    )
                    continue
                if not VMNET_PATTERN.fullmatch(entry.port):
                    continue
                matches[host_net_uuid].add(bridge)

    return DiscoveryResult(
        matches={
            host_net_uuid: sorted(bridges)
            for host_net_uuid, bridges in matches.items()
        },
        errors=list(snapshot.errors),
        invalid_fdb_ports=invalid_fdb_ports,
    )


def reverse_bridge_matches(matches):
    result = {}
    for host_net_uuid, bridges in matches.items():
        for bridge in bridges:
            result.setdefault(bridge, set()).add(host_net_uuid)
    return result


def validate_mac_uniqueness(networks):
    mac_owners = {}
    for host_net_uuid, macs in networks.items():
        for mac in macs:
            mac_owners.setdefault(mac.lower(), set()).add(host_net_uuid)
    return {
        mac: owners
        for mac, owners in mac_owners.items()
        if len(owners) > 1
    }


def load_network_config(config_path):
    with config_path.open("r", encoding="utf-8") as config_file:
        data = json.load(config_file)
    if not isinstance(data, dict) or not isinstance(data.get("networks"), list):
        raise ValueError("configuration must contain a 'networks' list")
    if not data["networks"]:
        raise ValueError("configuration 'networks' list must not be empty")

    configs = []
    seen_names = set()
    seen_uuids = set()
    seen_interfaces = set()
    seen_parent_vlans = set()

    for index, item in enumerate(data["networks"]):
        prefix = f"networks[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{prefix} must be an object")

        name = item.get("name")
        host_net_uuid = normalize_uuid(item.get("host_net_uuid"))
        uplink = item.get("uplink")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"{prefix}.name must be a non-empty string")
        name = name.strip()
        if host_net_uuid is None:
            raise ValueError(f"{prefix}.host_net_uuid must be a valid UUID")
        if not isinstance(uplink, dict):
            raise ValueError(f"{prefix}.uplink must be an object")

        interface = uplink.get("interface")
        parent = uplink.get("parent")
        vlan_id = uplink.get("vlan_id")
        if not isinstance(interface, str) or not INTERFACE_NAME_PATTERN.fullmatch(interface):
            raise ValueError(f"{prefix}.uplink.interface is invalid")
        if not isinstance(parent, str) or not INTERFACE_NAME_PATTERN.fullmatch(parent):
            raise ValueError(f"{prefix}.uplink.parent is invalid")
        if isinstance(vlan_id, bool) or not isinstance(vlan_id, int) or not 1 <= vlan_id <= 4094:
            raise ValueError(f"{prefix}.uplink.vlan_id must be between 1 and 4094")
        if interface == parent:
            raise ValueError(f"{prefix}.uplink.interface and parent must differ")
        if name in seen_names:
            raise ValueError(f"duplicate network name: {name}")
        if host_net_uuid in seen_uuids:
            raise ValueError(f"duplicate HostNetUuid: {host_net_uuid}")
        if interface in seen_interfaces:
            raise ValueError(f"duplicate uplink interface: {interface}")
        parent_vlan = (parent, vlan_id)
        if parent_vlan in seen_parent_vlans:
            raise ValueError(
                f"duplicate parent interface and VLAN ID: {parent} / {vlan_id}"
            )

        seen_names.add(name)
        seen_uuids.add(host_net_uuid)
        seen_interfaces.add(interface)
        seen_parent_vlans.add(parent_vlan)
        configs.append(
            NetworkConfig(
                name=name.strip(),
                host_net_uuid=host_net_uuid,
                interface=interface,
                parent=parent,
                vlan_id=vlan_id,
            )
        )
    return configs


def plan_network(config, networks, discovery, snapshot):
    if not discovery.complete:
        return PlanResult(
            "WAIT",
            "discovery is incomplete: " + "; ".join(discovery.errors),
        )

    if config.interface not in snapshot.interfaces:
        return PlanResult("WAIT", f"uplink {config.interface} is not present")

    vlan_info = snapshot.vlans.get(config.interface)
    if vlan_info is None:
        return PlanResult("WAIT", f"VLAN information for {config.interface} is unavailable")
    if vlan_info.vlan_id != config.vlan_id:
        return PlanResult(
            "BLOCK",
            f"{config.interface} has VLAN ID {vlan_info.vlan_id}, expected {config.vlan_id}",
        )
    if vlan_info.parent != config.parent:
        return PlanResult(
            "BLOCK",
            f"{config.interface} parent is {vlan_info.parent}, expected {config.parent}",
        )
    if config.parent not in snapshot.interfaces:
        return PlanResult("WAIT", f"parent interface {config.parent} is not present")

    connected_bridges = sorted(
        bridge
        for bridge, members in snapshot.bridge_members.items()
        if config.interface in members
    )
    if len(connected_bridges) > 1:
        return PlanResult(
            "BLOCK",
            f"{config.interface} is a member of multiple bridges: "
            + ", ".join(connected_bridges),
        )

    duplicate_macs = validate_mac_uniqueness(networks)
    duplicate_owners = set()
    for owners in duplicate_macs.values():
        duplicate_owners.update(owners)
    if config.host_net_uuid in duplicate_owners:
        return PlanResult(
            "BLOCK",
            f"one or more MAC addresses are shared across HostNetUuid values for "
            f"{config.host_net_uuid}",
        )

    invalid_ports = discovery.invalid_fdb_ports.get(config.host_net_uuid, [])
    if invalid_ports:
        return PlanResult(
            "BLOCK",
            "matching FDB entries use ports not listed as bridge members: "
            + ", ".join(sorted(set(invalid_ports))),
        )

    candidates = discovery.matches.get(config.host_net_uuid, [])
    if len(candidates) > 1:
        return PlanResult(
            "BLOCK",
            f"{config.host_net_uuid} matches multiple bridges: "
            + ", ".join(candidates),
        )
    if not candidates:
        if connected_bridges:
            return PlanResult(
                "WAIT",
                f"{config.host_net_uuid} is UNKNOWN; preserving existing membership "
                f"on {connected_bridges[0]}",
                bridge=connected_bridges[0],
            )
        return PlanResult(
            "WAIT",
            f"{config.host_net_uuid} has no learned FDB entry",
        )

    bridge = candidates[0]
    bridge_owners = reverse_bridge_matches(discovery.matches).get(bridge, set())
    if len(bridge_owners) > 1:
        return PlanResult(
            "BLOCK",
            f"{bridge} matches multiple HostNetUuid values: "
            + ", ".join(sorted(bridge_owners)),
            bridge=bridge,
        )

    members = snapshot.bridge_members.get(bridge)
    if members is None:
        return PlanResult(
            "BLOCK",
            f"{bridge} is not present in the interface snapshot",
            bridge=bridge,
        )
    unexpected_members = {
        member
        for member in members
        if not VMNET_PATTERN.fullmatch(member) and member != config.interface
    }
    if unexpected_members:
        return PlanResult(
            "BLOCK",
            "unexpected bridge members: " + ", ".join(sorted(unexpected_members)),
            bridge=bridge,
        )

    if connected_bridges:
        current_bridge = connected_bridges[0]
        if current_bridge != bridge:
            return PlanResult(
                "BLOCK",
                f"{config.interface} belongs to {current_bridge}, not {bridge}",
                bridge=bridge,
            )
        return PlanResult(
            "NOOP",
            f"{config.interface} is already a member of the uniquely matched bridge",
            bridge=bridge,
        )

    return PlanResult(
        "ADD",
        f"{config.interface} is unassigned and {bridge} is the unique match",
        bridge=bridge,
    )


def format_plan(config, result):
    bridge = f" ({result.bridge})" if result.bridge else ""
    return f"DRY-RUN {config.name}: {result.action}{bridge} - {result.reason}"


def format_execution(config, result):
    bridge = f" ({result.bridge})" if result.bridge else ""
    return f"APPLY {config.name}: {result.status}{bridge} - {result.reason}"


def read_planning_state(vm_directories):
    try:
        networks = get_vm_networks(vm_directories, strict=True)
        snapshot = get_interface_snapshot()
        discovery = resolve_discovery(networks, snapshot)
    except (
        OSError,
        plistlib.InvalidFileException,
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
        ValueError,
    ) as error:
        snapshot = InterfaceSnapshot(errors=[str(error)])
        discovery = DiscoveryResult(matches={}, errors=[str(error)])
        networks = {}
    return networks, snapshot, discovery


def get_interface_indices():
    return {name: index for index, name in socket.if_nameindex()}


def validate_root_controlled_file(path, description):
    absolute_path = Path(os.path.abspath(os.fspath(path)))
    if not absolute_path.is_file():
        raise ValueError(f"{description} must be a regular file: {absolute_path}")

    for candidate in (absolute_path, *absolute_path.parents):
        metadata = candidate.lstat()
        if stat.S_ISLNK(metadata.st_mode):
            raise PermissionError(f"{description} path must not contain symlinks: {candidate}")
        if metadata.st_uid != 0 or metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise PermissionError(
                f"{description} path must be root-owned and not group/world-writable: "
                f"{candidate}"
            )


def validate_apply_paths(config_path):
    validate_root_controlled_file(Path(__file__), "manager script")
    validate_root_controlled_file(config_path, "configuration")


def execution_fingerprint(config, bridge, networks, snapshot, interface_indices):
    macs = networks.get(config.host_net_uuid)
    members = snapshot.bridge_members.get(bridge)
    if not macs or members is None:
        raise ValueError("the candidate bridge or its HostNetUuid MACs are unavailable")

    required_interfaces = members | {bridge, config.interface, config.parent}
    missing_indices = sorted(required_interfaces - interface_indices.keys())
    if missing_indices:
        raise ValueError(
            "interface indices are unavailable for: " + ", ".join(missing_indices)
        )

    fdb_entries = tuple(
        sorted(
            (entry.mac, entry.port)
            for entry in snapshot.fdb_entries.get(bridge, [])
            if entry.mac in macs
            and entry.port in members
            and VMNET_PATTERN.fullmatch(entry.port)
        )
    )
    if not fdb_entries:
        raise ValueError("the matching FDB entries are unavailable")

    return ExecutionFingerprint(
        host_net_uuid=config.host_net_uuid,
        bridge=bridge,
        bridge_ifindex=interface_indices[bridge],
        interface=config.interface,
        interface_ifindex=interface_indices[config.interface],
        parent=config.parent,
        parent_ifindex=interface_indices[config.parent],
        vlan_id=config.vlan_id,
        bridge_members=tuple(
            sorted((member, interface_indices[member]) for member in members)
        ),
        fdb_entries=fdb_entries,
    )


@contextlib.contextmanager
def exclusive_apply_lock(lock_path=DEFAULT_APPLY_LOCK):
    descriptor = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    locked = False
    try:
        os.fchmod(descriptor, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except OSError as error:
            raise LockUnavailable(f"could not acquire apply lock: {error}") from error
        yield
    finally:
        if locked:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def run_ifconfig_addm(bridge, interface):
    return subprocess.run(
        ["/sbin/ifconfig", bridge, "addm", interface],
        capture_output=True,
        text=True,
        timeout=APPLY_TIMEOUT_SECONDS,
        check=False,
    )


def apply_networks(configs, vm_directories, lock_path=DEFAULT_APPLY_LOCK):
    results = {}
    try:
        with exclusive_apply_lock(lock_path):
            networks, snapshot, discovery = read_planning_state(vm_directories)
            for config in configs:
                initial_plan = plan_network(config, networks, discovery, snapshot)
                if initial_plan.action != "ADD":
                    results[config.name] = ExecutionResult(
                        "SKIPPED", initial_plan.reason, initial_plan.bridge
                    )
                    continue

                bridge = initial_plan.bridge
                try:
                    initial_fingerprint = execution_fingerprint(
                        config,
                        bridge,
                        networks,
                        snapshot,
                        get_interface_indices(),
                    )
                    current_networks, current_snapshot, current_discovery = (
                        read_planning_state(vm_directories)
                    )
                    current_plan = plan_network(
                        config,
                        current_networks,
                        current_discovery,
                        current_snapshot,
                    )
                    if current_plan.action != "ADD" or current_plan.bridge != bridge:
                        results[config.name] = ExecutionResult(
                            "ABORTED",
                            "planner result changed before execution: "
                            f"{current_plan.action} ({current_plan.reason})",
                            current_plan.bridge,
                        )
                        continue

                    current_fingerprint = execution_fingerprint(
                        config,
                        bridge,
                        current_networks,
                        current_snapshot,
                        get_interface_indices(),
                    )
                    if current_fingerprint != initial_fingerprint:
                        results[config.name] = ExecutionResult(
                            "ABORTED",
                            "interface or FDB identity changed before execution",
                            bridge,
                        )
                        continue
                except (OSError, ValueError) as error:
                    results[config.name] = ExecutionResult(
                        "ABORTED", f"could not revalidate before execution: {error}", bridge
                    )
                    continue

                try:
                    command_result = run_ifconfig_addm(bridge, config.interface)
                except subprocess.TimeoutExpired:
                    results[config.name] = ExecutionResult(
                        "UNVERIFIED",
                        f"ifconfig addm exceeded {APPLY_TIMEOUT_SECONDS} seconds",
                        bridge,
                    )
                    continue
                except OSError as error:
                    results[config.name] = ExecutionResult(
                        "FAILED", f"could not execute ifconfig addm: {error}", bridge
                    )
                    continue

                if command_result.returncode != 0:
                    detail = command_result.stderr.strip() or command_result.stdout.strip()
                    reason = f"ifconfig addm exited with status {command_result.returncode}"
                    if detail:
                        reason += f": {detail}"
                    results[config.name] = ExecutionResult("FAILED", reason, bridge)
                    continue

                verified_networks, verified_snapshot, verified_discovery = (
                    read_planning_state(vm_directories)
                )
                verified_plan = plan_network(
                    config,
                    verified_networks,
                    verified_discovery,
                    verified_snapshot,
                )
                if (
                    verified_plan.action == "NOOP"
                    and verified_plan.bridge == bridge
                    and config.interface
                    in verified_snapshot.bridge_members.get(bridge, set())
                ):
                    results[config.name] = ExecutionResult(
                        "APPLIED",
                        "membership was added and verified by the planner",
                        bridge,
                    )
                else:
                    results[config.name] = ExecutionResult(
                        "UNVERIFIED",
                        "post-execution verification failed: "
                        f"{verified_plan.action} ({verified_plan.reason})",
                        bridge,
                    )
    except (LockUnavailable, OSError) as error:
        for config in configs:
            results[config.name] = ExecutionResult("ABORTED", str(error))
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="network planner JSON configuration")
    execution_mode = parser.add_mutually_exclusive_group()
    execution_mode.add_argument(
        "--dry-run",
        action="store_true",
        help="print plans only; no network changes are executed",
    )
    execution_mode.add_argument(
        "--apply",
        action="store_true",
        help="apply safe VLAN additions (requires root)",
    )
    parser.add_argument(
        "--vm-dir",
        action="append",
        type=Path,
        dest="vm_directories",
        help=(
            "UTM Documents directory, an individual .utm bundle, or config.plist; "
            "can be repeated"
        ),
    )
    args = parser.parse_args(argv)
    if args.config is not None and not (args.dry_run or args.apply):
        parser.error("--config requires --dry-run or --apply")
    if (args.dry_run or args.apply) and args.config is None:
        parser.error("--dry-run and --apply require --config")

    vm_directories = args.vm_directories or [DEFAULT_UTM_DOCUMENTS]

    if args.apply:
        if os.geteuid() != 0:
            print("APPLY: --apply requires root privileges", file=sys.stderr)
            return 2
        try:
            validate_apply_paths(args.config)
        except (OSError, ValueError) as error:
            print(f"APPLY: {error}", file=sys.stderr)
            return 2

    if args.config is not None:
        try:
            configs = load_network_config(args.config)
        except (OSError, json.JSONDecodeError, ValueError) as error:
            parser.error(str(error))

        if args.apply:
            results = apply_networks(configs, vm_directories)
            for config in configs:
                result = results[config.name]
                print(format_execution(config, result))
            return int(
                any(
                    result.status in {"ABORTED", "FAILED", "UNVERIFIED"}
                    for result in results.values()
                )
            )

        networks, snapshot, discovery = read_planning_state(vm_directories)
        for config in configs:
            print(format_plan(config, plan_network(config, networks, discovery, snapshot)))
        return 0

    try:
        networks = get_vm_networks(vm_directories)
        bridges = get_bridge_fdb()
    except (
        OSError,
        plistlib.InvalidFileException,
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
        RuntimeError,
        ValueError,
    ) as error:
        parser.error(str(error))

    if not networks:
        print("No UTM Host Only networks found.")
        return 0

    for host_net_uuid, candidates in sorted(discover_bridges(networks, bridges).items()):
        if len(candidates) == 1:
            print(f"{host_net_uuid} -> {candidates[0]}")
        elif not candidates:
            print(f"{host_net_uuid} -> UNKNOWN")
        else:
            print(f"{host_net_uuid} -> AMBIGUOUS {', '.join(candidates)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
