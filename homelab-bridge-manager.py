#!/usr/bin/env python3
"""Discover UTM Host Only bridges and optionally apply safe VLAN attachments."""

import argparse
import contextlib
import datetime
import errno
import fcntl
import hashlib
import json
import os
import plistlib
import re
import socket
import stat
import subprocess
import sys
import uuid as uuid_module
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Dict, List, Optional, Set


DEFAULT_UTM_DOCUMENTS = (
    Path.home() / "Library/Containers/com.utmapp.UTM/Data/Documents"
)
ROOT_INSTALL_MANAGER_DIRECTORY = Path("/Library/HomelabBridgeManager")
HOMELAB_MANAGER_DIRECTORY = ROOT_INSTALL_MANAGER_DIRECTORY
INVENTORY_POLICY_PATH = HOMELAB_MANAGER_DIRECTORY / "inventory-policy.json"
NETWORK_CONFIG_PATH = HOMELAB_MANAGER_DIRECTORY / "networks.json"
INVENTORY_DIRECTORY = HOMELAB_MANAGER_DIRECTORY / "inbox"
INVENTORY_PATH = INVENTORY_DIRECTORY / "utm-inventory.json"
EXECUTOR_STATE_DIRECTORY = HOMELAB_MANAGER_DIRECTORY / "state"
EXECUTOR_STATE_PATH = EXECUTOR_STATE_DIRECTORY / "executor-state.json"
EXECUTOR_STATE_MAX_BYTES = 16 * 1024
TRANSACTION_GUARD_PATH = EXECUTOR_STATE_DIRECTORY / "transaction-guard.json"
TRANSACTION_GUARD_MAX_BYTES = 16 * 1024
AUTO_APPLY_AUTHORIZATION_PATH = (
    EXECUTOR_STATE_DIRECTORY / "auto-apply-authorization.json"
)
AUTO_APPLY_AUTHORIZATION_MAX_BYTES = 16 * 1024
DEFAULT_APPLY_LOCK = Path("/var/run/homelab-bridge-manager.lock")
IFCONFIG_TIMEOUT_SECONDS = 10
APPLY_TIMEOUT_SECONDS = 5
INVENTORY_MAX_BYTES = 1024 * 1024
INVENTORY_MAX_AGE_SECONDS = 60
INVENTORY_MAX_FUTURE_SKEW_SECONDS = 5
ROOT_UID = 0
ROOT_GID = 0
BRIDGE_PATTERN = re.compile(r"bridge\d+")
VLAN_INTERFACE_PATTERN = re.compile(r"vlan\d+")
VMNET_PATTERN = re.compile(r"vmenet\d+")
MAC_PATTERN = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")
FDB_MAC_PATTERN = re.compile(r"(?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}")
CANONICAL_UUID_PATTERN = re.compile(
    r"[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}"
)
INTERFACE_NAME_PATTERN = re.compile(r"[A-Za-z0-9_.-]+")
INTERFACE_HEADER_PATTERN = re.compile(r"^([^:\s]+): flags=")
FDB_ENTRY_PATTERN = re.compile(
    rf"^\s*(?P<mac>{FDB_MAC_PATTERN.pattern})"
    r"\s+Vlan(?P<vlan>\d+)\s+(?P<port>\S+)\s+"
    r"(?P<expires>\d+|static)(?P<flags>\s+flags=.*)?\s*$",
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
    invalid_bridge_ports: Dict[str, List[str]] = field(default_factory=dict)
    vmenet_owners: Dict[str, Dict[str, Set[str]]] = field(default_factory=dict)
    unverified_vmenet_ports: Dict[str, List[str]] = field(default_factory=dict)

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
    guest_macs: tuple
    bridge: str
    bridge_ifindex: int
    interface: str
    interface_ifindex: int
    parent: str
    parent_ifindex: int
    vlan_id: int
    bridge_memberships: tuple
    system_ifindices: tuple
    fdb_entries: tuple


@dataclass(frozen=True)
class ExecutionResult:
    status: str
    reason: str
    bridge: Optional[str] = None
    plan_action: Optional[str] = None
    state_error: Optional[str] = None
    selected: bool = False
    attempted: bool = False
    final_state: str = "UNKNOWN"
    final_guard: str = "UNKNOWN"


class LockUnavailable(Exception):
    pass


class ExecutorStateError(Exception):
    pass


@dataclass(frozen=True)
class ExecutorState:
    status: str
    updated_at: str
    reason: str


@dataclass(frozen=True)
class TransactionGuard:
    created_at: str
    reason: str


@dataclass(frozen=True)
class AutoApplyAuthorization:
    enabled_at: str
    policy_fingerprint: str
    config_fingerprint: str
    reason: str


@dataclass(frozen=True)
class InventoryPolicy:
    collector_uid: int
    inventory_path: Path
    maximum_age_seconds: int
    schema_version: int = 1
    allowed_networks: Optional[Dict[str, Set[str]]] = None


class InventoryWait(Exception):
    pass


class InventoryBlocked(Exception):
    pass


class PlannerBlocked(InventoryBlocked):
    def __init__(self, plans):
        self.plans = plans
        super().__init__(
            "; ".join(
                f"{name}: {plan.reason}"
                + (f" ({plan.bridge})" if plan.bridge else "")
                for name, plan in plans.items()
            )
        )


class InventoryIdentityChanged(Exception):
    pass


class DuplicateJsonKey(ValueError):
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
    seen_macs = {}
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

            mac = mac.lower()
            if strict and mac in seen_macs:
                raise ValueError(
                    f"duplicate Host NIC MAC {mac} in {config_path}; "
                    f"previously seen in {seen_macs[mac]}"
                )
            seen_macs[mac] = config_path
            networks.setdefault(host_net_uuid, set()).add(mac)
    return networks


def parse_fdb_entries(output):
    entries = []
    for line in output.splitlines():
        match = FDB_ENTRY_PATTERN.fullmatch(line)
        if not match:
            continue
        expires = match.group("expires")
        flags = match.group("flags") or ""
        is_static = expires.lower() == "static" or bool(
            re.search(r"\bSTATIC\b", flags, re.IGNORECASE)
        )
        expiry_seconds = 0 if expires.lower() == "static" else int(expires)
        entries.append(
            FdbEntry(
                mac=":".join(
                    part.zfill(2) for part in match.group("mac").lower().split(":")
                ),
                vlan=int(match.group("vlan")),
                port=match.group("port"),
                expires=expiry_seconds,
                is_static=is_static,
            )
        )
    return entries


def is_live_fdb_entry(entry):
    return not entry.is_static and entry.expires > 0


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
            if line.strip() and not FDB_ENTRY_PATTERN.fullmatch(line):
                snapshot.errors.append(
                    f"{bridge}: could not parse FDB entry: {line.strip()}"
                )
        # Separate VLANs may legitimately learn the same external MAC.
        mac_ports = {}
        for entry in entries:
            previous = mac_ports.setdefault((entry.vlan, entry.mac), entry.port)
            if previous != entry.port:
                snapshot.errors.append(
                    f"duplicate FDB MAC {entry.mac} on different ports: "
                    f"{bridge}/{previous} and {bridge}/{entry.port}"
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


def find_guest_mac_conflicts(networks, snapshot):
    guest_macs = set().union(*networks.values()) if networks else set()
    locations = {}
    for bridge, entries in snapshot.fdb_entries.items():
        for entry in entries:
            if entry.mac in guest_macs:
                locations.setdefault(entry.mac, set()).add((bridge, entry.port))
    return [
        f"duplicate VM FDB MAC {mac} on multiple bridges or ports: "
        + ", ".join(f"{bridge}/{port}" for bridge, port in sorted(found))
        for mac, found in sorted(locations.items())
        if len(found) > 1
    ]


def resolve_discovery(networks, snapshot):
    matches = {host_net_uuid: set() for host_net_uuid in networks}
    invalid_fdb_ports = {}
    invalid_bridge_ports = {}
    vmenet_owners = {bridge: {} for bridge in snapshot.bridge_members}

    for bridge, entries in snapshot.fdb_entries.items():
        members = snapshot.bridge_members.get(bridge, set())
        for entry in entries:
            if entry.port not in members:
                invalid_bridge_ports.setdefault(bridge, []).append(entry.port)
                for host_net_uuid, macs in networks.items():
                    if entry.mac in macs:
                        invalid_fdb_ports.setdefault(host_net_uuid, []).append(
                            f"{bridge}/{entry.port}"
                        )
                continue
            if not is_live_fdb_entry(entry):
                continue
            for host_net_uuid, macs in networks.items():
                if entry.mac not in macs:
                    continue
                if not VMNET_PATTERN.fullmatch(entry.port):
                    continue
                matches[host_net_uuid].add(bridge)
                vmenet_owners.setdefault(bridge, {}).setdefault(
                    entry.port, set()
                ).add(host_net_uuid)

    unverified_vmenet_ports = {}
    for bridge, members in snapshot.bridge_members.items():
        unverified = sorted(
            member
            for member in members
            if VMNET_PATTERN.fullmatch(member)
            and not vmenet_owners.get(bridge, {}).get(member)
        )
        if unverified:
            unverified_vmenet_ports[bridge] = unverified

    return DiscoveryResult(
        matches={
            host_net_uuid: sorted(bridges)
            for host_net_uuid, bridges in matches.items()
        },
        errors=snapshot.errors + find_guest_mac_conflicts(networks, snapshot),
        invalid_fdb_ports=invalid_fdb_ports,
        invalid_bridge_ports=invalid_bridge_ports,
        vmenet_owners=vmenet_owners,
        unverified_vmenet_ports=unverified_vmenet_ports,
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


def bridge_safety_block(config, bridge, discovery, snapshot):
    bridge_owners = reverse_bridge_matches(discovery.matches).get(bridge, set())
    if len(bridge_owners) > 1:
        return PlanResult(
            "BLOCK",
            f"{bridge} matches multiple HostNetUuid values: "
            + ", ".join(sorted(bridge_owners)),
            bridge=bridge,
        )

    invalid_bridge_ports = discovery.invalid_bridge_ports.get(bridge, [])
    if invalid_bridge_ports:
        return PlanResult(
            "BLOCK",
            f"{bridge} FDB ports are not bridge members: "
            + ", ".join(sorted(set(invalid_bridge_ports))),
            bridge=bridge,
        )

    members = snapshot.bridge_members.get(bridge)
    if members is None:
        return PlanResult(
            "BLOCK",
            f"{bridge} is not present in the interface snapshot",
            bridge=bridge,
        )

    port_owners = discovery.vmenet_owners.get(bridge, {})
    all_port_owners = set().union(*port_owners.values()) if port_owners else set()
    competing_owners = all_port_owners - {config.host_net_uuid}
    if competing_owners:
        return PlanResult(
            "BLOCK",
            f"{bridge} has vmenet ports associated with competing HostNetUuid values: "
            + ", ".join(sorted(competing_owners)),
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
    return None


def plan_network(config, networks, discovery, snapshot):
    vlan_info = snapshot.vlans.get(config.interface)
    if vlan_info is not None and vlan_info.vlan_id != config.vlan_id:
        return PlanResult(
            "BLOCK",
            f"{config.interface} has VLAN ID {vlan_info.vlan_id}, expected {config.vlan_id}",
        )
    if vlan_info is not None and vlan_info.parent != config.parent:
        return PlanResult(
            "BLOCK",
            f"{config.interface} parent is {vlan_info.parent}, expected {config.parent}",
        )
    def prerequisite_wait():
        if not discovery.complete:
            return PlanResult(
                "WAIT", "discovery is incomplete: " + "; ".join(discovery.errors)
            )
        if config.interface not in snapshot.interfaces:
            return PlanResult("WAIT", f"uplink {config.interface} is not present")
        if vlan_info is None:
            return PlanResult(
                "WAIT", f"VLAN information for {config.interface} is unavailable"
            )
        if config.parent not in snapshot.interfaces:
            return PlanResult("WAIT", f"parent interface {config.parent} is not present")
        return None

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
    for bridge in dict.fromkeys(candidates + connected_bridges):
        block = bridge_safety_block(config, bridge, discovery, snapshot)
        if block is not None:
            return block
    if not candidates:
        waiting = prerequisite_wait()
        if waiting is not None:
            return waiting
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
    if connected_bridges:
        current_bridge = connected_bridges[0]
        if current_bridge != bridge:
            return PlanResult(
                "BLOCK",
                f"{config.interface} belongs to {current_bridge}, not {bridge}",
                bridge=bridge,
            )

    waiting = prerequisite_wait()
    if waiting is not None:
        return waiting
    unverified_ports = discovery.unverified_vmenet_ports.get(bridge, [])
    if unverified_ports:
        return PlanResult(
            "WAIT",
            f"{bridge} has vmenet ports with unverified HostNetUuid membership: "
            + ", ".join(sorted(unverified_ports)),
            bridge=bridge,
        )
    if connected_bridges:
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


def plan_networks(configs, networks, discovery, snapshot):
    results = [
        plan_network(config, networks, discovery, snapshot) for config in configs
    ]
    for bridge, members in snapshot.bridge_members.items():
        attached = [
            index for index, config in enumerate(configs)
            if config.interface in members
        ]
        if len(attached) > 1:
            names = ", ".join(configs[index].interface for index in attached)
            for index in attached:
                results[index] = PlanResult(
                    "BLOCK", f"{bridge} contains multiple configured VLANs: {names}",
                    bridge,
                )
    return results


def format_plan(config, result):
    bridge = f" ({result.bridge})" if result.bridge else ""
    return f"DRY-RUN {config.name}: {result.action}{bridge} - {result.reason}"


def format_execution(config, result):
    bridge = f" ({result.bridge})" if result.bridge else ""
    action = f" [{result.plan_action}]" if result.plan_action else ""
    state_error = (
        f"; state error: {result.state_error}" if result.state_error else ""
    )
    return (
        f"APPLY {config.name}: {result.status}{action}{bridge} - "
        f"{result.reason}{state_error}"
    )


def apply_exit_code(results):
    if any(
        result.status in {"ABORTED", "FAILED", "UNVERIFIED"}
        or result.state_error is not None
        for result in results.values()
    ):
        return 1
    if any(result.plan_action == "BLOCK" for result in results.values()):
        return 3
    if any(result.status == "APPLIED" for result in results.values()) and any(
        result.plan_action == "WAIT" or result.status == "DEFERRED"
        for result in results.values()
    ):
        return 5
    if any(result.plan_action == "WAIT" for result in results.values()):
        return 2
    return 0


def format_execution_summary(configs, results):
    selected = [
        config.name for config in configs if results[config.name].selected
    ]
    attempted = sum(results[config.name].attempted for config in configs)
    verified = (
        [
            config.name for config in configs
            if results[config.name].status == "APPLIED"
        ]
        if apply_exit_code(results) in {0, 5}
        else []
    )
    pending = [
        config.name for config in configs
        if results[config.name].status == "DEFERRED"
        or results[config.name].plan_action == "WAIT"
    ]
    first = results[configs[0].name]
    return (
        f"APPLY SUMMARY: selected={','.join(selected) or '-'}; "
        f"attempted={attempted}; verified_changed={','.join(verified) or '-'}; "
        f"pending={','.join(pending) or '-'}; "
        f"final_state={first.final_state}; guard={first.final_guard}"
    )


def planner_exit_code(results):
    actions = [result.action for result in results]
    if "BLOCK" in actions:
        return 3
    if "WAIT" in actions:
        return 2
    return 0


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


def read_inventory_planning_state(networks):
    try:
        snapshot = get_interface_snapshot()
        discovery = resolve_discovery(networks, snapshot)
    except (
        OSError,
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
        ValueError,
    ) as error:
        reason = str(error)
        snapshot = InterfaceSnapshot(errors=[reason])
        discovery = DiscoveryResult(matches={}, errors=[reason])
    return networks, snapshot, discovery


def _inventory_identity_fingerprint(networks):
    return tuple(
        sorted(
            (host_net_uuid, tuple(sorted(macs)))
            for host_net_uuid, macs in networks.items()
        )
    )


def validate_inventory_policy_match(policy, networks, configs):
    if policy.schema_version != 2 or policy.allowed_networks is None:
        raise InventoryBlocked(
            "Inventory Apply requires a schema-version-2 allowlist policy"
        )
    if any(not policy.allowed_networks.get(config.host_net_uuid) for config in configs):
        raise InventoryBlocked(
            "configured network UUID is not present in inventory policy allowed_networks"
        )
    if networks != policy.allowed_networks:
        raise InventoryBlocked(
            "inventory UUID/MAC mapping does not exactly match "
            "policy allowed_networks"
        )


def inventory_policy_fingerprint(policy):
    allowed_networks = None
    if policy.allowed_networks is not None:
        allowed_networks = tuple(
            sorted(
                (host_net_uuid, tuple(sorted(macs)))
                for host_net_uuid, macs in policy.allowed_networks.items()
            )
        )
    return (
        policy.schema_version,
        policy.collector_uid,
        os.fspath(policy.inventory_path),
        policy.maximum_age_seconds,
        allowed_networks,
    )


def network_config_fingerprint(configs):
    return tuple(
        sorted(
            (
                config.name,
                config.host_net_uuid,
                config.interface,
                config.parent,
                config.vlan_id,
            )
            for config in configs
        )
    )


def stable_fingerprint(value):
    payload = json.dumps(
        value,
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(payload).hexdigest()}"


def inventory_policy_digest(policy):
    return stable_fingerprint(inventory_policy_fingerprint(policy))


def network_config_digest(configs):
    return stable_fingerprint(network_config_fingerprint(configs))


def make_inventory_configuration_revalidator(
    policy, configs, policy_path=None, config_path=None
):
    initial_policy_fingerprint = inventory_policy_fingerprint(policy)
    initial_config_fingerprint = network_config_fingerprint(configs)

    def revalidate():
        current_policy = policy
        if policy_path is not None:
            try:
                current_policy = load_inventory_policy(policy_path)
            except (InventoryBlocked, OSError, ValueError) as error:
                raise InventoryBlocked(
                    f"inventory policy could not be revalidated: {error}"
                ) from error
            if (
                inventory_policy_fingerprint(current_policy)
                != initial_policy_fingerprint
            ):
                raise InventoryBlocked("inventory policy changed during Apply")

        if config_path is not None:
            try:
                validate_root_controlled_file(
                    config_path,
                    "configuration",
                    expected_mode=0o600,
                    expected_gid=ROOT_GID,
                )
                current_file_configs = load_network_config(config_path)
            except (OSError, ValueError, RecursionError) as error:
                raise InventoryBlocked(
                    f"network configuration could not be revalidated: {error}"
                ) from error
            if (
                network_config_fingerprint(current_file_configs)
                != initial_config_fingerprint
            ):
                raise InventoryBlocked(
                    "network configuration changed during Apply"
                )
        return current_policy

    return revalidate


def make_inventory_planning_state_reader(
    policy, configs, policy_path=None, config_path=None,
    configuration_revalidator=None,
):
    initial_identity = None
    configuration_revalidator = configuration_revalidator or (
        make_inventory_configuration_revalidator(
            policy, configs, policy_path, config_path
        )
    )

    def read_inventory_state(vm_directories, current_configs):
        nonlocal initial_identity
        current_policy = configuration_revalidator()
        networks = read_inventory(current_policy)
        validate_inventory_policy_match(
            current_policy, networks, current_configs
        )
        identity = _inventory_identity_fingerprint(networks)
        if initial_identity is not None and identity != initial_identity:
            raise InventoryIdentityChanged(
                "inventory UUID/MAC mapping changed during Apply"
            )
        if initial_identity is None:
            initial_identity = identity
        return read_inventory_planning_state(networks)

    def read_planning_state(vm_directories, current_configs):
        return _read_consistent_planning_state_with_reader(
            read_inventory_state,
            vm_directories,
            current_configs,
        )

    return read_planning_state


def make_inventory_final_revalidator(configs, configuration_revalidator):
    def revalidate():
        policy = configuration_revalidator()
        try:
            networks = read_inventory(policy)
            validate_inventory_policy_match(policy, networks, configs)
        except (InventoryWait, InventoryBlocked):
            configuration_revalidator()
            raise
        except (OSError, ValueError, RecursionError) as error:
            configuration_revalidator()
            raise InventoryBlocked(
                f"inventory could not be revalidated: {error}"
            ) from error
        configuration_revalidator()

    return revalidate


def get_interface_indices():
    return {name: index for index, name in socket.if_nameindex()}


def relevant_interface_names(configs, snapshot, interface_indices):
    names = set(snapshot.bridge_members)
    names.update(snapshot.vlans)
    names.update(config.interface for config in configs)
    names.update(config.parent for config in configs)
    for members in snapshot.bridge_members.values():
        names.update(members)
    for vlan_info in snapshot.vlans.values():
        names.add(vlan_info.parent)
    names.update(
        name
        for name in interface_indices
        if BRIDGE_PATTERN.fullmatch(name)
        or VLAN_INTERFACE_PATTERN.fullmatch(name)
        or VMNET_PATTERN.fullmatch(name)
    )
    return names


def read_consistent_planning_state(vm_directories, configs):
    def read_direct_state(directories, _configs):
        return read_planning_state(directories)

    return _read_consistent_planning_state_with_reader(
        read_direct_state,
        vm_directories,
        configs,
    )


def _read_consistent_planning_state_with_reader(
    state_reader, vm_directories, configs
):
    try:
        before_indices = get_interface_indices()
    except OSError as error:
        reason = f"could not read interface indices before snapshot: {error}"
        snapshot = InterfaceSnapshot(errors=[reason])
        return {}, snapshot, DiscoveryResult(matches={}, errors=[reason]), {}

    networks, snapshot, discovery = state_reader(vm_directories, configs)
    try:
        after_indices = get_interface_indices()
    except OSError as error:
        reason = f"could not read interface indices after snapshot: {error}"
        snapshot.errors.append(reason)
        discovery.errors.append(reason)
        return networks, snapshot, discovery, before_indices

    relevant = relevant_interface_names(configs, snapshot, before_indices)
    relevant.update(relevant_interface_names(configs, snapshot, after_indices))
    changed = sorted(
        name
        for name in relevant
        if before_indices.get(name) != after_indices.get(name)
    )
    if changed:
        reason = (
            "network interface identity changed while taking snapshot: "
            + ", ".join(changed)
        )
        snapshot.errors.append(reason)
        discovery.errors.append(reason)
    return networks, snapshot, discovery, after_indices


def validate_root_controlled_file(
    path,
    description,
    owner_uid=ROOT_UID,
    expected_mode=None,
    expected_gid=None,
):
    absolute_path = Path(os.path.abspath(os.fspath(path)))
    if not absolute_path.is_file():
        raise ValueError(f"{description} must be a regular file: {absolute_path}")

    file_metadata = absolute_path.lstat()
    if expected_mode is not None and stat.S_IMODE(file_metadata.st_mode) != expected_mode:
        raise PermissionError(
            f"{description} must have mode {expected_mode:04o}: {absolute_path}"
        )
    if expected_gid is not None and file_metadata.st_gid != expected_gid:
        raise PermissionError(
            f"{description} must have group GID {expected_gid}: {absolute_path}"
        )

    for candidate in (absolute_path, *absolute_path.parents):
        metadata = candidate.lstat()
        if stat.S_ISLNK(metadata.st_mode):
            raise PermissionError(f"{description} path must not contain symlinks: {candidate}")
        if metadata.st_uid != owner_uid or metadata.st_mode & (
            stat.S_IWGRP | stat.S_IWOTH
        ):
            owner_requirement = (
                "root-owned" if owner_uid == 0 else f"owned by UID {owner_uid}"
            )
            raise PermissionError(
                f"{description} path must be {owner_requirement} and not "
                "group/world-writable: "
                f"{candidate}"
            )


def _reject_duplicate_json_keys(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise DuplicateJsonKey(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def _reject_json_constant(value):
    raise ValueError(f"invalid JSON constant: {value}")


def _decode_json(raw, description):
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        DuplicateJsonKey,
        RecursionError,
        ValueError,
    ) as error:
        raise InventoryBlocked(f"{description} is not valid JSON: {error}")


def _open_readonly_nofollow(directory=False):
    required = ("O_NOFOLLOW", "O_NONBLOCK")
    if directory:
        required += ("O_DIRECTORY",)
    if any(not hasattr(os, flag) for flag in required):
        raise InventoryBlocked("platform does not support safe inventory file opening")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if directory:
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    return flags


def _read_open_file(
    descriptor,
    description,
    expected_uid,
    expected_mode,
    max_bytes,
    expected_gid=None,
):
    metadata = os.fstat(descriptor)
    if not stat.S_ISREG(metadata.st_mode):
        raise InventoryBlocked(f"{description} must be a regular file")
    if metadata.st_uid != expected_uid:
        raise InventoryBlocked(
            f"{description} owner UID {metadata.st_uid} does not match "
            f"expected UID {expected_uid}"
        )
    if expected_gid is not None and metadata.st_gid != expected_gid:
        raise InventoryBlocked(
            f"{description} group GID {metadata.st_gid} does not match "
            f"expected GID {expected_gid}"
        )
    if stat.S_IMODE(metadata.st_mode) != expected_mode:
        raise InventoryBlocked(
            f"{description} mode must be {expected_mode:04o}"
        )
    if metadata.st_size > max_bytes:
        raise InventoryBlocked(
            f"{description} exceeds the {max_bytes}-byte size limit"
        )

    chunks = []
    total = 0
    while total <= max_bytes:
        chunk = os.read(descriptor, min(65536, max_bytes + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total > max_bytes:
        raise InventoryBlocked(
            f"{description} exceeds the {max_bytes}-byte size limit"
        )
    return b"".join(chunks)


def load_inventory_policy(policy_path):
    policy_path = Path(policy_path)
    if not policy_path.is_absolute() or policy_path != INVENTORY_POLICY_PATH:
        raise InventoryBlocked(
            f"inventory policy path must be {INVENTORY_POLICY_PATH}"
        )
    try:
        validate_root_controlled_file(policy_path, "inventory policy")
        descriptor = os.open(
            os.fspath(policy_path),
            _open_readonly_nofollow(),
        )
    except InventoryBlocked:
        raise
    except (OSError, ValueError) as error:
        raise InventoryBlocked(f"could not safely open inventory policy: {error}")

    try:
        raw = _read_open_file(
            descriptor,
            "inventory policy",
            ROOT_UID,
            0o600,
            16384,
            expected_gid=ROOT_GID,
        )
    except OSError as error:
        raise InventoryBlocked(f"could not read inventory policy: {error}")
    finally:
        os.close(descriptor)

    data = _decode_json(raw, "inventory policy")
    base_keys = {
        "schema_version",
        "collector_uid",
        "inventory_path",
        "maximum_age_seconds",
    }
    schema_version = data.get("schema_version") if isinstance(data, dict) else None
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version not in {1, 2}
    ):
        raise InventoryBlocked("inventory policy schema_version is unsupported")
    expected_keys = base_keys | ({"allowed_networks"} if schema_version == 2 else set())
    if not isinstance(data, dict) or set(data) != expected_keys:
        raise InventoryBlocked("inventory policy has an invalid shape")

    collector_uid = data["collector_uid"]
    maximum_age_seconds = data["maximum_age_seconds"]
    if (
        isinstance(collector_uid, bool)
        or not isinstance(collector_uid, int)
        or collector_uid <= 0
    ):
        raise InventoryBlocked("inventory policy collector_uid must be a user UID")
    if (
        isinstance(maximum_age_seconds, bool)
        or not isinstance(maximum_age_seconds, int)
        or not 1 <= maximum_age_seconds <= INVENTORY_MAX_AGE_SECONDS
    ):
        raise InventoryBlocked(
            "inventory policy maximum_age_seconds must be between 1 and "
            f"{INVENTORY_MAX_AGE_SECONDS}"
        )
    if data["inventory_path"] != os.fspath(INVENTORY_PATH):
        raise InventoryBlocked(
            f"inventory policy path must be {INVENTORY_PATH}"
        )
    allowed_networks = None
    if schema_version == 2:
        allowed_networks = _validate_allowed_networks(data["allowed_networks"])
    return InventoryPolicy(
        collector_uid=collector_uid,
        inventory_path=INVENTORY_PATH,
        maximum_age_seconds=maximum_age_seconds,
        schema_version=schema_version,
        allowed_networks=allowed_networks,
    )


def _validate_allowed_networks(value):
    if not isinstance(value, list) or not value:
        raise InventoryBlocked(
            "inventory policy allowed_networks must be a non-empty array"
        )
    allowed_networks = {}
    seen_macs = set()
    for index, network in enumerate(value):
        if not isinstance(network, dict) or set(network) != {"uuid", "macs"}:
            raise InventoryBlocked(
                f"inventory policy allowed_networks[{index}] has an invalid shape"
            )
        host_net_uuid = network["uuid"]
        if (
            not isinstance(host_net_uuid, str)
            or not CANONICAL_UUID_PATTERN.fullmatch(host_net_uuid)
            or normalize_uuid(host_net_uuid) != host_net_uuid
        ):
            raise InventoryBlocked(
                f"inventory policy allowed_networks[{index}].uuid "
                "must be a normalized UUID"
            )
        if host_net_uuid in allowed_networks:
            raise InventoryBlocked(
                f"inventory policy contains duplicate UUID {host_net_uuid}"
            )
        macs = network["macs"]
        if not isinstance(macs, list) or not macs:
            raise InventoryBlocked(
                f"inventory policy allowed_networks[{index}].macs "
                "must be a non-empty array"
            )
        normalized_macs = set()
        for mac in macs:
            if (
                not isinstance(mac, str)
                or not MAC_PATTERN.fullmatch(mac)
                or mac != mac.lower()
            ):
                raise InventoryBlocked(
                    f"inventory policy allowed_networks[{index}] contains "
                    "a non-normalized MAC"
                )
            if mac in seen_macs:
                raise InventoryBlocked(
                    f"inventory policy contains duplicate MAC {mac}"
                )
            seen_macs.add(mac)
            normalized_macs.add(mac)
        allowed_networks[host_net_uuid] = normalized_macs
    return allowed_networks


def _validate_inventory_directories(collector_uid):
    try:
        root_descriptor = os.open(
            os.fspath(HOMELAB_MANAGER_DIRECTORY),
            _open_readonly_nofollow(directory=True),
        )
    except (InventoryBlocked, OSError) as error:
        raise InventoryBlocked(
            f"could not safely open root-managed directory: {error}"
        )

    inbox_descriptor = None
    try:
        root_metadata = os.fstat(root_descriptor)
        if not stat.S_ISDIR(root_metadata.st_mode):
            raise InventoryBlocked("root-managed path must be a directory")
        if (
            root_metadata.st_uid != ROOT_UID
            or root_metadata.st_gid != ROOT_GID
            or stat.S_IMODE(root_metadata.st_mode) != 0o755
        ):
            raise InventoryBlocked(
                "root-managed directory must be root:wheel with mode 0755"
            )
        try:
            inbox_descriptor = os.open(
                "inbox",
                _open_readonly_nofollow(directory=True),
                dir_fd=root_descriptor,
            )
        except (InventoryBlocked, OSError) as error:
            raise InventoryBlocked(f"could not safely open inventory inbox: {error}")
        inbox_metadata = os.fstat(inbox_descriptor)
        if not stat.S_ISDIR(inbox_metadata.st_mode):
            raise InventoryBlocked("inventory inbox must be a directory")
        if inbox_metadata.st_uid != collector_uid or stat.S_IMODE(
            inbox_metadata.st_mode
        ) != 0o700:
            raise InventoryBlocked(
                f"inventory inbox must be owned by UID {collector_uid} with mode 0700"
            )
        return root_descriptor, inbox_descriptor
    except Exception:
        if inbox_descriptor is not None:
            os.close(inbox_descriptor)
        os.close(root_descriptor)
        raise


def _validate_inventory_document(data, maximum_age_seconds, now=None):
    expected_keys = {
        "schema_version",
        "generated_at",
        "complete",
        "networks",
        "errors",
    }
    if not isinstance(data, dict) or set(data) != expected_keys:
        raise InventoryBlocked("inventory has an invalid top-level shape")
    if (
        isinstance(data["schema_version"], bool)
        or not isinstance(data["schema_version"], int)
        or data["schema_version"] != 1
    ):
        raise InventoryBlocked("inventory schema_version must be 1")
    if not isinstance(data["complete"], bool):
        raise InventoryBlocked("inventory complete must be a boolean")
    if not isinstance(data["networks"], list):
        raise InventoryBlocked("inventory networks must be an array")
    if not isinstance(data["errors"], list) or any(
        not isinstance(error, str) for error in data["errors"]
    ):
        raise InventoryBlocked("inventory errors must be an array of strings")

    generated_at = data["generated_at"]
    if not isinstance(generated_at, str) or not (
        generated_at.endswith("Z") or generated_at.endswith("+00:00")
    ):
        raise InventoryBlocked("inventory generated_at must be a UTC timestamp")
    try:
        timestamp_value = generated_at
        if timestamp_value.endswith("Z"):
            timestamp_value = timestamp_value[:-1] + "+00:00"
        generated = datetime.datetime.fromisoformat(timestamp_value)
    except ValueError as error:
        raise InventoryBlocked(f"inventory generated_at is invalid: {error}")
    if generated.tzinfo is None or generated.utcoffset() != datetime.timedelta(0):
        raise InventoryBlocked("inventory generated_at must use UTC")

    networks = {}
    seen_uuids = set()
    seen_macs = set()
    for index, network in enumerate(data["networks"]):
        if not isinstance(network, dict) or set(network) != {"uuid", "macs"}:
            raise InventoryBlocked(f"inventory networks[{index}] has an invalid shape")
        host_net_uuid = network["uuid"]
        if (
            not isinstance(host_net_uuid, str)
            or not CANONICAL_UUID_PATTERN.fullmatch(host_net_uuid)
            or normalize_uuid(host_net_uuid) != host_net_uuid
        ):
            raise InventoryBlocked(
                f"inventory networks[{index}].uuid is not a normalized UUID"
            )
        if host_net_uuid in seen_uuids:
            raise InventoryBlocked(f"inventory contains duplicate UUID {host_net_uuid}")
        seen_uuids.add(host_net_uuid)

        macs = network["macs"]
        if not isinstance(macs, list) or not macs:
            raise InventoryBlocked(
                f"inventory networks[{index}].macs must be a non-empty array"
            )
        normalized_macs = set()
        for mac in macs:
            if (
                not isinstance(mac, str)
                or not MAC_PATTERN.fullmatch(mac)
                or mac != mac.lower()
            ):
                raise InventoryBlocked(
                    f"inventory networks[{index}] contains a non-normalized MAC"
                )
            if mac in seen_macs:
                raise InventoryBlocked(f"inventory contains duplicate MAC {mac}")
            seen_macs.add(mac)
            normalized_macs.add(mac)
        networks[host_net_uuid] = normalized_macs

    if data["complete"] and data["errors"]:
        raise InventoryBlocked("complete inventory must have an empty errors array")

    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    if now.tzinfo is None or now.utcoffset() != datetime.timedelta(0):
        raise ValueError("now must be timezone-aware UTC")
    age_seconds = (now - generated).total_seconds()
    if age_seconds < -INVENTORY_MAX_FUTURE_SKEW_SECONDS:
        raise InventoryBlocked("inventory generated_at is too far in the future")
    if age_seconds > maximum_age_seconds:
        raise InventoryWait(
            f"inventory is stale ({int(age_seconds)} seconds old; "
            f"maximum is {maximum_age_seconds})"
        )
    if not data["complete"]:
        raise InventoryWait("inventory is marked incomplete")
    return networks


def read_inventory(policy, now=None):
    if policy.inventory_path != INVENTORY_PATH:
        raise InventoryBlocked("inventory policy path is not the fixed inbox path")

    root_descriptor, inbox_descriptor = _validate_inventory_directories(
        policy.collector_uid
    )
    inventory_descriptor = None
    try:
        try:
            inventory_descriptor = os.open(
                INVENTORY_PATH.name,
                _open_readonly_nofollow(),
                dir_fd=inbox_descriptor,
            )
        except FileNotFoundError:
            raise InventoryWait("inventory file is not present")
        except (InventoryBlocked, OSError) as error:
            raise InventoryBlocked(f"could not safely open inventory file: {error}")

        try:
            raw = _read_open_file(
                inventory_descriptor,
                "inventory file",
                policy.collector_uid,
                0o600,
                INVENTORY_MAX_BYTES,
            )
        except OSError as error:
            raise InventoryBlocked(f"could not read inventory file: {error}")
    finally:
        if inventory_descriptor is not None:
            os.close(inventory_descriptor)
        os.close(inbox_descriptor)
        os.close(root_descriptor)

    data = _decode_json(raw, "inventory")
    return _validate_inventory_document(
        data,
        policy.maximum_age_seconds,
        now=now,
    )


def validate_apply_paths(config_path):
    validate_root_controlled_file(Path(__file__), "manager script")
    validate_root_controlled_file(config_path, "configuration")


def execution_fingerprint(
    config, bridge, networks, snapshot, interface_indices, configs
):
    macs = networks.get(config.host_net_uuid)
    members = snapshot.bridge_members.get(bridge)
    if not macs or members is None:
        raise ValueError("the candidate bridge or its HostNetUuid MACs are unavailable")

    system_interfaces = relevant_interface_names(configs, snapshot, interface_indices)
    captured_interfaces = set(snapshot.bridge_members)
    captured_interfaces.update(
        member
        for bridge_members in snapshot.bridge_members.values()
        for member in bridge_members
    )
    captured_interfaces.update(snapshot.vlans)
    captured_interfaces.update(
        vlan_info.parent for vlan_info in snapshot.vlans.values()
    )
    required_interfaces = captured_interfaces | members | {
        bridge,
        config.interface,
        config.parent,
    }
    missing_indices = sorted(required_interfaces - interface_indices.keys())
    if missing_indices:
        raise ValueError(
            "interface indices are unavailable for: " + ", ".join(missing_indices)
        )

    fdb_entries = tuple(
        sorted(
            (entry.mac, entry.port, entry.vlan)
            for entry in snapshot.fdb_entries.get(bridge, [])
            if entry.mac in macs
            and entry.port in members
            and VMNET_PATTERN.fullmatch(entry.port)
            and is_live_fdb_entry(entry)
        )
    )
    if not fdb_entries:
        raise ValueError("the matching FDB entries are unavailable")

    bridge_memberships = tuple(
        sorted(
            (
                bridge_name,
                tuple(
                    sorted(
                        (member, interface_indices[member])
                        for member in bridge_members
                    )
                ),
            )
            for bridge_name, bridge_members in snapshot.bridge_members.items()
        )
    )
    return ExecutionFingerprint(
        host_net_uuid=config.host_net_uuid,
        guest_macs=tuple(sorted(mac.lower() for mac in macs)),
        bridge=bridge,
        bridge_ifindex=interface_indices[bridge],
        interface=config.interface,
        interface_ifindex=interface_indices[config.interface],
        parent=config.parent,
        parent_ifindex=interface_indices[config.parent],
        vlan_id=config.vlan_id,
        bridge_memberships=bridge_memberships,
        system_ifindices=tuple(
            sorted(
                (name, interface_indices[name])
                for name in system_interfaces
                if name in interface_indices
            )
        ),
        fdb_entries=fdb_entries,
    )


def verify_post_execution_fingerprint(before, after, config):
    unchanged_fields = (
        "host_net_uuid",
        "guest_macs",
        "bridge",
        "bridge_ifindex",
        "interface",
        "interface_ifindex",
        "parent",
        "parent_ifindex",
        "vlan_id",
        "system_ifindices",
        "fdb_entries",
    )
    if any(
        getattr(before, field_name) != getattr(after, field_name)
        for field_name in unchanged_fields
    ):
        return False

    expected_memberships = {
        bridge: set(members) for bridge, members in before.bridge_memberships
    }
    expected_memberships[before.bridge].add(
        (config.interface, before.interface_ifindex)
    )
    actual_memberships = {
        bridge: set(members) for bridge, members in after.bridge_memberships
    }
    return actual_memberships == expected_memberships


def other_networks_fingerprint(configs, selected, networks, snapshot, discovery):
    identities = []
    for config in configs:
        if config == selected:
            continue
        macs = networks.get(config.host_net_uuid, set())
        entries = tuple(sorted(
            (bridge, entry.mac, entry.port, entry.vlan)
            for bridge, bridge_entries in snapshot.fdb_entries.items()
            for entry in bridge_entries
            if entry.mac in macs and is_live_fdb_entry(entry)
        ))
        identities.append((
            config.host_net_uuid,
            config.interface in snapshot.interfaces,
            config.parent in snapshot.interfaces,
            snapshot.vlans.get(config.interface),
            tuple(discovery.matches.get(config.host_net_uuid, [])),
            entries,
        ))
    return _inventory_identity_fingerprint(networks), tuple(identities)


@contextlib.contextmanager
def exclusive_apply_lock(lock_path=None, wait=False, cleanup_errors=None):
    lock_path = lock_path or DEFAULT_APPLY_LOCK
    descriptor = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    locked = False
    active_error = None
    try:
        os.fchmod(descriptor, 0o600)
        try:
            operation = fcntl.LOCK_EX
            if not wait:
                operation |= fcntl.LOCK_NB
            fcntl.flock(descriptor, operation)
            locked = True
        except OSError as error:
            raise LockUnavailable(f"could not acquire apply lock: {error}") from error
        yield
    except BaseException as error:
        active_error = error
        raise
    finally:
        errors = []
        if locked:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            except OSError as error:
                errors.append(f"unlock failed: {error}")
        try:
            os.close(descriptor)
        except OSError as error:
            errors.append(f"close failed: {error}")
        if errors:
            detail = "; ".join(errors)
            if active_error is not None:
                try:
                    print(
                        f"APPLY LOCK: cleanup failed ({detail}); original error preserved",
                        file=sys.stderr,
                    )
                except OSError as report_error:
                    raise active_error from report_error
            elif cleanup_errors is not None:
                cleanup_errors.append(detail)
            else:
                raise OSError(f"apply lock cleanup failed: {detail}")


def run_ifconfig_addm(bridge, interface):
    return subprocess.run(
        ["/sbin/ifconfig", bridge, "addm", interface],
        capture_output=True,
        text=True,
        timeout=APPLY_TIMEOUT_SECONDS,
        check=False,
    )


def _state_directory_flags():
    required = ("O_DIRECTORY", "O_NOFOLLOW")
    if any(not hasattr(os, flag) for flag in required):
        raise ExecutorStateError(
            "platform does not support safe executor-state directory opening"
        )
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    return flags


def _state_file_flags():
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_NONBLOCK"):
        raise ExecutorStateError(
            "platform does not support safe executor-state file opening"
        )
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    return flags


def _validate_state_directory_fd(
    descriptor, description, expected_uid, expected_gid, expected_mode
):
    metadata = os.fstat(descriptor)
    if not stat.S_ISDIR(metadata.st_mode):
        raise ExecutorStateError(f"{description} must be a directory")
    if metadata.st_uid != expected_uid or metadata.st_gid != expected_gid:
        raise ExecutorStateError(
            f"{description} must be owned by UID {expected_uid}, "
            f"GID {expected_gid}"
        )
    if stat.S_IMODE(metadata.st_mode) != expected_mode:
        raise ExecutorStateError(
            f"{description} mode must be {expected_mode:04o}"
        )


def _open_executor_state_directory(
    state_directory,
    parent_directory,
    create,
    expected_uid,
    expected_gid,
):
    state_directory = Path(os.path.abspath(os.fspath(state_directory)))
    parent_directory = Path(os.path.abspath(os.fspath(parent_directory)))
    if state_directory.parent != parent_directory:
        raise ExecutorStateError(
            "executor state directory must be directly under its trusted parent"
        )

    parent_paths = (
        (parent_directory, *parent_directory.parents)
        if parent_directory == ROOT_INSTALL_MANAGER_DIRECTORY
        else (parent_directory,)
    )
    for candidate in parent_paths:
        try:
            metadata = candidate.lstat()
        except OSError as error:
            raise ExecutorStateError(
                f"could not validate executor state parent: {error}"
            ) from error
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            raise ExecutorStateError(
                f"executor state parent must not contain symlinks: {candidate}"
            )
        if metadata.st_uid != expected_uid or metadata.st_gid != expected_gid:
            raise ExecutorStateError(
                f"executor state parent must be owned by UID {expected_uid}, "
                f"GID {expected_gid}: {candidate}"
            )
        if metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ExecutorStateError(
                f"executor state parent must not be group/world writable: "
                f"{candidate}"
            )
        if candidate == ROOT_INSTALL_MANAGER_DIRECTORY and (
            stat.S_IMODE(metadata.st_mode) != 0o755
        ):
            raise ExecutorStateError(
                f"manager directory mode must be 0755: {candidate}"
            )

    parent_descriptor = -1
    state_descriptor = -1
    try:
        parent_descriptor = os.open(
            os.fspath(parent_directory), _state_directory_flags()
        )
        parent_metadata = os.fstat(parent_descriptor)
        if (
            not stat.S_ISDIR(parent_metadata.st_mode)
            or parent_metadata.st_uid != expected_uid
            or parent_metadata.st_gid != expected_gid
            or parent_metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        ):
            raise ExecutorStateError("trusted executor state parent changed")

        created = False
        if create:
            try:
                os.mkdir(state_directory.name, 0o700, dir_fd=parent_descriptor)
            except FileExistsError:
                pass
            else:
                created = True

        try:
            state_descriptor = os.open(
                state_directory.name,
                _state_directory_flags(),
                dir_fd=parent_descriptor,
            )
        except OSError as error:
            if error.errno == errno.ENOENT:
                raise ExecutorStateError(
                    "executor state directory is missing; run --state-init"
                ) from error
            raise ExecutorStateError(
                f"could not safely open executor state directory: {error}"
            ) from error

        if created:
            if os.geteuid() == ROOT_UID:
                os.fchown(state_descriptor, expected_uid, expected_gid)
            os.fchmod(state_descriptor, 0o700)
            os.fsync(parent_descriptor)
        _validate_state_directory_fd(
            state_descriptor,
            "executor state directory",
            expected_uid,
            expected_gid,
            0o700,
        )
        return state_descriptor
    except ExecutorStateError:
        if state_descriptor >= 0:
            os.close(state_descriptor)
        raise
    except OSError as error:
        if state_descriptor >= 0:
            os.close(state_descriptor)
        raise ExecutorStateError(
            f"could not open executor state directory: {error}"
        ) from error
    finally:
        if parent_descriptor >= 0:
            os.close(parent_descriptor)


def _read_state_document_at(
    directory_descriptor,
    filename,
    label,
    max_bytes,
    expected_uid,
    expected_gid,
    allow_missing=False,
):
    try:
        descriptor = os.open(
            filename, _state_file_flags(), dir_fd=directory_descriptor
        )
    except FileNotFoundError as error:
        if allow_missing:
            return None
        if label == "executor state":
            raise ExecutorStateError(
                "executor state file is missing; run --state-init"
            ) from error
        raise ExecutorStateError(
            f"{label} file is missing"
        ) from error
    except OSError as error:
        raise ExecutorStateError(
            f"could not safely open {label} file: {error}"
        ) from error

    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ExecutorStateError(f"{label} file must be regular")
        if metadata.st_uid != expected_uid or metadata.st_gid != expected_gid:
            raise ExecutorStateError(
                f"{label} file must be owned by UID {expected_uid}, "
                f"GID {expected_gid}"
            )
        if stat.S_IMODE(metadata.st_mode) != 0o600:
            raise ExecutorStateError(f"{label} file mode must be 0600")
        if metadata.st_size > max_bytes:
            raise ExecutorStateError(f"{label} file exceeds size limit")

        chunks = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(
                descriptor,
                min(4096, max_bytes + 1 - total),
            )
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise ExecutorStateError(f"{label} file exceeds size limit")
    except OSError as error:
        raise ExecutorStateError(
            f"could not read {label} file: {error}"
        ) from error
    finally:
        os.close(descriptor)

    try:
        return _decode_json(b"".join(chunks), label)
    except InventoryBlocked as error:
        raise ExecutorStateError(str(error)) from error


def _validate_state_timestamp(value, label):
    if not isinstance(value, str) or not value.endswith("Z") or len(value) > 40:
        raise ExecutorStateError(f"{label} must be a UTC timestamp")
    try:
        parsed_timestamp = datetime.datetime.fromisoformat(
            value[:-1] + "+00:00"
        )
    except ValueError as error:
        raise ExecutorStateError(f"{label} must be a UTC timestamp") from error
    if parsed_timestamp.utcoffset() != datetime.timedelta(0):
        raise ExecutorStateError(f"{label} must be UTC")


def _validate_state_reason(reason, label):
    if (
        not isinstance(reason, str)
        or not reason.strip()
        or len(reason) > 512
        or any(ord(character) < 32 or ord(character) == 127 for character in reason)
    ):
        raise ExecutorStateError(f"{label} is invalid")


def _read_executor_state_at(directory_descriptor, expected_uid, expected_gid):
    data = _read_state_document_at(
        directory_descriptor,
        EXECUTOR_STATE_PATH.name,
        "executor state",
        EXECUTOR_STATE_MAX_BYTES,
        expected_uid,
        expected_gid,
    )
    if data is None:
        raise ExecutorStateError(
            "executor state file is missing; run --state-init"
        )
    expected_keys = {"schema_version", "status", "updated_at", "reason"}
    if not isinstance(data, dict) or set(data) != expected_keys:
        raise ExecutorStateError("executor state has an invalid shape")
    schema_version = data["schema_version"]
    status = data["status"]
    updated_at = data["updated_at"]
    reason = data["reason"]
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version != 1
    ):
        raise ExecutorStateError("executor state schema_version must be 1")
    if not isinstance(status, str) or status not in {
        "READY",
        "IN_PROGRESS",
        "INHIBITED",
    }:
        raise ExecutorStateError("executor state status is unsupported")
    _validate_state_timestamp(updated_at, "executor state updated_at")
    _validate_state_reason(reason, "executor state reason")
    return ExecutorState(status, updated_at, reason)


def _read_executor_state_directory(
    state_directory, parent_directory, expected_uid, expected_gid
):
    directory_descriptor = _open_executor_state_directory(
        state_directory,
        parent_directory,
        False,
        expected_uid,
        expected_gid,
    )
    try:
        return _read_executor_state_at(
            directory_descriptor, expected_uid, expected_gid
        )
    finally:
        os.close(directory_descriptor)


def _read_transaction_guard_at(directory_descriptor, expected_uid, expected_gid):
    data = _read_state_document_at(
        directory_descriptor,
        TRANSACTION_GUARD_PATH.name,
        "transaction guard",
        TRANSACTION_GUARD_MAX_BYTES,
        expected_uid,
        expected_gid,
        allow_missing=True,
    )
    if data is None:
        return None
    expected_keys = {"schema_version", "created_at", "reason"}
    if not isinstance(data, dict) or set(data) != expected_keys:
        raise ExecutorStateError("transaction guard has an invalid shape")
    schema_version = data["schema_version"]
    created_at = data["created_at"]
    reason = data["reason"]
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version != 1
    ):
        raise ExecutorStateError("transaction guard schema_version must be 1")
    _validate_state_timestamp(created_at, "transaction guard created_at")
    _validate_state_reason(reason, "transaction guard reason")
    return TransactionGuard(created_at, reason)


def _read_transaction_guard_directory(
    state_directory, parent_directory, expected_uid, expected_gid
):
    directory_descriptor = _open_executor_state_directory(
        state_directory,
        parent_directory,
        False,
        expected_uid,
        expected_gid,
    )
    try:
        return _read_transaction_guard_at(
            directory_descriptor, expected_uid, expected_gid
        )
    finally:
        os.close(directory_descriptor)


def _safe_state_reason(reason):
    cleaned = " ".join(str(reason).split())
    cleaned = "".join(
        character
        if ord(character) >= 32 and ord(character) != 127
        else " "
        for character in cleaned
    )
    cleaned = " ".join(cleaned.split())
    return cleaned[:512] or "unspecified executor state transition"


def _make_executor_state(status, reason):
    return ExecutorState(
        status=status,
        updated_at=datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z"),
        reason=_safe_state_reason(reason),
    )


def _persist_executor_state(
    state,
    state_directory,
    parent_directory,
    expected_uid,
    expected_gid,
    expected_current_status=None,
    create_only=False,
):
    _persist_state_document(
        {
            "schema_version": 1,
            "status": state.status,
            "updated_at": state.updated_at,
            "reason": state.reason,
        },
        EXECUTOR_STATE_PATH.name,
        "executor state",
        EXECUTOR_STATE_MAX_BYTES,
        state_directory,
        parent_directory,
        expected_uid,
        expected_gid,
        expected_current_status=expected_current_status,
        create_only=create_only,
    )


def _persist_state_document(
    document,
    filename,
    label,
    max_bytes,
    state_directory,
    parent_directory,
    expected_uid,
    expected_gid,
    expected_current_status=None,
    create_only=False,
):
    directory_descriptor = _open_executor_state_directory(
        state_directory,
        parent_directory,
        False,
        expected_uid,
        expected_gid,
    )
    if filename not in {
        EXECUTOR_STATE_PATH.name,
        TRANSACTION_GUARD_PATH.name,
        AUTO_APPLY_AUTHORIZATION_PATH.name,
    }:
        os.close(directory_descriptor)
        raise ExecutorStateError("unsupported executor state filename")
    temporary_name = f".{filename}.{os.getpid()}.{os.urandom(8).hex()}"
    temporary_descriptor = -1
    try:
        if create_only:
            try:
                os.stat(
                    filename,
                    dir_fd=directory_descriptor,
                    follow_symlinks=False,
                )
            except FileNotFoundError:
                pass
            else:
                raise ExecutorStateError(
                    f"{label} already exists; initialization will not replace it"
                )
        elif filename == EXECUTOR_STATE_PATH.name:
            current_state = _read_executor_state_at(
                directory_descriptor, expected_uid, expected_gid
            )
            if (
                expected_current_status is not None
                and current_state.status != expected_current_status
            ):
                raise ExecutorStateError(
                    "executor state changed unexpectedly from "
                    f"{expected_current_status} to {current_state.status}"
                )

        payload = json.dumps(
            document, ensure_ascii=False, sort_keys=True
        ).encode("utf-8") + b"\n"
        if len(payload) > max_bytes:
            raise ExecutorStateError(f"{label} exceeds size limit")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        flags |= getattr(os, "O_NOFOLLOW", 0)
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        temporary_descriptor = os.open(
            temporary_name,
            flags,
            0o600,
            dir_fd=directory_descriptor,
        )
        if os.geteuid() == ROOT_UID:
            os.fchown(temporary_descriptor, expected_uid, expected_gid)
        os.fchmod(temporary_descriptor, 0o600)
        metadata = os.fstat(temporary_descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != expected_uid
            or metadata.st_gid != expected_gid
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise ExecutorStateError(f"temporary {label} file has unsafe metadata")
        offset = 0
        while offset < len(payload):
            written = os.write(temporary_descriptor, payload[offset:])
            if written <= 0:
                raise OSError("short write while storing executor state")
            offset += written
        os.fsync(temporary_descriptor)
        os.close(temporary_descriptor)
        temporary_descriptor = -1
        os.replace(
            temporary_name,
            filename,
            src_dir_fd=directory_descriptor,
            dst_dir_fd=directory_descriptor,
        )
        os.fsync(directory_descriptor)
    except ExecutorStateError:
        raise
    except OSError as error:
        raise ExecutorStateError(
            f"could not durably store {label}: {error}"
        ) from error
    finally:
        if temporary_descriptor >= 0:
            os.close(temporary_descriptor)
        with contextlib.suppress(OSError):
            os.unlink(temporary_name, dir_fd=directory_descriptor)
        os.close(directory_descriptor)


def _make_transaction_guard(reason):
    return TransactionGuard(
        created_at=datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z"),
        reason=_safe_state_reason(reason),
    )


def _persist_transaction_guard(
    guard,
    state_directory,
    parent_directory,
    expected_uid,
    expected_gid,
):
    _persist_state_document(
        {
            "schema_version": 1,
            "created_at": guard.created_at,
            "reason": guard.reason,
        },
        TRANSACTION_GUARD_PATH.name,
        "transaction guard",
        TRANSACTION_GUARD_MAX_BYTES,
        state_directory,
        parent_directory,
        expected_uid,
        expected_gid,
        create_only=True,
    )


def read_executor_state(
    state_directory=None,
    parent_directory=None,
    expected_uid=None,
    expected_gid=None,
):
    state_directory = state_directory or EXECUTOR_STATE_DIRECTORY
    parent_directory = parent_directory or HOMELAB_MANAGER_DIRECTORY
    expected_uid = ROOT_UID if expected_uid is None else expected_uid
    expected_gid = ROOT_GID if expected_gid is None else expected_gid
    return _read_executor_state_directory(
        state_directory, parent_directory, expected_uid, expected_gid
    )


def read_transaction_guard(
    state_directory=None,
    parent_directory=None,
    expected_uid=None,
    expected_gid=None,
):
    state_directory = state_directory or EXECUTOR_STATE_DIRECTORY
    parent_directory = parent_directory or HOMELAB_MANAGER_DIRECTORY
    expected_uid = ROOT_UID if expected_uid is None else expected_uid
    expected_gid = ROOT_GID if expected_gid is None else expected_gid
    return _read_transaction_guard_directory(
        state_directory, parent_directory, expected_uid, expected_gid
    )


def _read_auto_apply_authorization_at(
    directory_descriptor, expected_uid, expected_gid
):
    data = _read_state_document_at(
        directory_descriptor,
        AUTO_APPLY_AUTHORIZATION_PATH.name,
        "auto-apply authorization",
        AUTO_APPLY_AUTHORIZATION_MAX_BYTES,
        expected_uid,
        expected_gid,
        allow_missing=True,
    )
    if data is None:
        return None
    expected_keys = {
        "schema_version",
        "enabled_at",
        "policy_fingerprint",
        "config_fingerprint",
        "reason",
    }
    if not isinstance(data, dict) or set(data) != expected_keys:
        raise ExecutorStateError("auto-apply authorization has an invalid shape")
    schema_version = data["schema_version"]
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version != 1
    ):
        raise ExecutorStateError(
            "auto-apply authorization schema_version must be 1"
        )
    enabled_at = data["enabled_at"]
    _validate_state_timestamp(enabled_at, "auto-apply authorization enabled_at")
    policy_fingerprint = data["policy_fingerprint"]
    config_fingerprint = data["config_fingerprint"]
    for label, fingerprint in (
        ("policy", policy_fingerprint),
        ("config", config_fingerprint),
    ):
        if (
            not isinstance(fingerprint, str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", fingerprint)
        ):
            raise ExecutorStateError(
                f"auto-apply authorization {label} fingerprint is invalid"
            )
    reason = data["reason"]
    _validate_state_reason(reason, "auto-apply authorization reason")
    return AutoApplyAuthorization(
        enabled_at,
        policy_fingerprint,
        config_fingerprint,
        reason,
    )


def read_auto_apply_authorization(
    state_directory=None,
    parent_directory=None,
    expected_uid=None,
    expected_gid=None,
):
    state_directory = state_directory or EXECUTOR_STATE_DIRECTORY
    parent_directory = parent_directory or HOMELAB_MANAGER_DIRECTORY
    expected_uid = ROOT_UID if expected_uid is None else expected_uid
    expected_gid = ROOT_GID if expected_gid is None else expected_gid
    directory_descriptor = _open_executor_state_directory(
        state_directory,
        parent_directory,
        False,
        expected_uid,
        expected_gid,
    )
    try:
        return _read_auto_apply_authorization_at(
            directory_descriptor, expected_uid, expected_gid
        )
    finally:
        os.close(directory_descriptor)


def _persist_auto_apply_authorization(
    authorization,
    state_directory=None,
    parent_directory=None,
    expected_uid=None,
    expected_gid=None,
):
    state_directory = state_directory or EXECUTOR_STATE_DIRECTORY
    parent_directory = parent_directory or HOMELAB_MANAGER_DIRECTORY
    expected_uid = ROOT_UID if expected_uid is None else expected_uid
    expected_gid = ROOT_GID if expected_gid is None else expected_gid
    _persist_state_document(
        {
            "schema_version": 1,
            "enabled_at": authorization.enabled_at,
            "policy_fingerprint": authorization.policy_fingerprint,
            "config_fingerprint": authorization.config_fingerprint,
            "reason": authorization.reason,
        },
        AUTO_APPLY_AUTHORIZATION_PATH.name,
        "auto-apply authorization",
        AUTO_APPLY_AUTHORIZATION_MAX_BYTES,
        state_directory,
        parent_directory,
        expected_uid,
        expected_gid,
    )


def _remove_auto_apply_authorization(
    state_directory=None,
    parent_directory=None,
    expected_uid=None,
    expected_gid=None,
):
    state_directory = state_directory or EXECUTOR_STATE_DIRECTORY
    parent_directory = parent_directory or HOMELAB_MANAGER_DIRECTORY
    expected_uid = ROOT_UID if expected_uid is None else expected_uid
    expected_gid = ROOT_GID if expected_gid is None else expected_gid
    directory_descriptor = _open_executor_state_directory(
        state_directory,
        parent_directory,
        False,
        expected_uid,
        expected_gid,
    )
    try:
        removed = True
        try:
            os.unlink(
                AUTO_APPLY_AUTHORIZATION_PATH.name,
                dir_fd=directory_descriptor,
            )
        except FileNotFoundError:
            removed = False
        os.fsync(directory_descriptor)
        return removed
    except OSError as error:
        raise ExecutorStateError(
            f"could not durably remove auto-apply authorization: {error}"
        ) from error
    finally:
        os.close(directory_descriptor)


def _transaction_guard_exists(
    state_directory, parent_directory, expected_uid, expected_gid
):
    directory_descriptor = _open_executor_state_directory(
        state_directory,
        parent_directory,
        False,
        expected_uid,
        expected_gid,
    )
    try:
        try:
            os.stat(
                TRANSACTION_GUARD_PATH.name,
                dir_fd=directory_descriptor,
                follow_symlinks=False,
            )
        except FileNotFoundError:
            return False
        return True
    except OSError as error:
        raise ExecutorStateError(
            f"could not inspect transaction guard: {error}"
        ) from error
    finally:
        os.close(directory_descriptor)


def _remove_transaction_guard(
    state_directory, parent_directory, expected_uid, expected_gid
):
    directory_descriptor = _open_executor_state_directory(
        state_directory,
        parent_directory,
        False,
        expected_uid,
        expected_gid,
    )
    try:
        try:
            os.unlink(TRANSACTION_GUARD_PATH.name, dir_fd=directory_descriptor)
        except FileNotFoundError:
            return False
        os.fsync(directory_descriptor)
        return True
    except OSError as error:
        raise ExecutorStateError(
            f"could not durably remove transaction guard: {error}"
        ) from error
    finally:
        os.close(directory_descriptor)


def initialize_executor_state(
    state_directory=None,
    parent_directory=None,
    expected_uid=None,
    expected_gid=None,
):
    state_directory = state_directory or EXECUTOR_STATE_DIRECTORY
    parent_directory = parent_directory or HOMELAB_MANAGER_DIRECTORY
    expected_uid = ROOT_UID if expected_uid is None else expected_uid
    expected_gid = ROOT_GID if expected_gid is None else expected_gid
    directory_descriptor = _open_executor_state_directory(
        state_directory,
        parent_directory,
        True,
        expected_uid,
        expected_gid,
    )
    os.close(directory_descriptor)
    if _transaction_guard_exists(
        state_directory, parent_directory, expected_uid, expected_gid
    ):
        raise ExecutorStateError(
            "transaction guard exists; --state-init cannot bypass it"
        )
    _persist_executor_state(
        _make_executor_state("READY", "initialized by administrator"),
        state_directory,
        parent_directory,
        expected_uid,
        expected_gid,
        create_only=True,
    )


def clear_executor_inhibition(
    reason,
    state_directory=None,
    parent_directory=None,
    expected_uid=None,
    expected_gid=None,
):
    if not isinstance(reason, str):
        raise ExecutorStateError("clear-inhibit reason is required")
    reason = reason.strip()
    if (
        not reason
        or len(reason) > 512
        or any(ord(character) < 32 or ord(character) == 127 for character in reason)
    ):
        raise ExecutorStateError(
            "clear-inhibit reason must be 1-512 printable characters"
        )
    state_directory = state_directory or EXECUTOR_STATE_DIRECTORY
    parent_directory = parent_directory or HOMELAB_MANAGER_DIRECTORY
    expected_uid = ROOT_UID if expected_uid is None else expected_uid
    expected_gid = ROOT_GID if expected_gid is None else expected_gid
    current_state = read_executor_state(
        state_directory, parent_directory, expected_uid, expected_gid
    )
    guard_exists = _transaction_guard_exists(
        state_directory, parent_directory, expected_uid, expected_gid
    )
    if current_state.status not in {"INHIBITED", "IN_PROGRESS"} and not guard_exists:
        raise ExecutorStateError(
            f"executor state is {current_state.status} and no transaction guard "
            "is present; it is not inhibited"
        )
    _remove_auto_apply_authorization(
        state_directory, parent_directory, expected_uid, expected_gid
    )
    _persist_executor_state(
        _make_executor_state("READY", f"cleared by administrator: {reason}"),
        state_directory,
        parent_directory,
        expected_uid,
        expected_gid,
        expected_current_status=current_state.status,
    )
    if guard_exists:
        try:
            _remove_transaction_guard(
                state_directory, parent_directory, expected_uid, expected_gid
            )
        except ExecutorStateError as error:
            raise ExecutorStateError(
                "executor state is READY with the administrator's reason "
                f"recorded, but transaction guard cleanup failed: {error}"
            ) from error


def inhibit_for_startup_apply_failure(reason):
    with exclusive_apply_lock():
        current_state = read_executor_state()
        current_guard = read_transaction_guard()
        if current_state.status == "INHIBITED":
            return "persistent inhibition is already active"
        if current_state.status != "READY":
            raise ExecutorStateError(
                f"executor state is {current_state.status}; "
                "state was not changed"
            )
        if current_guard is not None:
            raise ExecutorStateError(
                "transaction guard is present; state was not changed"
            )
        _persist_executor_state(
            _make_executor_state(
                "INHIBITED",
                f"Apply precondition failed before execution: {reason}",
            ),
            EXECUTOR_STATE_DIRECTORY,
            HOMELAB_MANAGER_DIRECTORY,
            ROOT_UID,
            ROOT_GID,
            expected_current_status="READY",
        )
    return "persistent inhibition recorded"


def mark_other_networks_aborted(configs, selected_index, results):
    for index, config in enumerate(configs):
        if index == selected_index:
            continue
        results[config.name] = ExecutionResult(
            "ABORTED",
            "stopped after a previous network could not be safely completed",
        )


def mark_other_networks_blocked(configs, selected_index, results):
    for index, config in enumerate(configs):
        if index == selected_index:
            continue
        results[config.name] = ExecutionResult(
            "SKIPPED", "a previous network returned BLOCK", plan_action="BLOCK"
        )


def apply_networks(
    configs,
    vm_directories,
    lock_path=None,
    state_directory=None,
    state_parent_directory=None,
    state_owner_uid=None,
    state_owner_gid=None,
    planning_state_reader=None,
    configuration_revalidator=None,
    inventory_revalidator=None,
    lock_already_held=False,
):
    results = {}
    state_directory = state_directory or EXECUTOR_STATE_DIRECTORY
    state_parent_directory = (
        state_parent_directory or HOMELAB_MANAGER_DIRECTORY
    )
    state_owner_uid = ROOT_UID if state_owner_uid is None else state_owner_uid
    state_owner_gid = ROOT_GID if state_owner_gid is None else state_owner_gid
    state_in_progress = False
    guard_active = False
    final_state = "UNKNOWN"
    final_guard = "UNKNOWN"
    selected_config = None
    attempted = set()
    initial_other_fingerprint = None
    planning_state_reader = (
        planning_state_reader or read_consistent_planning_state
    )

    def read_planning_state():
        planning = planning_state_reader(vm_directories, configs)
        if selected_config is not None and len(configs) > 1:
            networks, snapshot, discovery, _indices = planning
            plans = plan_networks(configs, networks, discovery, snapshot)
            blocks = {
                config.name: plan
                for config, plan in zip(configs, plans)
                if plan.action == "BLOCK"
            }
            if blocks:
                raise PlannerBlocked(dict(sorted(blocks.items())))
            if other_networks_fingerprint(
                configs, selected_config, networks, snapshot, discovery
            ) != initial_other_fingerprint:
                raise InventoryIdentityChanged(
                    "another managed network's identity changed during Apply"
                )
        return planning

    def finish(current_results):
        return {
            name: replace(
                result,
                selected=selected_config is not None
                and selected_config.name == name,
                attempted=name in attempted,
                final_state=final_state,
                final_guard=final_guard,
            )
            for name, result in current_results.items()
        }

    def revalidate_configuration(phase):
        if configuration_revalidator is None:
            return
        try:
            configuration_revalidator()
        except (InventoryBlocked, OSError, ValueError, RecursionError) as error:
            raise InventoryBlocked(f"{phase}: {error}") from error

    def persist_state(status, reason, expected_current_status=None):
        nonlocal final_state
        try:
            _persist_executor_state(
                _make_executor_state(status, reason),
                state_directory,
                state_parent_directory,
                state_owner_uid,
                state_owner_gid,
                expected_current_status=expected_current_status,
            )
        except ExecutorStateError:
            final_state = "UNKNOWN"
            raise
        final_state = status

    def inhibit_after_failure(reason):
        persisted_reason, _persisted = inhibit_after_failure_with_status(reason)
        return persisted_reason

    def inhibit_after_failure_with_status(reason):
        try:
            persist_state(
                "INHIBITED",
                reason,
                expected_current_status="IN_PROGRESS",
            )
        except ExecutorStateError as error:
            return (
                f"{reason}; could not persist INHIBITED state, "
                f"IN_PROGRESS remains fail-closed: {error}",
                False,
            )
        return reason, True

    def inhibit_after_block(reason):
        expected_status = "IN_PROGRESS" if state_in_progress else "READY"
        try:
            persist_state(
                "INHIBITED",
                reason,
                expected_current_status=expected_status,
            )
        except ExecutorStateError as error:
            return f"{reason}; could not persist INHIBITED state: {error}", False
        return reason, True

    def record_planner_block(error, selected, post_change=False):
        for item, initial_plan in zip(configs, initial_plans):
            block = error.plans.get(item.name)
            if item == selected:
                previous = results[item.name]
                if not post_change and block is None:
                    results[item.name] = replace(
                        previous,
                        reason="not executed because another network returned BLOCK; "
                        + previous.reason,
                        plan_action=initial_plan.action,
                    )
                elif not post_change and block is not None:
                    results[item.name] = replace(
                        previous, bridge=block.bridge or previous.bridge,
                        plan_action="BLOCK",
                    )
                continue
            if block is not None:
                results[item.name] = ExecutionResult(
                    "SKIPPED", block.reason, block.bridge, "BLOCK"
                )
            else:
                results[item.name] = ExecutionResult(
                    "SKIPPED",
                    "not executed because another configured network returned BLOCK",
                    initial_plan.bridge,
                    initial_plan.action,
                )

    try:
        lock_context = (
            contextlib.nullcontext()
            if lock_already_held
            else exclusive_apply_lock(lock_path)
        )
        with lock_context:
            current_state = read_executor_state(
                state_directory,
                state_parent_directory,
                state_owner_uid,
                state_owner_gid,
            )
            final_state = current_state.status
            if current_state.status != "READY":
                raise ExecutorStateError(
                    f"state is {current_state.status}; administrator action "
                    "is required before another Apply"
                )
            current_guard = read_transaction_guard(
                state_directory,
                state_parent_directory,
                state_owner_uid,
                state_owner_gid,
            )
            final_guard = "PRESENT" if current_guard is not None else "ABSENT"
            if current_guard is not None:
                raise ExecutorStateError(
                    "transaction guard is present; administrator action is "
                    f"required before another Apply ({current_guard.reason})"
                )

            try:
                (
                    networks,
                    snapshot,
                    discovery,
                    interface_indices,
                ) = read_planning_state()
            except InventoryWait as error:
                return finish({
                    config.name: ExecutionResult(
                        "SKIPPED",
                        f"inventory is unavailable: {error}",
                        plan_action="WAIT",
                    )
                    for config in configs
                })
            except InventoryIdentityChanged as error:
                return finish({
                    config.name: ExecutionResult(
                        "ABORTED",
                        f"inventory identity changed before Apply: {error}",
                        plan_action="ADD",
                    )
                    for config in configs
                })
            except InventoryBlocked as error:
                reason = (
                    "inventory was blocked before Apply: "
                    f"{error}"
                )
                try:
                    persist_state(
                        "INHIBITED",
                        reason,
                        expected_current_status="READY",
                    )
                except ExecutorStateError as persist_error:
                    reason += (
                        "; persistent inhibition could not be stored: "
                        f"{persist_error}"
                    )
                    return finish({
                        config.name: ExecutionResult(
                            "ABORTED", reason, plan_action="BLOCK"
                        )
                        for config in configs
                    })
                return finish({
                    config.name: ExecutionResult(
                        "SKIPPED",
                        f"{reason}; persistent inhibition recorded",
                        plan_action="BLOCK",
                    )
                    for config in configs
                })
            initial_plans = plan_networks(configs, networks, discovery, snapshot)
            blocked_plans = [
                (config, plan)
                for config, plan in zip(configs, initial_plans)
                if plan.action == "BLOCK"
            ]
            if blocked_plans:
                block_reason = "; ".join(
                    f"{config.name}: {plan.reason}"
                    for config, plan in blocked_plans
                )
                try:
                    persist_state(
                        "INHIBITED",
                        f"Planner BLOCK during Apply: {block_reason}",
                        expected_current_status="READY",
                    )
                except ExecutorStateError as error:
                    reason = (
                        "Planner returned BLOCK and persistent inhibition "
                        f"could not be stored: {error}"
                    )
                    for config in configs:
                        results[config.name] = ExecutionResult(
                            "ABORTED", reason
                        )
                    return finish(results)

                for config, plan in zip(configs, initial_plans):
                    if plan.action == "BLOCK":
                        reason = f"{plan.reason}; persistent inhibition recorded"
                    else:
                        reason = (
                            "not executed because another configured network "
                            "returned BLOCK"
                        )
                    results[config.name] = ExecutionResult(
                        "SKIPPED", reason, plan.bridge, plan.action
                    )
                return finish(results)

            add_configs = sorted(
                (
                    config for config, plan in zip(configs, initial_plans)
                    if plan.action == "ADD"
                ),
                key=lambda config: config.host_net_uuid,
            )
            if add_configs:
                selected_config = add_configs[0]
                if len(configs) > 1:
                    initial_other_fingerprint = other_networks_fingerprint(
                        configs, selected_config, networks, snapshot, discovery
                    )

            for config_index, config in enumerate(configs):
                initial_plan = initial_plans[config_index]
                if initial_plan.action != "ADD":
                    results[config.name] = ExecutionResult(
                        "SKIPPED",
                        initial_plan.reason,
                        initial_plan.bridge,
                        initial_plan.action,
                    )
                    continue
                if config != selected_config:
                    results[config.name] = ExecutionResult(
                        "DEFERRED",
                        "another ADD candidate was selected for this run",
                        initial_plan.bridge,
                        "ADD",
                    )
                    continue

                bridge = initial_plan.bridge
                try:
                    initial_fingerprint = execution_fingerprint(
                        config,
                        bridge,
                        networks,
                        snapshot,
                        interface_indices,
                        configs,
                    )
                    (
                        current_networks,
                        current_snapshot,
                        current_discovery,
                        current_interface_indices,
                    ) = (
                        read_planning_state()
                    )
                    current_plan = plan_network(
                        config,
                        current_networks,
                        current_discovery,
                        current_snapshot,
                    )
                    if current_plan.action == "BLOCK":
                        reason, persisted = inhibit_after_block(
                            "Planner returned BLOCK during pre-Apply "
                            f"revalidation: {current_plan.reason}"
                        )
                        state_in_progress = False
                        results[config.name] = ExecutionResult(
                            "SKIPPED" if persisted else "ABORTED",
                            reason,
                            current_plan.bridge,
                            "BLOCK",
                        )
                        mark_other_networks_blocked(
                            configs, config_index, results
                        )
                        break
                    if current_plan.action != "ADD" or current_plan.bridge != bridge:
                        results[config.name] = ExecutionResult(
                            "ABORTED",
                            "planner result changed before execution: "
                            f"{current_plan.action} ({current_plan.reason})",
                            current_plan.bridge,
                            "ADD",
                        )
                        continue

                    current_fingerprint = execution_fingerprint(
                        config,
                        bridge,
                        current_networks,
                        current_snapshot,
                        current_interface_indices,
                        configs,
                    )
                    if current_fingerprint != initial_fingerprint:
                        results[config.name] = ExecutionResult(
                            "ABORTED",
                            "interface or FDB identity changed before execution",
                            bridge,
                            "ADD",
                        )
                        continue
                except InventoryWait as error:
                    results[config.name] = ExecutionResult(
                        "SKIPPED",
                        f"inventory became unavailable before Apply: {error}",
                        bridge,
                        "WAIT",
                    )
                    continue
                except InventoryIdentityChanged as error:
                    results[config.name] = ExecutionResult(
                        "ABORTED",
                        f"inventory identity changed before Apply: {error}",
                        bridge,
                        "ADD",
                    )
                    continue
                except InventoryBlocked as error:
                    reason, persisted = inhibit_after_block(
                        "Inventory BLOCK during pre-Apply revalidation: "
                        f"{error}"
                    )
                    state_in_progress = False
                    results[config.name] = ExecutionResult(
                        "SKIPPED" if persisted else "ABORTED",
                        reason,
                        bridge,
                        "BLOCK",
                    )
                    if isinstance(error, PlannerBlocked):
                        record_planner_block(error, config)
                    else:
                        mark_other_networks_blocked(
                            configs, config_index, results
                        )
                    break
                except (OSError, ValueError) as error:
                    results[config.name] = ExecutionResult(
                        "ABORTED",
                        f"could not revalidate before execution: {error}",
                        bridge,
                        "ADD",
                    )
                    continue

                if not guard_active:
                    try:
                        _persist_transaction_guard(
                            _make_transaction_guard(f"applying {config.name}"),
                            state_directory,
                            state_parent_directory,
                            state_owner_uid,
                            state_owner_gid,
                        )
                    except ExecutorStateError as error:
                        final_guard = "UNKNOWN"
                        results[config.name] = ExecutionResult(
                            "ABORTED",
                            "could not durably create transaction guard before "
                            f"ifconfig: {error}",
                            bridge,
                            "ADD",
                        )
                        mark_other_networks_aborted(
                            configs, config_index, results
                        )
                        break
                    guard_active = True
                    final_guard = "PRESENT"

                if not state_in_progress:
                    try:
                        persist_state(
                            "IN_PROGRESS",
                            f"applying {config.name}",
                            expected_current_status="READY",
                        )
                    except ExecutorStateError as error:
                        results[config.name] = ExecutionResult(
                            "ABORTED",
                            "could not persist IN_PROGRESS after creating the "
                            f"transaction guard: {error}",
                            bridge,
                            "ADD",
                        )
                        mark_other_networks_aborted(
                            configs, config_index, results
                        )
                        break
                    state_in_progress = True

                try:
                    (
                        final_networks,
                        final_snapshot,
                        final_discovery,
                        final_interface_indices,
                    ) = read_planning_state()
                    final_plan = plan_network(
                        config,
                        final_networks,
                        final_discovery,
                        final_snapshot,
                    )
                    if final_plan.action == "BLOCK":
                        reason, persisted = inhibit_after_block(
                            "Planner returned BLOCK during final pre-Apply "
                            f"revalidation: {final_plan.reason}"
                        )
                        state_in_progress = False
                        results[config.name] = ExecutionResult(
                            "SKIPPED" if persisted else "ABORTED",
                            reason,
                            final_plan.bridge,
                            "BLOCK",
                        )
                        mark_other_networks_blocked(
                            configs, config_index, results
                        )
                        break
                    if final_plan.action != "ADD" or final_plan.bridge != bridge:
                        results[config.name] = ExecutionResult(
                            "ABORTED",
                            "planner result changed after persistent "
                            "pre-Apply state: "
                            f"{final_plan.action} ({final_plan.reason})",
                            final_plan.bridge,
                            "ADD",
                        )
                        continue
                    final_fingerprint = execution_fingerprint(
                        config,
                        bridge,
                        final_networks,
                        final_snapshot,
                        final_interface_indices,
                        configs,
                    )
                    if final_fingerprint != initial_fingerprint:
                        results[config.name] = ExecutionResult(
                            "ABORTED",
                            "interface or FDB identity changed after "
                            "persistent pre-Apply state",
                            bridge,
                            "ADD",
                        )
                        continue
                except InventoryWait as error:
                    results[config.name] = ExecutionResult(
                        "SKIPPED",
                        f"inventory became unavailable after guard persistence: {error}",
                        bridge,
                        "WAIT",
                    )
                    continue
                except InventoryIdentityChanged as error:
                    results[config.name] = ExecutionResult(
                        "ABORTED",
                        f"inventory identity changed after guard persistence: "
                        f"{error}",
                        bridge,
                        "ADD",
                    )
                    continue
                except InventoryBlocked as error:
                    reason, persisted = inhibit_after_block(
                        "Inventory BLOCK during final pre-Apply revalidation: "
                        f"{error}"
                    )
                    state_in_progress = False
                    results[config.name] = ExecutionResult(
                        "SKIPPED" if persisted else "ABORTED",
                        reason,
                        bridge,
                        "BLOCK",
                    )
                    if isinstance(error, PlannerBlocked):
                        record_planner_block(error, config)
                    else:
                        mark_other_networks_blocked(
                            configs, config_index, results
                        )
                    break
                except (OSError, ValueError) as error:
                    results[config.name] = ExecutionResult(
                        "ABORTED",
                        f"could not revalidate after persistent pre-Apply "
                        f"state: {error}",
                        bridge,
                        "ADD",
                    )
                    continue

                try:
                    revalidate_configuration(
                        "Policy/configuration changed immediately before ifconfig"
                    )
                    if inventory_revalidator is not None:
                        inventory_revalidator()
                    if len(configs) > 1:
                        (
                            latest_networks,
                            latest_snapshot,
                            latest_discovery,
                            latest_indices,
                        ) = read_planning_state()
                        latest_plan = plan_network(
                            config, latest_networks, latest_discovery, latest_snapshot
                        )
                        if latest_plan.action == "WAIT":
                            raise InventoryWait(latest_plan.reason)
                        if latest_plan.action != "ADD" or latest_plan.bridge != bridge:
                            raise InventoryIdentityChanged(
                                f"selected target changed: {latest_plan.action} "
                                f"({latest_plan.reason})"
                            )
                        if execution_fingerprint(
                            config, bridge, latest_networks, latest_snapshot,
                            latest_indices, configs,
                        ) != initial_fingerprint:
                            raise InventoryIdentityChanged(
                                "interface or FDB identity changed before ifconfig"
                            )
                        revalidate_configuration(
                            "Policy/configuration changed immediately before ifconfig"
                        )
                        if inventory_revalidator is not None:
                            inventory_revalidator()
                except InventoryWait as error:
                    results[config.name] = ExecutionResult(
                        "SKIPPED", f"inventory unavailable before ifconfig: {error}",
                        bridge, "WAIT",
                    )
                    continue
                except (InventoryIdentityChanged, OSError, ValueError) as error:
                    results[config.name] = ExecutionResult(
                        "ABORTED", f"final all-target revalidation failed: {error}",
                        bridge, "ADD",
                    )
                    continue
                except InventoryBlocked as error:
                    reason, persisted = inhibit_after_block(
                        f"Policy/configuration BLOCK immediately before ifconfig: "
                        f"{error}"
                    )
                    state_in_progress = False
                    results[config.name] = ExecutionResult(
                        "SKIPPED" if persisted else "ABORTED",
                        reason,
                        bridge,
                        "BLOCK",
                    )
                    if isinstance(error, PlannerBlocked):
                        record_planner_block(error, config)
                    else:
                        mark_other_networks_blocked(
                            configs, config_index, results
                        )
                    break

                try:
                    attempted.add(config.name)
                    command_result = run_ifconfig_addm(bridge, config.interface)
                except subprocess.TimeoutExpired:
                    reason = inhibit_after_failure(
                        f"ifconfig addm exceeded {APPLY_TIMEOUT_SECONDS} seconds"
                    )
                    state_in_progress = False
                    results[config.name] = ExecutionResult(
                        "UNVERIFIED", reason, bridge, "ADD"
                    )
                    mark_other_networks_aborted(
                        configs, config_index, results
                    )
                    break
                except OSError as error:
                    reason = inhibit_after_failure(
                        f"could not execute ifconfig addm: {error}"
                    )
                    state_in_progress = False
                    results[config.name] = ExecutionResult(
                        "FAILED", reason, bridge, "ADD"
                    )
                    mark_other_networks_aborted(
                        configs, config_index, results
                    )
                    break

                if command_result.returncode != 0:
                    detail = command_result.stderr.strip() or command_result.stdout.strip()
                    reason = f"ifconfig addm exited with status {command_result.returncode}"
                    if detail:
                        reason += f": {detail}"
                    reason = inhibit_after_failure(reason)
                    state_in_progress = False
                    results[config.name] = ExecutionResult(
                        "FAILED", reason, bridge, "ADD"
                    )
                    mark_other_networks_aborted(
                        configs, config_index, results
                    )
                    break

                try:
                    (
                        verified_networks,
                        verified_snapshot,
                        verified_discovery,
                        verified_interface_indices,
                    ) = read_planning_state()
                except (
                    InventoryWait,
                    InventoryBlocked,
                    InventoryIdentityChanged,
                    OSError,
                    ValueError,
                ) as error:
                    reason = inhibit_after_failure(
                        f"post-execution discovery/Inventory revalidation failed: "
                        f"{error}"
                    )
                    state_in_progress = False
                    results[config.name] = ExecutionResult(
                        "UNVERIFIED", reason, bridge, "ADD"
                    )
                    if isinstance(error, PlannerBlocked):
                        record_planner_block(error, config, post_change=True)
                    else:
                        mark_other_networks_aborted(
                            configs, config_index, results
                        )
                    break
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
                    try:
                        verified_fingerprint = execution_fingerprint(
                            config,
                            bridge,
                            verified_networks,
                            verified_snapshot,
                            verified_interface_indices,
                            configs,
                        )
                    except (OSError, ValueError) as error:
                        results[config.name] = ExecutionResult(
                            "UNVERIFIED",
                            f"could not verify post-execution identity: {error}",
                            bridge,
                            "ADD",
                        )
                    else:
                        if verify_post_execution_fingerprint(
                            initial_fingerprint, verified_fingerprint, config
                        ):
                            results[config.name] = ExecutionResult(
                                "APPLIED",
                                "membership was added and verified by the planner",
                                bridge,
                                "ADD",
                            )
                        else:
                            results[config.name] = ExecutionResult(
                                "UNVERIFIED",
                                "interface identity or membership changed beyond "
                                "the requested VLAN addition",
                                bridge,
                                "ADD",
                            )
                else:
                    results[config.name] = ExecutionResult(
                        "UNVERIFIED",
                        "post-execution verification failed: "
                        f"{verified_plan.action} ({verified_plan.reason})",
                        bridge,
                        "ADD",
                    )
                post_planner_block = None
                if results[config.name].status == "APPLIED":
                    try:
                        revalidate_configuration(
                            "Policy/configuration changed during post-execution verification"
                        )
                        if inventory_revalidator is not None:
                            inventory_revalidator()
                        if len(configs) > 1:
                            (
                                latest_networks,
                                latest_snapshot,
                                latest_discovery,
                                latest_indices,
                            ) = read_planning_state()
                            latest_plan = plan_network(
                                config, latest_networks, latest_discovery,
                                latest_snapshot,
                            )
                            if (
                                latest_plan.action != "NOOP"
                                or latest_plan.bridge != bridge
                                or not verify_post_execution_fingerprint(
                                    initial_fingerprint,
                                    execution_fingerprint(
                                        config, bridge, latest_networks,
                                        latest_snapshot, latest_indices, configs,
                                    ),
                                    config,
                                )
                            ):
                                raise InventoryIdentityChanged(
                                    "final post-execution identity or membership changed"
                                )
                            revalidate_configuration(
                                "Policy/configuration changed during post-execution verification"
                            )
                            if inventory_revalidator is not None:
                                inventory_revalidator()
                    except (
                        InventoryWait, InventoryBlocked, InventoryIdentityChanged,
                        OSError, ValueError,
                    ) as error:
                        if isinstance(error, PlannerBlocked):
                            post_planner_block = error
                        results[config.name] = ExecutionResult(
                            "UNVERIFIED",
                            f"post-execution Inventory/Policy/configuration revalidation "
                            f"failed: {error}",
                            bridge,
                            "ADD",
                        )
                if results[config.name].status == "UNVERIFIED":
                    results[config.name] = ExecutionResult(
                        "UNVERIFIED",
                        inhibit_after_failure(results[config.name].reason),
                        bridge,
                        "ADD",
                    )
                    state_in_progress = False
                    if post_planner_block is not None:
                        record_planner_block(
                            post_planner_block, config, post_change=True
                        )
                    else:
                        mark_other_networks_aborted(
                            configs, config_index, results
                        )
                    break

            if state_in_progress and configuration_revalidator is not None:
                try:
                    revalidate_configuration(
                        "Policy/configuration changed before READY finalization"
                    )
                except InventoryBlocked as error:
                    reason, persisted = inhibit_after_failure_with_status(
                        "final Policy/configuration revalidation failed: "
                        f"{error}"
                    )
                    if selected_config is not None and selected_config.name in results:
                        config = selected_config
                        previous = results[config.name]
                        if not persisted:
                            status = "ABORTED"
                        elif previous.status == "APPLIED":
                            status = "UNVERIFIED"
                        elif (
                            previous.status == "SKIPPED"
                            or previous.plan_action == "WAIT"
                        ):
                            status = "SKIPPED"
                        else:
                            status = previous.status
                        results[config.name] = ExecutionResult(
                            status,
                            reason,
                            previous.bridge,
                            "BLOCK",
                        )
                        if status in {"ABORTED", "UNVERIFIED"}:
                            mark_other_networks_aborted(
                                configs, configs.index(config), results
                            )
                        else:
                            mark_other_networks_blocked(
                                configs, configs.index(config), results
                            )
                    state_in_progress = False

            if state_in_progress:
                try:
                    if read_transaction_guard(
                        state_directory,
                        state_parent_directory,
                        state_owner_uid,
                        state_owner_gid,
                    ) is None:
                        raise ExecutorStateError(
                            "transaction guard disappeared before finalization"
                        )
                    persist_state(
                        "READY",
                        "all attempted network changes were verified",
                        expected_current_status="IN_PROGRESS",
                    )
                except ExecutorStateError as error:
                    final_guard = "UNKNOWN"
                    inhibition_error = None
                    try:
                        latest_state = read_executor_state(
                            state_directory,
                            state_parent_directory,
                            state_owner_uid,
                            state_owner_gid,
                        )
                        if latest_state.status in {"READY", "IN_PROGRESS"}:
                            persist_state(
                                "INHIBITED",
                                "could not durably finalize Apply state: "
                                f"{error}",
                                expected_current_status=latest_state.status,
                            )
                    except ExecutorStateError as fallback_error:
                        inhibition_error = fallback_error
                    applied_names = [
                        config.name
                        for config in configs
                        if results.get(config.name)
                        and results[config.name].status == "APPLIED"
                    ]
                    affected_names = applied_names or [
                        config.name for config in configs if config.name in results
                    ]
                    if affected_names:
                        config_name = (
                            selected_config.name
                            if selected_config is not None
                            else affected_names[-1]
                        )
                        previous = results[config_name]
                        if previous.status == "APPLIED":
                            status = "UNVERIFIED"
                            reason = (
                                "membership was verified, but the final "
                                f"executor state could not be durably stored: {error}"
                            )
                        else:
                            status = previous.status
                            reason = (
                                f"{previous.reason}; final executor state "
                                f"could not be durably stored: {error}"
                            )
                        if inhibition_error is not None:
                            reason += (
                                "; failed to persist the fallback inhibition: "
                                f"{inhibition_error}"
                            )
                        results[config_name] = ExecutionResult(
                            status, reason,
                            previous.bridge,
                            previous.plan_action,
                            f"executor state finalization failed: {error}",
                        )
                else:
                    try:
                        if not _remove_transaction_guard(
                            state_directory,
                            state_parent_directory,
                            state_owner_uid,
                            state_owner_gid,
                        ):
                            raise ExecutorStateError(
                                "transaction guard disappeared before cleanup"
                            )
                    except ExecutorStateError as error:
                        final_guard = "UNKNOWN"
                        affected_names = [
                            config.name
                            for config in configs
                            if config.name in results
                        ]
                        if affected_names:
                            config_name = (
                                selected_config.name
                                if selected_config is not None
                                else affected_names[-1]
                            )
                            previous = results[config_name]
                            results[config_name] = ExecutionResult(
                                previous.status,
                                previous.reason,
                                previous.bridge,
                                previous.plan_action,
                                f"READY was persisted, but transaction guard "
                                f"cleanup failed: {error}",
                            )
                    else:
                        final_guard = "ABSENT"
    except (LockUnavailable, OSError, ExecutorStateError) as error:
        for config in configs:
            results[config.name] = ExecutionResult("ABORTED", str(error))
    return finish(results)


def _require_audit_reason(reason, operation):
    if not isinstance(reason, str) or not any(
        character.isprintable() and not character.isspace()
        for character in reason
    ):
        raise ExecutorStateError(f"{operation} requires an audit reason")
    return _safe_state_reason(reason)


def load_auto_apply_inputs():
    validate_root_controlled_file(
        Path(__file__),
        "manager script",
        expected_mode=0o644,
        expected_gid=ROOT_GID,
    )
    policy = load_inventory_policy(INVENTORY_POLICY_PATH)
    if policy.schema_version != 2 or policy.allowed_networks is None:
        raise InventoryBlocked(
            "auto-apply requires a schema-version-2 allowlist policy"
        )
    validate_root_controlled_file(
        NETWORK_CONFIG_PATH,
        "configuration",
        expected_mode=0o600,
        expected_gid=ROOT_GID,
    )
    configs = load_network_config(NETWORK_CONFIG_PATH)
    if any(not policy.allowed_networks.get(config.host_net_uuid) for config in configs):
        raise InventoryBlocked(
            "each configured network must have a non-empty inventory policy allowlist"
        )
    return policy, configs


def enable_auto_apply(reason):
    reason = _require_audit_reason(reason, "--auto-enable")
    cleanup_errors = []
    with exclusive_apply_lock(cleanup_errors=cleanup_errors):
        state = read_executor_state()
        if state.status != "READY":
            raise ExecutorStateError(
                f"auto-apply requires READY state, found {state.status}"
            )
        if read_transaction_guard() is not None:
            raise ExecutorStateError(
                "auto-apply cannot be enabled while a transaction guard is present"
            )
        if read_auto_apply_authorization() is not None:
            raise ExecutorStateError(
                "auto-apply authorization already exists; disable it first"
            )
        policy, configs = load_auto_apply_inputs()
        revalidate = make_inventory_configuration_revalidator(
            policy,
            configs,
            policy_path=INVENTORY_POLICY_PATH,
            config_path=NETWORK_CONFIG_PATH,
        )
        revalidate()
        authorization = AutoApplyAuthorization(
            datetime.datetime.now(datetime.timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
            inventory_policy_digest(policy),
            network_config_digest(configs),
            reason,
        )
        _persist_transaction_guard(
            _make_transaction_guard("auto-apply authorization transition"),
            EXECUTOR_STATE_DIRECTORY,
            HOMELAB_MANAGER_DIRECTORY,
            ROOT_UID,
            ROOT_GID,
        )
        _persist_auto_apply_authorization(authorization)
        directory_descriptor = _open_executor_state_directory(
            EXECUTOR_STATE_DIRECTORY, HOMELAB_MANAGER_DIRECTORY,
            False, ROOT_UID, ROOT_GID,
        )
        committed = False
        try:
            try:
                os.unlink(TRANSACTION_GUARD_PATH.name, dir_fd=directory_descriptor)
            except OSError as error:
                raise ExecutorStateError(
                    f"could not commit auto-apply authorization: {error}"
                ) from error
            committed = True
            # Unlink is the commit point: subsequent errors must not report failure.
            try:
                os.fsync(directory_descriptor)
            except OSError as error:
                print(
                    "AUTO-APPLY: ENABLED, but guard removal could not be "
                    f"durably synced; a restart may restore the guard: {error}",
                    file=sys.stderr,
                )
        finally:
            try:
                os.close(directory_descriptor)
            except OSError as error:
                if not committed:
                    raise
                print(
                    f"AUTO-APPLY: ENABLED, but closing the state directory "
                    f"failed after commit: {error}",
                    file=sys.stderr,
                )
    for detail in cleanup_errors:
        print(
            "AUTO-APPLY: ENABLED; authorization committed, "
            f"but apply lock cleanup failed: {detail}",
            file=sys.stderr,
        )
    return authorization


def disable_auto_apply(reason):
    reason = _require_audit_reason(reason, "--auto-disable")
    with exclusive_apply_lock(wait=True):
        removed = _remove_auto_apply_authorization()
    return removed, reason


def auto_apply_status():
    authorization = read_auto_apply_authorization()
    state = read_executor_state()
    guard = read_transaction_guard()
    guard_status = "PRESENT" if guard is not None else "ABSENT"
    if authorization is None:
        print(
            f"AUTO-APPLY AUTHORIZATION: DISABLED (absent); "
            f"EXECUTOR STATE: {state.status}; TRANSACTION GUARD: {guard_status}; "
            "EFFECTIVE: DISABLED"
        )
    try:
        policy, configs = load_auto_apply_inputs()
    except (InventoryBlocked, OSError, ValueError, RecursionError) as error:
        if authorization is not None:
            print(
                "AUTO-APPLY AUTHORIZATION: PRESENT (unable to verify); "
                f"EXECUTOR STATE: {state.status}; TRANSACTION GUARD: {guard_status}; "
                "EFFECTIVE: DISABLED"
            )
        raise InventoryBlocked(f"managed targets could not be validated: {error}") from error
    for config in sorted(configs, key=lambda item: item.host_net_uuid):
        print(
            f"AUTO-APPLY TARGET: {config.name} ({config.host_net_uuid}); "
            f"{config.interface} VLAN {config.vlan_id} parent {config.parent}"
        )
    if authorization is None:
        return 0
    policy_matches = (
        inventory_policy_digest(policy) == authorization.policy_fingerprint
    )
    config_matches = (
        network_config_digest(configs) == authorization.config_fingerprint
    )
    print(
        "AUTO-APPLY AUTHORIZATION: "
        f"{'ENABLED' if policy_matches and config_matches else 'STALE'} "
        f"(enabled_at={authorization.enabled_at}; reason={authorization.reason})"
    )
    effective = (
        policy_matches and config_matches and state.status == "READY"
        and guard is None
    )
    print(
        f"EXECUTOR STATE: {state.status}; TRANSACTION GUARD: {guard_status}; "
        f"AUTO-APPLY EFFECTIVE: {'ENABLED' if effective else 'DISABLED'}"
    )
    if not policy_matches:
        print("AUTO-APPLY: authorized Policy fingerprint does not match")
    if not config_matches:
        print("AUTO-APPLY: authorized networks.json fingerprint does not match")
    return 0 if policy_matches and config_matches else 3


def _record_auto_apply_inhibition(reason):
    try:
        state = read_executor_state()
        guard = read_transaction_guard()
        if state.status == "INHIBITED":
            return "persistent inhibition is already active", True
        if state.status != "READY":
            return (
                f"executor state is {state.status}; inhibition was not changed",
                False,
            )
        if guard is not None:
            return "transaction guard is present; inhibition was not changed", False
        _persist_executor_state(
            _make_executor_state(
                "INHIBITED",
                f"auto-apply authorization/precondition failed: {reason}",
            ),
            EXECUTOR_STATE_DIRECTORY,
            HOMELAB_MANAGER_DIRECTORY,
            ROOT_UID,
            ROOT_GID,
            expected_current_status="READY",
        )
    except (OSError, ValueError, ExecutorStateError) as error:
        return f"could not persist INHIBITED state: {error}", False
    return "persistent inhibition recorded", True


def run_auto_apply():
    try:
        with exclusive_apply_lock():
            try:
                authorization = read_auto_apply_authorization()
            except ExecutorStateError as error:
                reason, persisted = _record_auto_apply_inhibition(str(error))
                if persisted:
                    print(
                        f"BLOCK: auto-apply authorization is invalid: {error}; "
                        f"{reason}",
                        file=sys.stderr,
                    )
                    return 3
                print(
                    f"ABORTED: auto-apply authorization is invalid: {error}; "
                    f"{reason}",
                    file=sys.stderr,
                )
                return 1
            if authorization is None:
                print("AUTO-APPLY: SKIPPED (authorization absent)")
                return 0

            state = read_executor_state()
            if state.status != "READY":
                print(
                    "ABORTED: auto-apply requires READY state; "
                    f"found {state.status}",
                    file=sys.stderr,
                )
                return 1
            if read_transaction_guard() is not None:
                print(
                    "ABORTED: transaction guard is present; "
                    "administrator action is required",
                    file=sys.stderr,
                )
                return 1

            try:
                policy, configs = load_auto_apply_inputs()
                if (
                    inventory_policy_digest(policy)
                    != authorization.policy_fingerprint
                ):
                    raise InventoryBlocked(
                        "current Policy differs from the authorized fingerprint"
                    )
                if (
                    network_config_digest(configs)
                    != authorization.config_fingerprint
                ):
                    raise InventoryBlocked(
                        "current networks.json differs from the authorized fingerprint"
                    )
            except (InventoryBlocked, OSError, ValueError, RecursionError) as error:
                reason, persisted = _record_auto_apply_inhibition(str(error))
                if persisted:
                    print(
                        f"BLOCK: auto-apply precondition failed: {error}; {reason}",
                        file=sys.stderr,
                    )
                    return 3
                print(
                    f"ABORTED: auto-apply precondition failed: {error}; {reason}",
                    file=sys.stderr,
                )
                return 1

            configuration_revalidator = (
                make_inventory_configuration_revalidator(
                    policy,
                    configs,
                    policy_path=INVENTORY_POLICY_PATH,
                    config_path=NETWORK_CONFIG_PATH,
                )
            )
            planning_state_reader = make_inventory_planning_state_reader(
                policy,
                configs,
                configuration_revalidator=configuration_revalidator,
            )
            results = apply_networks(
                configs,
                [],
                planning_state_reader=planning_state_reader,
                configuration_revalidator=configuration_revalidator,
                inventory_revalidator=make_inventory_final_revalidator(
                    configs, configuration_revalidator
                ),
                lock_already_held=True,
            )
            for config in configs:
                print(format_execution(config, results[config.name]))
            print(format_execution_summary(configs, results))
            return apply_exit_code(results)
    except (
        InventoryBlocked,
        LockUnavailable,
        OSError,
        ValueError,
        ExecutorStateError,
    ) as error:
        print(
            f"ABORTED: auto-apply could not safely execute: {error}",
            file=sys.stderr,
        )
        return 1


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
    execution_mode.add_argument(
        "--auto-apply",
        action="store_true",
        help="apply only when explicitly authorized by --auto-enable (requires root)",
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
    parser.add_argument(
        "--inventory-policy",
        type=Path,
        help="root-managed policy for reading and optionally authorizing the inventory",
    )
    state_action = parser.add_mutually_exclusive_group()
    state_action.add_argument(
        "--state-status",
        action="store_true",
        help="show the root-managed Executor state and transaction guard",
    )
    state_action.add_argument(
        "--state-init",
        action="store_true",
        help="initialize missing Executor state as READY (requires root)",
    )
    state_action.add_argument(
        "--clear-inhibit",
        metavar="REASON",
        help="manually clear inhibition and transaction guard with an audit reason",
    )
    state_action.add_argument(
        "--auto-status",
        action="store_true",
        help="show the automatic Apply authorization status",
    )
    state_action.add_argument(
        "--auto-enable",
        metavar="REASON",
        help="authorize automatic Apply for the current Policy and config",
    )
    state_action.add_argument(
        "--auto-disable",
        metavar="REASON",
        help="remove automatic Apply authorization",
    )
    args = parser.parse_args(argv)
    if args.auto_apply:
        if (
            args.state_status
            or args.state_init
            or args.clear_inhibit is not None
            or args.auto_status
            or args.auto_enable is not None
            or args.auto_disable is not None
            or (
                args.config is not None
                and args.config != NETWORK_CONFIG_PATH
            )
            or args.dry_run
            or args.apply
            or args.vm_directories
            or (
                args.inventory_policy is not None
                and args.inventory_policy != INVENTORY_POLICY_PATH
            )
        ):
            parser.error("--auto-apply cannot be combined with other options")
        if os.geteuid() != ROOT_UID:
            print("AUTO-APPLY: --auto-apply requires root privileges", file=sys.stderr)
            return 4
        return run_auto_apply()

    if (
        args.state_status
        or args.state_init
        or args.clear_inhibit is not None
        or args.auto_status
        or args.auto_enable is not None
        or args.auto_disable is not None
    ):
        if (
            args.config is not None
            or args.dry_run
            or args.apply
            or args.vm_directories
            or args.inventory_policy is not None
        ):
            parser.error("state and authorization commands cannot be combined with planner options")
        if os.geteuid() != ROOT_UID:
            label = (
                "AUTO-APPLY"
                if args.auto_status
                or args.auto_enable is not None
                or args.auto_disable is not None
                else "EXECUTOR STATE"
            )
            print(
                f"{label}: administrative commands require root",
                file=sys.stderr,
            )
            return 4
        try:
            validate_root_controlled_file(
                Path(__file__),
                "manager script",
                expected_mode=0o644,
                expected_gid=ROOT_GID,
            )
            if args.auto_enable is not None:
                authorization = enable_auto_apply(args.auto_enable)
                print(
                    "AUTO-APPLY: ENABLED "
                    f"(enabled_at={authorization.enabled_at}; "
                    f"reason={authorization.reason})"
                )
                return 0
            if args.auto_disable is not None:
                removed, reason = disable_auto_apply(args.auto_disable)
                print(
                    "AUTO-APPLY: DISABLED "
                    f"(authorization {'removed' if removed else 'was absent'}; "
                    f"reason={reason})"
                )
                return 0
            if args.auto_status:
                with exclusive_apply_lock():
                    return auto_apply_status()
            with exclusive_apply_lock():
                if args.state_status:
                    state = read_executor_state()
                    print(
                        f"EXECUTOR STATE: {state.status} "
                        f"(updated_at={state.updated_at}; reason={state.reason})"
                    )
                    try:
                        guard = read_transaction_guard()
                    except ExecutorStateError as error:
                        print(
                            f"TRANSACTION GUARD: INVALID: {error}",
                            file=sys.stderr,
                        )
                        return 3
                    if guard is None:
                        print("TRANSACTION GUARD: ABSENT")
                    else:
                        print(
                            f"TRANSACTION GUARD: PRESENT "
                            f"(created_at={guard.created_at}; reason={guard.reason})"
                        )
                elif args.state_init:
                    initialize_executor_state()
                    print("EXECUTOR STATE: initialized as READY")
                else:
                    clear_executor_inhibition(args.clear_inhibit)
                    print(
                        "EXECUTOR STATE: inhibition and transaction guard "
                        "cleared to READY"
                    )
        except (
            InventoryBlocked,
            LockUnavailable,
            OSError,
            ValueError,
            ExecutorStateError,
        ) as error:
            label = (
                "AUTO-APPLY"
                if args.auto_status
                or args.auto_enable is not None
                or args.auto_disable is not None
                else "EXECUTOR STATE"
            )
            print(f"{label}: BLOCKED: {error}", file=sys.stderr)
            return 3
        return 0

    if args.inventory_policy is not None and args.vm_directories:
        parser.error("--vm-dir and --inventory-policy are mutually exclusive")
    if args.inventory_policy is not None and not (args.dry_run or args.apply):
        parser.error("--inventory-policy requires --dry-run or --apply")
    if args.config is not None and not (args.dry_run or args.apply):
        parser.error("--config requires --dry-run or --apply")
    if (args.dry_run or args.apply) and args.config is None:
        parser.error("--dry-run and --apply require --config")

    vm_directories = args.vm_directories or [DEFAULT_UTM_DOCUMENTS]

    inventory_policy = None
    if args.inventory_policy is not None:
        if os.geteuid() != ROOT_UID:
            print(
                "Inventory mode: --inventory-policy requires root privileges",
                file=sys.stderr,
            )
            return 4
        if args.inventory_policy != INVENTORY_POLICY_PATH:
            print(
                "BLOCK: --inventory-policy must use the fixed path "
                f"{INVENTORY_POLICY_PATH}; Executor state was not changed",
                file=sys.stderr,
            )
            return 4
        try:
            validate_root_controlled_file(
                Path(__file__),
                "manager script",
                expected_mode=0o644,
                expected_gid=ROOT_GID,
            )
        except (InventoryBlocked, OSError, ValueError) as error:
            print(
                f"BLOCK: inventory mode precondition failed: {error}",
                file=sys.stderr,
            )
            return 3

        try:
            inventory_policy = load_inventory_policy(args.inventory_policy)
        except (InventoryBlocked, OSError, ValueError) as error:
            reason = f"inventory policy precondition failed: {error}"
            code = 3
            if args.apply:
                try:
                    disposition = inhibit_for_startup_apply_failure(str(error))
                except (
                    LockUnavailable,
                    OSError,
                    ValueError,
                    ExecutorStateError,
                ) as state_error:
                    code = 1
                    disposition = (
                        "persistent inhibition could not be recorded: "
                        f"{state_error}"
                    )
                reason += f"; {disposition}"
            print(f"{'BLOCK' if code == 3 else 'ABORTED'}: {reason}", file=sys.stderr)
            return code
        if args.apply and inventory_policy.schema_version != 2:
            code = 3
            try:
                disposition = inhibit_for_startup_apply_failure(
                    "Inventory Apply requires a schema-version-2 allowlist policy"
                )
            except (
                LockUnavailable,
                OSError,
                ValueError,
                ExecutorStateError,
            ) as error:
                code = 1
                disposition = (
                    "persistent inhibition could not be recorded: "
                    f"{error}"
                )
            print(
                f"{'BLOCK' if code == 3 else 'ABORTED'}: "
                "Inventory Apply requires a schema-version-2 "
                f"allowlist policy; {disposition}",
                file=sys.stderr,
            )
            return code
        try:
            validate_root_controlled_file(
                args.config,
                "configuration",
                expected_mode=0o600,
                expected_gid=ROOT_GID,
            )
        except (InventoryBlocked, OSError, ValueError) as error:
            if args.apply and args.config == NETWORK_CONFIG_PATH:
                code = 3
                try:
                    disposition = inhibit_for_startup_apply_failure(
                        f"networks.json precondition failed: {error}"
                    )
                except (
                    LockUnavailable,
                    OSError,
                    ValueError,
                    ExecutorStateError,
                ) as state_error:
                    code = 1
                    disposition = (
                        "persistent inhibition could not be recorded: "
                        f"{state_error}"
                    )
                print(
                    f"{'BLOCK' if code == 3 else 'ABORTED'}: "
                    f"networks.json precondition failed: {error}; "
                    f"{disposition}",
                    file=sys.stderr,
                )
                return code
            code = 3 if args.dry_run else 4
            print(
                f"BLOCK: configuration precondition failed: {error}",
                file=sys.stderr,
            )
            return code

    if args.apply:
        if os.geteuid() != ROOT_UID:
            print("APPLY: --apply requires root privileges", file=sys.stderr)
            return 4
        try:
            validate_apply_paths(args.config)
        except (OSError, ValueError) as error:
            print(f"APPLY: {error}", file=sys.stderr)
            return 4

    if args.config is not None:
        try:
            configs = load_network_config(args.config)
        except (OSError, ValueError, RecursionError) as error:
            if (
                args.inventory_policy is not None
                and args.apply
                and args.config == NETWORK_CONFIG_PATH
            ):
                code = 3
                try:
                    disposition = inhibit_for_startup_apply_failure(
                        f"networks.json is invalid: {error}"
                    )
                except (
                    LockUnavailable,
                    OSError,
                    ValueError,
                    ExecutorStateError,
                ) as state_error:
                    code = 1
                    disposition = (
                        "persistent inhibition could not be recorded: "
                        f"{state_error}"
                    )
                print(
                    f"{'BLOCK' if code == 3 else 'ABORTED'}: "
                    f"networks.json is invalid: {error}; "
                    f"{disposition}",
                    file=sys.stderr,
                )
                return code
            if args.dry_run:
                print(
                    f"BLOCK: configuration is invalid: {error}",
                    file=sys.stderr,
                )
                return 3
            if args.apply:
                print(
                    f"APPLY: configuration is invalid: {error}",
                    file=sys.stderr,
                )
                return 4
            parser.error(str(error))

        if inventory_policy is not None:
            if args.apply:
                configuration_revalidator = (
                    make_inventory_configuration_revalidator(
                        inventory_policy,
                        configs,
                        policy_path=args.inventory_policy,
                        config_path=args.config,
                    )
                )
                planning_state_reader = make_inventory_planning_state_reader(
                    inventory_policy,
                    configs,
                    configuration_revalidator=configuration_revalidator,
                )
                results = apply_networks(
                    configs,
                    vm_directories,
                    planning_state_reader=planning_state_reader,
                    configuration_revalidator=configuration_revalidator,
                    inventory_revalidator=make_inventory_final_revalidator(
                        configs, configuration_revalidator
                    ),
                )
                for config in configs:
                    print(format_execution(config, results[config.name]))
                print(format_execution_summary(configs, results))
                return apply_exit_code(results)

            try:
                networks = read_inventory(inventory_policy)
                if inventory_policy.schema_version == 2:
                    validate_inventory_policy_match(
                        inventory_policy, networks, configs
                    )
            except InventoryWait as error:
                results = [
                    PlanResult("WAIT", f"inventory is unavailable: {error}")
                    for _ in configs
                ]
            except (InventoryBlocked, OSError, ValueError) as error:
                results = [
                    PlanResult("BLOCK", f"inventory is invalid: {error}")
                    for _ in configs
                ]
            else:
                networks, snapshot, discovery = read_inventory_planning_state(
                    networks
                )
                results = plan_networks(configs, networks, discovery, snapshot)
            for config, result in zip(configs, results):
                print(format_plan(config, result))
            return planner_exit_code(results)

        if args.apply:
            results = apply_networks(configs, vm_directories)
            for config in configs:
                result = results[config.name]
                print(format_execution(config, result))
            print(format_execution_summary(configs, results))
            return apply_exit_code(results)

        networks, snapshot, discovery = read_planning_state(vm_directories)
        results = plan_networks(configs, networks, discovery, snapshot)
        for config, result in zip(configs, results):
            print(format_plan(config, result))
        return planner_exit_code(results)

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
