#!/usr/bin/env python3
"""Discover UTM Host Only bridges and optionally apply safe VLAN attachments."""

import argparse
import contextlib
import datetime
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
HOMELAB_MANAGER_DIRECTORY = Path("/Library/HomelabBridgeManager")
INVENTORY_POLICY_PATH = HOMELAB_MANAGER_DIRECTORY / "inventory-policy.json"
INVENTORY_DIRECTORY = HOMELAB_MANAGER_DIRECTORY / "inbox"
INVENTORY_PATH = INVENTORY_DIRECTORY / "utm-inventory.json"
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
CANONICAL_UUID_PATTERN = re.compile(
    r"[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}"
)
INTERFACE_NAME_PATTERN = re.compile(r"[A-Za-z0-9_.-]+")
INTERFACE_HEADER_PATTERN = re.compile(r"^([^:\s]+): flags=")
FDB_ENTRY_PATTERN = re.compile(
    r"^\s*(?P<mac>(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})"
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


class LockUnavailable(Exception):
    pass


@dataclass(frozen=True)
class InventoryPolicy:
    collector_uid: int
    inventory_path: Path
    maximum_age_seconds: int


class InventoryWait(Exception):
    pass


class InventoryBlocked(Exception):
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
        flags = match.group("flags") or ""
        is_static = expires.lower() == "static" or bool(
            re.search(r"\bSTATIC\b", flags, re.IGNORECASE)
        )
        expiry_seconds = 0 if expires.lower() == "static" else int(expires)
        entries.append(
            FdbEntry(
                mac=match.group("mac").lower(),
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
        errors=list(snapshot.errors),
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

    unverified_ports = discovery.unverified_vmenet_ports.get(bridge, [])
    if unverified_ports:
        return PlanResult(
            "WAIT",
            f"{bridge} has vmenet ports with unverified HostNetUuid membership: "
            + ", ".join(sorted(unverified_ports)),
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
    action = f" [{result.plan_action}]" if result.plan_action else ""
    return f"APPLY {config.name}: {result.status}{action}{bridge} - {result.reason}"


def apply_exit_code(results):
    if any(
        result.status in {"ABORTED", "FAILED", "UNVERIFIED"}
        for result in results.values()
    ):
        return 1
    if any(result.plan_action == "BLOCK" for result in results.values()):
        return 3
    if any(result.plan_action == "WAIT" for result in results.values()):
        return 2
    return 0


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
    try:
        before_indices = get_interface_indices()
    except OSError as error:
        reason = f"could not read interface indices before snapshot: {error}"
        snapshot = InterfaceSnapshot(errors=[reason])
        return {}, snapshot, DiscoveryResult(matches={}, errors=[reason]), {}

    networks, snapshot, discovery = read_planning_state(vm_directories)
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
    expected_keys = {
        "schema_version",
        "collector_uid",
        "inventory_path",
        "maximum_age_seconds",
    }
    if not isinstance(data, dict) or set(data) != expected_keys:
        raise InventoryBlocked("inventory policy has an invalid shape")

    schema_version = data["schema_version"]
    collector_uid = data["collector_uid"]
    maximum_age_seconds = data["maximum_age_seconds"]
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version != 1
    ):
        raise InventoryBlocked("inventory policy schema_version must be 1")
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
    return InventoryPolicy(
        collector_uid=collector_uid,
        inventory_path=INVENTORY_PATH,
        maximum_age_seconds=maximum_age_seconds,
    )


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
            (entry.mac, entry.port)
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


def mark_following_networks_aborted(configs, start_index, results):
    for config in configs[start_index:]:
        results[config.name] = ExecutionResult(
            "ABORTED",
            "stopped after a previous network returned UNVERIFIED",
        )


def apply_networks(configs, vm_directories, lock_path=DEFAULT_APPLY_LOCK):
    results = {}
    try:
        with exclusive_apply_lock(lock_path):
            networks, snapshot, discovery, interface_indices = (
                read_consistent_planning_state(vm_directories, configs)
            )
            for config_index, config in enumerate(configs):
                initial_plan = plan_network(config, networks, discovery, snapshot)
                if initial_plan.action != "ADD":
                    results[config.name] = ExecutionResult(
                        "SKIPPED",
                        initial_plan.reason,
                        initial_plan.bridge,
                        initial_plan.action,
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
                        read_consistent_planning_state(vm_directories, configs)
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
                except (OSError, ValueError) as error:
                    results[config.name] = ExecutionResult(
                        "ABORTED",
                        f"could not revalidate before execution: {error}",
                        bridge,
                        "ADD",
                    )
                    continue

                try:
                    command_result = run_ifconfig_addm(bridge, config.interface)
                except subprocess.TimeoutExpired:
                    results[config.name] = ExecutionResult(
                        "UNVERIFIED",
                        f"ifconfig addm exceeded {APPLY_TIMEOUT_SECONDS} seconds",
                        bridge,
                        "ADD",
                    )
                    mark_following_networks_aborted(
                        configs, config_index + 1, results
                    )
                    break
                except OSError as error:
                    results[config.name] = ExecutionResult(
                        "FAILED",
                        f"could not execute ifconfig addm: {error}",
                        bridge,
                        "ADD",
                    )
                    continue

                if command_result.returncode != 0:
                    detail = command_result.stderr.strip() or command_result.stdout.strip()
                    reason = f"ifconfig addm exited with status {command_result.returncode}"
                    if detail:
                        reason += f": {detail}"
                    results[config.name] = ExecutionResult(
                        "FAILED", reason, bridge, "ADD"
                    )
                    continue

                (
                    verified_networks,
                    verified_snapshot,
                    verified_discovery,
                    verified_interface_indices,
                ) = (
                    read_consistent_planning_state(vm_directories, configs)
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
                if results[config.name].status == "UNVERIFIED":
                    mark_following_networks_aborted(
                        configs, config_index + 1, results
                    )
                    break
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
    parser.add_argument(
        "--inventory-policy",
        type=Path,
        help="root-managed policy for reading the user-owned UTM inventory",
    )
    args = parser.parse_args(argv)
    if args.inventory_policy is not None and args.vm_directories:
        parser.error("--vm-dir and --inventory-policy are mutually exclusive")
    if args.inventory_policy is not None and args.apply:
        parser.error("--inventory-policy is available only with --dry-run")
    if args.inventory_policy is not None and not args.dry_run:
        parser.error("--inventory-policy requires --dry-run")
    if args.config is not None and not (args.dry_run or args.apply):
        parser.error("--config requires --dry-run or --apply")
    if (args.dry_run or args.apply) and args.config is None:
        parser.error("--dry-run and --apply require --config")

    vm_directories = args.vm_directories or [DEFAULT_UTM_DOCUMENTS]

    inventory_policy = None
    if args.inventory_policy is not None:
        if os.geteuid() != ROOT_UID:
            print(
                "DRY-RUN: --inventory-policy requires root privileges",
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
            validate_root_controlled_file(
                args.config,
                "configuration",
                expected_mode=0o600,
                expected_gid=ROOT_GID,
            )
            inventory_policy = load_inventory_policy(args.inventory_policy)
        except (InventoryBlocked, OSError, ValueError) as error:
            print(
                f"BLOCK: inventory mode precondition failed: {error}",
                file=sys.stderr,
            )
            return 3

    if args.apply:
        if os.geteuid() != 0:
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
        except (OSError, json.JSONDecodeError, ValueError) as error:
            parser.error(str(error))

        if inventory_policy is not None:
            try:
                networks = read_inventory(inventory_policy)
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
                results = [
                    plan_network(config, networks, discovery, snapshot)
                    for config in configs
                ]
            for config, result in zip(configs, results):
                print(format_plan(config, result))
            return planner_exit_code(results)

        if args.apply:
            results = apply_networks(configs, vm_directories)
            for config in configs:
                result = results[config.name]
                print(format_execution(config, result))
            return apply_exit_code(results)

        networks, snapshot, discovery = read_planning_state(vm_directories)
        results = [
            plan_network(config, networks, discovery, snapshot)
            for config in configs
        ]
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
