#!/usr/bin/env python3
"""Discover UTM Host Only network UUIDs and their active macOS bridges."""

import argparse
import plistlib
import re
import subprocess
import sys
from pathlib import Path


DEFAULT_UTM_DOCUMENTS = (
    Path.home() / "Library/Containers/com.utmapp.UTM/Data/Documents"
)
BRIDGE_PATTERN = re.compile(r"bridge\d+")
VMNET_PATTERN = re.compile(r"vmenet\d+")
MAC_PATTERN = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")


def ifconfig(*args):
    return subprocess.check_output(
        ["/sbin/ifconfig", *args],
        text=True,
    )


def config_files(vm_directories):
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
        else:
            paths.update(
                path.resolve()
                for path in directory.glob("*.utm/config.plist")
                if path.is_file()
            )
    return sorted(paths)


def get_vm_networks(vm_directories):
    networks = {}
    for config_path in config_files(vm_directories):
        with config_path.open("rb") as config_file:
            data = plistlib.load(config_file)

        for nic in data.get("Network", []):
            if not isinstance(nic, dict) or nic.get("Mode") != "Host":
                continue

            uuid = nic.get("HostNetUuid")
            mac = nic.get("MacAddress")
            if not isinstance(uuid, str) or not uuid.strip():
                continue
            if not isinstance(mac, str) or not MAC_PATTERN.fullmatch(mac):
                continue

            networks.setdefault(uuid.upper(), set()).add(mac.lower())
    return networks


def parse_bridge_fdb(output):
    macs = set()
    for line in output.splitlines():
        fields = line.split()
        if (
            len(fields) >= 3
            and MAC_PATTERN.fullmatch(fields[0])
            and VMNET_PATTERN.fullmatch(fields[2])
        ):
            macs.add(fields[0].lower())
    return macs


def get_bridge_fdb():
    bridges = {}
    for interface in ifconfig("-l").split():
        if not BRIDGE_PATTERN.fullmatch(interface):
            continue
        try:
            bridges[interface] = parse_bridge_fdb(ifconfig(interface, "addr"))
        except subprocess.CalledProcessError:
            # A UTM bridge can disappear between listing interfaces and reading its FDB.
            print(
                f"warning: bridge disappeared while reading its FDB: {interface}",
                file=sys.stderr,
            )
            continue
    return bridges


def discover_bridges(networks, bridges):
    matches = {}
    for uuid, macs in networks.items():
        matches[uuid] = sorted(
            bridge
            for bridge, fdb in bridges.items()
            if macs & fdb
        )
    return matches


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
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
    vm_directories = args.vm_directories or [DEFAULT_UTM_DOCUMENTS]

    try:
        networks = get_vm_networks(vm_directories)
        bridges = get_bridge_fdb()
    except (OSError, plistlib.InvalidFileException, subprocess.CalledProcessError, ValueError) as error:
        parser.error(str(error))

    if not networks:
        print("No UTM Host Only networks found.")
        return 0

    for uuid, candidates in sorted(discover_bridges(networks, bridges).items()):
        if len(candidates) == 1:
            print(f"{uuid} -> {candidates[0]}")
        elif not candidates:
            print(f"{uuid} -> UNKNOWN")
        else:
            print(f"{uuid} -> AMBIGUOUS {', '.join(candidates)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
