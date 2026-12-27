#!/usr/bin/env python3
"""Collect UTM Host Only network identities into a user-owned inventory."""

import argparse
import datetime
import importlib.util
import json
import os
import plistlib
import stat
import sys
import tempfile
from pathlib import Path


MANAGER_PATH = Path(__file__).with_name("homelab-bridge-manager.py")
MANAGER_SPEC = importlib.util.spec_from_file_location(
    "homelab_bridge_manager", MANAGER_PATH
)
MANAGER = importlib.util.module_from_spec(MANAGER_SPEC)
MANAGER_SPEC.loader.exec_module(MANAGER)


def utc_timestamp():
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def config_paths(vm_directories):
    paths = set()
    errors = []

    def add_bundle(bundle_path):
        config_path = os.path.join(bundle_path, "config.plist")
        try:
            metadata = os.stat(config_path)
        except OSError as error:
            errors.append(f"{config_path}: {error}")
            return
        if not stat.S_ISREG(metadata.st_mode):
            errors.append(f"{config_path}: expected a regular file")
            return
        paths.add(os.path.realpath(config_path))

    for directory in vm_directories:
        path = os.fspath(directory)
        try:
            metadata = os.stat(path)
        except OSError as error:
            errors.append(f"{path}: {error}")
            continue

        if stat.S_ISREG(metadata.st_mode):
            if os.path.basename(path) != "config.plist":
                errors.append(f"{path}: expected a config.plist file")
            else:
                paths.add(os.path.realpath(path))
            continue

        if not stat.S_ISDIR(metadata.st_mode):
            errors.append(f"{path}: expected a directory or config.plist file")
            continue

        if path.endswith(".utm"):
            add_bundle(path)
            continue

        try:
            with os.scandir(path) as entries:
                for entry in entries:
                    if not entry.name.endswith(".utm"):
                        continue
                    try:
                        if not entry.is_dir():
                            errors.append(
                                f"{entry.path}: expected a UTM bundle directory"
                            )
                            continue
                    except OSError as error:
                        errors.append(f"{entry.path}: {error}")
                        continue
                    add_bundle(entry.path)
        except OSError as error:
            errors.append(f"{path}: {error}")

    return sorted(paths), errors


def collect_inventory(vm_directories):
    paths, errors = config_paths(vm_directories)
    networks = {}
    mac_owners = {}

    for config_path in paths:
        try:
            parsed_networks = MANAGER.get_vm_networks(
                [Path(config_path)], strict=True
            )
        except (
            OSError,
            ValueError,
            TypeError,
            plistlib.InvalidFileException,
        ) as error:
            errors.append(f"{config_path}: {error}")
            continue

        for host_net_uuid, macs in parsed_networks.items():
            normalized_uuid = MANAGER.normalize_uuid(host_net_uuid)
            if not normalized_uuid:
                errors.append(
                    f"{config_path}: invalid HostNetUuid {host_net_uuid!r}"
                )
                continue
            for mac in macs:
                normalized_mac = mac.lower()
                if not MANAGER.MAC_PATTERN.fullmatch(normalized_mac):
                    errors.append(
                        f"{config_path}: invalid Host NIC MacAddress {mac!r}"
                    )
                    continue
                previous = mac_owners.get(normalized_mac)
                if previous is not None:
                    previous_uuid, previous_path = previous
                    detail = (
                        "is associated with multiple HostNetUuid values"
                        if previous_uuid != normalized_uuid
                        else "is used by distinct Host NICs"
                    )
                    errors.append(
                        f"{config_path}: MAC {normalized_mac} {detail}; "
                        f"previously seen in {previous_path}"
                    )
                    continue
                mac_owners[normalized_mac] = (normalized_uuid, config_path)
                networks.setdefault(normalized_uuid, set()).add(normalized_mac)

    return {
        "schema_version": 1,
        "generated_at": utc_timestamp(),
        "complete": not errors,
        "networks": [
            {"uuid": host_net_uuid, "macs": sorted(macs)}
            for host_net_uuid, macs in sorted(networks.items())
        ],
        "errors": errors,
    }


def atomic_write_json(output_path, payload):
    output_path = Path(output_path)
    parent = output_path.parent
    descriptor, temporary_path = tempfile.mkstemp(
        prefix=f".{output_path.name}.", suffix=".tmp", dir=str(parent)
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output_file:
            os.fchmod(output_file.fileno(), 0o600)
            json.dump(payload, output_file, indent=2, sort_keys=True)
            output_file.write("\n")
            output_file.flush()
            os.fsync(output_file.fileno())
        os.replace(temporary_path, output_path)
        directory_descriptor = os.open(str(parent), os.O_RDONLY)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    finally:
        try:
            os.unlink(temporary_path)
        except FileNotFoundError:
            pass


def incomplete_marker():
    return {
        "schema_version": 1,
        "generated_at": utc_timestamp(),
        "complete": False,
        "networks": [],
        "errors": ["inventory collection is in progress"],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--vm-dir",
        action="append",
        type=Path,
        dest="vm_directories",
        required=True,
        help="UTM Documents directory, .utm bundle, or config.plist; repeatable",
    )
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="path for the user-owned JSON inventory",
    )
    args = parser.parse_args(argv)

    if args.output.name == "config.plist":
        print(
            "utm-inventory-collector: output must not be named config.plist",
            file=sys.stderr,
        )
        return 1

    try:
        args.output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic_write_json(args.output, incomplete_marker())
        inventory = collect_inventory(args.vm_directories)
        atomic_write_json(args.output, inventory)
    except (OSError, TypeError, ValueError) as error:
        print(f"utm-inventory-collector: failed: {error}", file=sys.stderr)
        return 1

    for error in inventory["errors"]:
        print(f"utm-inventory-collector: {error}", file=sys.stderr)
    print(
        "UTM inventory: "
        f"{'complete' if inventory['complete'] else 'incomplete'}, "
        f"networks={len(inventory['networks'])}, errors={len(inventory['errors'])}"
    )
    return 0 if inventory["complete"] else 2


if __name__ == "__main__":
    sys.exit(main())
