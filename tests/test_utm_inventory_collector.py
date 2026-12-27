import contextlib
import importlib.util
import io
import json
import os
import plistlib
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "utm-inventory-collector.py"
SPEC = importlib.util.spec_from_file_location("utm_inventory_collector", SCRIPT_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


UUID_A = "12345678-1234-1234-1234-123456789ABC"
UUID_B = "87654321-4321-4321-4321-CBA987654321"
MAC_A = "aa:bb:cc:dd:ee:01"
MAC_B = "aa:bb:cc:dd:ee:02"


def write_vm_config(bundle_path, networks):
    bundle_path.mkdir(parents=True)
    with (bundle_path / "config.plist").open("wb") as config_file:
        plistlib.dump({"Network": networks}, config_file)


def host_network(host_net_uuid, mac):
    return {
        "Mode": "Host",
        "HostNetUuid": host_net_uuid,
        "MacAddress": mac,
    }


class UTMInventoryCollectorTests(unittest.TestCase):
    def test_collects_and_merges_networks_from_multiple_roots(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root_a = Path(temp_dir) / "first"
            root_b = Path(temp_dir) / "second"
            root_a.mkdir()
            root_b.mkdir()
            write_vm_config(
                root_a / "vm-a.utm",
                [host_network(UUID_A.lower(), MAC_A.upper())],
            )
            write_vm_config(
                root_b / "vm-b.utm",
                [
                    host_network(UUID_A, MAC_B),
                ],
            )

            inventory = MODULE.collect_inventory([root_a, root_b])

        self.assertTrue(inventory["complete"])
        self.assertEqual(inventory["schema_version"], 1)
        self.assertTrue(inventory["generated_at"].endswith("Z"))
        self.assertEqual(
            inventory["networks"],
            [{"uuid": UUID_A, "macs": [MAC_A, MAC_B]}],
        )
        self.assertEqual(inventory["errors"], [])

    def test_same_config_reached_through_multiple_roots_is_not_duplicate(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            bundle = root / "vm.utm"
            write_vm_config(bundle, [host_network(UUID_A, MAC_A)])
            alias = root / "alias"
            alias.symlink_to(root, target_is_directory=True)

            inventory = MODULE.collect_inventory(
                [root, alias, bundle, bundle / "config.plist"]
            )

        self.assertTrue(inventory["complete"])
        self.assertEqual(inventory["networks"], [{"uuid": UUID_A, "macs": [MAC_A]}])

    def test_duplicate_mac_in_distinct_nics_in_same_config_is_incomplete(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_vm_config(
                root / "vm.utm",
                [host_network(UUID_A, MAC_A), host_network(UUID_A, MAC_A.upper())],
            )

            inventory = MODULE.collect_inventory([root])

        self.assertFalse(inventory["complete"])
        self.assertIn("duplicate Host NIC MAC", inventory["errors"][0])

    def test_duplicate_mac_in_distinct_configs_for_same_uuid_is_incomplete(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_vm_config(root / "vm-a.utm", [host_network(UUID_A, MAC_A)])
            write_vm_config(root / "vm-b.utm", [host_network(UUID_A, MAC_A)])

            inventory = MODULE.collect_inventory([root])

        self.assertFalse(inventory["complete"])
        self.assertIn("distinct Host NICs", inventory["errors"][0])

    def test_invalid_uuid_and_mac_make_inventory_incomplete(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_vm_config(
                root / "bad-uuid.utm",
                [host_network("not-a-uuid", MAC_A)],
            )
            write_vm_config(
                root / "bad-mac.utm",
                [host_network(UUID_A, "not-a-mac")],
            )

            inventory = MODULE.collect_inventory([root])

        self.assertFalse(inventory["complete"])
        self.assertEqual(inventory["networks"], [])
        self.assertEqual(len(inventory["errors"]), 2)

    def test_duplicate_mac_across_uuids_is_incomplete(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_vm_config(root / "vm-a.utm", [host_network(UUID_A, MAC_A)])
            write_vm_config(root / "vm-b.utm", [host_network(UUID_B, MAC_A)])

            inventory = MODULE.collect_inventory([root])

        self.assertFalse(inventory["complete"])
        self.assertEqual(inventory["networks"], [{"uuid": UUID_A, "macs": [MAC_A]}])
        self.assertIn("multiple HostNetUuid", inventory["errors"][0])

    def test_accessible_empty_root_is_complete_but_missing_root_is_not(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            empty_root = Path(temp_dir) / "empty"
            empty_root.mkdir()
            missing_root = Path(temp_dir) / "missing"

            empty_inventory = MODULE.collect_inventory([empty_root])
            failed_inventory = MODULE.collect_inventory([missing_root])

        self.assertTrue(empty_inventory["complete"])
        self.assertEqual(empty_inventory["networks"], [])
        self.assertFalse(failed_inventory["complete"])
        self.assertIn("missing", failed_inventory["errors"][0])

    def test_directory_enumeration_error_is_incomplete(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            real_scandir = os.scandir

            def failing_scandir(path):
                if os.fspath(path) == os.fspath(root):
                    raise PermissionError("enumeration denied")
                return real_scandir(path)

            with patch.object(MODULE.os, "scandir", side_effect=failing_scandir):
                inventory = MODULE.collect_inventory([root])

        self.assertFalse(inventory["complete"])
        self.assertIn("enumeration denied", inventory["errors"][0])

    def test_config_read_error_is_incomplete(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_vm_config(root / "vm.utm", [host_network(UUID_A, MAC_A)])
            with patch.object(
                MODULE.MANAGER,
                "get_vm_networks",
                side_effect=PermissionError("config read denied"),
            ):
                inventory = MODULE.collect_inventory([root])

        self.assertFalse(inventory["complete"])
        self.assertEqual(inventory["networks"], [])
        self.assertIn("config read denied", inventory["errors"][0])

    def test_atomic_write_replaces_file_with_mode_600_json(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "inventory.json"
            output.write_text('{"complete": true}\n', encoding="utf-8")
            payload = MODULE.incomplete_marker()

            with patch.object(MODULE.os, "replace", wraps=os.replace) as replace:
                MODULE.atomic_write_json(output, payload)

            self.assertEqual(replace.call_count, 1)
            self.assertEqual(json.loads(output.read_text()), payload)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
            self.assertEqual(list(Path(temp_dir).glob(".*.tmp")), [])

    def test_replace_failure_preserves_incomplete_inventory_and_reports_error(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "inventory.json"
            MODULE.atomic_write_json(output, MODULE.incomplete_marker())
            before = output.read_bytes()

            with patch.object(MODULE.os, "replace", side_effect=OSError("disk full")):
                with self.assertRaisesRegex(OSError, "disk full"):
                    MODULE.atomic_write_json(output, {"complete": True})

            self.assertEqual(output.read_bytes(), before)
            self.assertEqual(list(Path(temp_dir).glob(".*.tmp")), [])

    def test_write_failure_is_reported_as_failure(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "inventory.json"
            stderr = io.StringIO()
            with patch.object(
                MODULE,
                "atomic_write_json",
                side_effect=OSError("output is not writable"),
            ):
                with contextlib.redirect_stderr(stderr):
                    status = MODULE.main(
                        [
                            "--vm-dir",
                            temp_dir,
                            "--output",
                            str(output),
                        ]
                    )

        self.assertEqual(status, 1)
        self.assertIn("output is not writable", stderr.getvalue())

    def test_refuses_to_use_a_utm_config_as_output(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "config.plist"
            original = b"UTM configuration"
            output.write_bytes(original)
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                status = MODULE.main(
                    [
                        "--vm-dir",
                        temp_dir,
                        "--output",
                        str(output),
                    ]
                )

            self.assertEqual(status, 1)
            self.assertEqual(output.read_bytes(), original)
            self.assertIn("must not be named config.plist", stderr.getvalue())

    def test_collection_error_replaces_previous_complete_inventory(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir) / "vm-root"
            root.mkdir()
            output = Path(temp_dir) / "inventory.json"
            MODULE.atomic_write_json(
                output,
                {
                    "schema_version": 1,
                    "generated_at": MODULE.utc_timestamp(),
                    "complete": True,
                    "networks": [],
                    "errors": [],
                },
            )

            with patch.object(
                MODULE.os,
                "scandir",
                side_effect=PermissionError("enumeration denied"),
            ):
                status = MODULE.main(
                    ["--vm-dir", str(root), "--output", str(output)]
                )

            result = json.loads(output.read_text(encoding="utf-8"))

        self.assertEqual(status, 2)
        self.assertFalse(result["complete"])
        self.assertIn("enumeration denied", result["errors"][0])


if __name__ == "__main__":
    unittest.main()
