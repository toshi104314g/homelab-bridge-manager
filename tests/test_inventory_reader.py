import contextlib
import datetime
import importlib.util
import io
import json
import os
import plistlib
import stat
import tempfile
from types import SimpleNamespace
import unittest
from pathlib import Path
from unittest.mock import patch


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "homelab-bridge-manager.py"
SPEC = importlib.util.spec_from_file_location("homelab_bridge_manager", SCRIPT_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


UUID_A = "12345678-1234-1234-1234-123456789ABC"
UUID_B = "87654321-4321-4321-4321-CBA987654321"
MAC_A = "aa:bb:cc:dd:ee:01"
MAC_B = "aa:bb:cc:dd:ee:02"
TEST_COLLECTOR_UID = os.getuid() or 1
FIXED_NOW = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)


def inventory_document(
    generated_at="2026-01-01T00:00:00Z",
    complete=True,
    networks=None,
    errors=None,
):
    return {
        "schema_version": 1,
        "generated_at": generated_at,
        "complete": complete,
        "networks": (
            [{"uuid": UUID_A, "macs": [MAC_A]}]
            if networks is None
            else networks
        ),
        "errors": [] if errors is None else errors,
    }


class InventoryReaderTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name) / "HomelabBridgeManager"
        self.root.mkdir()
        self.root.chmod(0o755)
        self.inbox = self.root / "inbox"
        self.inbox.mkdir()
        self.inbox.chmod(0o700)
        self.inventory_path = self.inbox / "utm-inventory.json"
        self.policy = MODULE.InventoryPolicy(
            os.getuid(),
            self.inventory_path,
            MODULE.INVENTORY_MAX_AGE_SECONDS,
        )
        self.patches = [
            patch.object(MODULE, "HOMELAB_MANAGER_DIRECTORY", self.root),
            patch.object(
                MODULE,
                "INVENTORY_POLICY_PATH",
                self.root / "inventory-policy.json",
            ),
            patch.object(MODULE, "INVENTORY_DIRECTORY", self.inbox),
            patch.object(MODULE, "INVENTORY_PATH", self.inventory_path),
            patch.object(MODULE, "ROOT_UID", os.getuid()),
            patch.object(MODULE, "ROOT_GID", os.getgid()),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def write_inventory(self, document=None, raw=None, mode=0o600):
        if raw is None:
            raw = json.dumps(
                inventory_document() if document is None else document
            ).encode("utf-8")
        self.inventory_path.write_bytes(raw)
        self.inventory_path.chmod(mode)
        return self.inventory_path

    def read_at_fixed_time(self):
        return MODULE.read_inventory(self.policy, now=FIXED_NOW)

    def test_reads_fresh_inventory_as_normalized_network_mapping(self):
        self.write_inventory()

        self.assertEqual(self.read_at_fixed_time(), {UUID_A: {MAC_A}})

    def test_missing_inventory_is_wait(self):
        with self.assertRaises(MODULE.InventoryWait):
            self.read_at_fixed_time()

    def test_stale_inventory_is_wait(self):
        stale = inventory_document(generated_at="2025-12-31T23:58:59Z")
        self.write_inventory(stale)

        with self.assertRaisesRegex(MODULE.InventoryWait, "stale"):
            self.read_at_fixed_time()

    def test_future_timestamp_beyond_skew_is_blocked(self):
        future = inventory_document(generated_at="2026-01-01T00:00:06Z")
        self.write_inventory(future)

        with self.assertRaisesRegex(MODULE.InventoryBlocked, "future"):
            self.read_at_fixed_time()

    def test_non_utc_or_timezone_naive_timestamps_are_blocked(self):
        for generated_at in (
            "2026-01-01T00:00:00",
            "2026-01-01T01:00:00+01:00",
            "2026-01-01T00:00:00-00:00",
        ):
            with self.subTest(generated_at=generated_at):
                self.write_inventory(
                    inventory_document(generated_at=generated_at)
                )
                with self.assertRaisesRegex(MODULE.InventoryBlocked, "UTC"):
                    self.read_at_fixed_time()

    def test_small_future_skew_is_accepted(self):
        slightly_future = inventory_document(generated_at="2026-01-01T00:00:05Z")
        self.write_inventory(slightly_future)

        self.assertEqual(self.read_at_fixed_time(), {UUID_A: {MAC_A}})

    def test_incomplete_inventory_is_wait(self):
        incomplete = inventory_document(
            complete=False,
            networks=[],
            errors=["collection in progress"],
        )
        self.write_inventory(incomplete)

        with self.assertRaisesRegex(MODULE.InventoryWait, "incomplete"):
            self.read_at_fixed_time()

    def test_complete_inventory_cannot_contain_errors(self):
        complete_with_error = inventory_document(errors=["read failed"])
        self.write_inventory(complete_with_error)

        with self.assertRaisesRegex(MODULE.InventoryBlocked, "empty errors"):
            self.read_at_fixed_time()

    def test_complete_empty_inventory_is_valid(self):
        self.write_inventory(inventory_document(networks=[]))

        self.assertEqual(self.read_at_fixed_time(), {})

    def test_invalid_json_is_blocked(self):
        self.write_inventory(raw=b"{not-json")

        with self.assertRaisesRegex(MODULE.InventoryBlocked, "valid JSON"):
            self.read_at_fixed_time()

    def test_duplicate_json_keys_are_blocked(self):
        self.write_inventory(
            raw=(
                b'{"schema_version":1,"schema_version":1,'
                b'"generated_at":"2026-01-01T00:00:00Z","complete":true,'
                b'"networks":[],"errors":[]}'
            )
        )

        with self.assertRaisesRegex(MODULE.InventoryBlocked, "duplicate JSON key"):
            self.read_at_fixed_time()

    def test_unsupported_schema_version_is_blocked(self):
        data = inventory_document()
        data["schema_version"] = 2
        self.write_inventory(data)

        with self.assertRaisesRegex(MODULE.InventoryBlocked, "schema_version"):
            self.read_at_fixed_time()

    def test_non_integer_schema_version_is_blocked(self):
        data = inventory_document()
        data["schema_version"] = 1.0
        self.write_inventory(data)

        with self.assertRaisesRegex(MODULE.InventoryBlocked, "schema_version"):
            self.read_at_fixed_time()

    def test_invalid_uuid_and_mac_are_blocked(self):
        invalid_documents = (
            inventory_document(networks=[{"uuid": "not-a-uuid", "macs": [MAC_A]}]),
            inventory_document(networks=[{"uuid": UUID_A, "macs": ["AA:BB:CC:DD:EE:01"]}]),
        )
        for data in invalid_documents:
            with self.subTest(data=data):
                self.write_inventory(data)
                with self.assertRaises(MODULE.InventoryBlocked):
                    self.read_at_fixed_time()

    def test_duplicate_uuid_is_blocked(self):
        networks = [
            {"uuid": UUID_A, "macs": [MAC_A]},
            {"uuid": UUID_A, "macs": [MAC_B]},
        ]
        self.write_inventory(inventory_document(networks=networks))

        with self.assertRaisesRegex(MODULE.InventoryBlocked, "duplicate UUID"):
            self.read_at_fixed_time()

    def test_duplicate_mac_across_uuids_is_blocked(self):
        networks = [
            {"uuid": UUID_A, "macs": [MAC_A]},
            {"uuid": UUID_B, "macs": [MAC_A]},
        ]
        self.write_inventory(inventory_document(networks=networks))

        with self.assertRaisesRegex(MODULE.InventoryBlocked, "duplicate MAC"):
            self.read_at_fixed_time()

    def test_duplicate_mac_within_uuid_is_blocked(self):
        networks = [{"uuid": UUID_A, "macs": [MAC_A, MAC_A]}]
        self.write_inventory(inventory_document(networks=networks))

        with self.assertRaisesRegex(MODULE.InventoryBlocked, "duplicate MAC"):
            self.read_at_fixed_time()

    def test_wrong_owner_is_blocked(self):
        self.write_inventory()
        real_fstat = os.fstat

        def wrong_file_owner(descriptor):
            metadata = real_fstat(descriptor)
            if stat.S_ISREG(metadata.st_mode):
                return SimpleNamespace(
                    st_mode=metadata.st_mode,
                    st_uid=self.policy.collector_uid + 1,
                    st_size=metadata.st_size,
                )
            return metadata

        with patch.object(MODULE.os, "fstat", side_effect=wrong_file_owner):
            with self.assertRaisesRegex(MODULE.InventoryBlocked, "owner UID"):
                self.read_at_fixed_time()

    def test_wrong_mode_is_blocked(self):
        self.write_inventory(mode=0o640)

        with self.assertRaisesRegex(MODULE.InventoryBlocked, "mode must be 0600"):
            self.read_at_fixed_time()

    def test_inventory_symlink_is_blocked(self):
        target = self.inbox / "target.json"
        target.write_text(json.dumps(inventory_document()), encoding="utf-8")
        target.chmod(0o600)
        self.inventory_path.symlink_to(target)

        with self.assertRaises(MODULE.InventoryBlocked):
            self.read_at_fixed_time()

    def test_inbox_symlink_is_blocked(self):
        self.write_inventory()
        real_inbox = self.root / "real-inbox"
        self.inbox.rename(real_inbox)
        self.inbox.symlink_to(real_inbox, target_is_directory=True)

        with self.assertRaises(MODULE.InventoryBlocked):
            self.read_at_fixed_time()

    def test_fifo_is_rejected_without_blocking(self):
        os.mkfifo(self.inventory_path, 0o600)

        with self.assertRaisesRegex(MODULE.InventoryBlocked, "regular file"):
            self.read_at_fixed_time()

    def test_inventory_over_one_mib_is_blocked(self):
        self.write_inventory(raw=b" " * (MODULE.INVENTORY_MAX_BYTES + 1))

        with self.assertRaisesRegex(MODULE.InventoryBlocked, "size limit"):
            self.read_at_fixed_time()

    def test_inbox_mode_must_be_0700(self):
        self.write_inventory()
        self.inbox.chmod(0o750)

        with self.assertRaisesRegex(MODULE.InventoryBlocked, "mode 0700"):
            self.read_at_fixed_time()

    def test_inventory_policy_validates_schema_and_fixed_path(self):
        policy_path = self.root / "inventory-policy.json"
        policy_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "collector_uid": TEST_COLLECTOR_UID,
                    "inventory_path": str(self.inventory_path),
                    "maximum_age_seconds": 60,
                }
            ),
            encoding="utf-8",
        )
        policy_path.chmod(0o600)

        with patch.object(MODULE, "validate_root_controlled_file"):
            policy = MODULE.load_inventory_policy(policy_path)

        self.assertEqual(policy.inventory_path, self.inventory_path)
        self.assertEqual(policy.collector_uid, TEST_COLLECTOR_UID)
        self.assertEqual(policy.maximum_age_seconds, 60)
        self.assertEqual(policy.schema_version, 1)

    def test_inventory_policy_v2_loads_normalized_allowlist(self):
        policy_path = self.root / "inventory-policy.json"
        policy_path.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "collector_uid": TEST_COLLECTOR_UID,
                    "inventory_path": str(self.inventory_path),
                    "maximum_age_seconds": 60,
                    "allowed_networks": [
                        {"uuid": UUID_A, "macs": [MAC_A]},
                        {"uuid": UUID_B, "macs": [MAC_B]},
                    ],
                }
            ),
            encoding="utf-8",
        )
        policy_path.chmod(0o600)
        with patch.object(MODULE, "validate_root_controlled_file"):
            policy = MODULE.load_inventory_policy(policy_path)

        self.assertEqual(policy.schema_version, 2)
        self.assertEqual(
            policy.allowed_networks,
            {UUID_A: {MAC_A}, UUID_B: {MAC_B}},
        )

    def test_inventory_policy_v2_rejects_invalid_allowlist(self):
        policy_path = self.root / "inventory-policy.json"
        invalid_allowlists = (
            [],
            [{"uuid": UUID_A.lower(), "macs": [MAC_A]}],
            [{"uuid": UUID_A, "macs": ["AA:BB:CC:DD:EE:01"]}],
            [
                {"uuid": UUID_A, "macs": [MAC_A]},
                {"uuid": UUID_B, "macs": [MAC_A]},
            ],
        )
        with patch.object(MODULE, "validate_root_controlled_file"):
            for allowed_networks in invalid_allowlists:
                with self.subTest(allowed_networks=allowed_networks):
                    policy_path.write_text(
                        json.dumps(
                            {
                                "schema_version": 2,
                                "collector_uid": TEST_COLLECTOR_UID,
                                "inventory_path": str(self.inventory_path),
                                "maximum_age_seconds": 60,
                                "allowed_networks": allowed_networks,
                            }
                        ),
                        encoding="utf-8",
                    )
                    policy_path.chmod(0o600)
                    with self.assertRaises(MODULE.InventoryBlocked):
                        MODULE.load_inventory_policy(policy_path)

    def test_inventory_policy_rejects_unallowlisted_configured_uuid(self):
        policy = MODULE.InventoryPolicy(
            TEST_COLLECTOR_UID,
            self.inventory_path,
            60,
            schema_version=2,
            allowed_networks={UUID_A: {MAC_A}},
        )
        config = MODULE.NetworkConfig("Mgmt-LAN2", UUID_B, "vlan3", "en7", 30)

        with self.assertRaisesRegex(MODULE.InventoryBlocked, "configured network UUID"):
            MODULE.validate_inventory_policy_match(
                policy, {UUID_A: {MAC_A}}, [config]
            )

    def test_inventory_policy_rejects_unsupported_version(self):
        policy_path = self.root / "inventory-policy.json"
        policy_path.write_text(
            json.dumps(
                {
                    "schema_version": 3,
                    "collector_uid": TEST_COLLECTOR_UID,
                    "inventory_path": str(self.inventory_path),
                    "maximum_age_seconds": 60,
                }
            ),
            encoding="utf-8",
        )
        policy_path.chmod(0o600)
        with patch.object(MODULE, "validate_root_controlled_file"):
            with self.assertRaisesRegex(
                MODULE.InventoryBlocked, "schema_version is unsupported"
            ):
                MODULE.load_inventory_policy(policy_path)

    def test_inventory_generated_at_updates_do_not_change_identity_fingerprint(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        first_generated_at = (
            now - datetime.timedelta(seconds=1)
        ).isoformat(timespec="microseconds").replace("+00:00", "Z")
        second_generated_at = now.isoformat(
            timespec="microseconds"
        ).replace("+00:00", "Z")
        self.assertNotEqual(first_generated_at, second_generated_at)
        self.write_inventory(
            inventory_document(generated_at=first_generated_at)
        )
        policy = MODULE.InventoryPolicy(
            TEST_COLLECTOR_UID,
            self.inventory_path,
            60,
            schema_version=2,
            allowed_networks={UUID_A: {MAC_A}},
        )
        config = MODULE.NetworkConfig("Mgmt-LAN1", UUID_A, "vlan2", "en7", 20)
        planning_reader = MODULE.make_inventory_planning_state_reader(
            policy, [config]
        )
        snapshot = MODULE.InterfaceSnapshot(
            interfaces={"en7", "vlan2", "bridge100", "vmenet0"},
            bridge_members={"bridge100": {"vmenet0"}},
            fdb_entries={
                "bridge100": [MODULE.FdbEntry(MAC_A, 1, "vmenet0", 300)]
            },
            vlans={"vlan2": MODULE.VlanInfo(20, "en7")},
        )
        planning_state = (
            {UUID_A: {MAC_A}},
            snapshot,
            MODULE.resolve_discovery({UUID_A: {MAC_A}}, snapshot),
            {"en7": 7, "vlan2": 20, "bridge100": 100, "vmenet0": 50},
        )
        with patch.object(
            MODULE,
            "read_inventory_planning_state",
            return_value=planning_state[:3],
        ), patch.object(
            MODULE, "get_interface_indices", return_value=planning_state[3]
        ):
            self.assertEqual(planning_reader([], [config]), planning_state)
            self.write_inventory(
                inventory_document(generated_at=second_generated_at)
            )
            self.assertEqual(planning_reader([], [config]), planning_state)

    def test_inventory_policy_rejects_noncanonical_policy_path(self):
        with self.assertRaisesRegex(MODULE.InventoryBlocked, "policy path must be"):
            MODULE.load_inventory_policy(self.root / "other-policy.json")

    def test_inventory_policy_rejects_duplicate_keys_and_invalid_values(self):
        policy_path = self.root / "inventory-policy.json"
        duplicate = (
            '{"schema_version":1,"schema_version":1,'
            f'"collector_uid":{TEST_COLLECTOR_UID},'
            f'"inventory_path":"{self.inventory_path}",'
            '"maximum_age_seconds":60}'
        )
        policy_path.write_text(duplicate, encoding="utf-8")
        policy_path.chmod(0o600)
        with patch.object(MODULE, "validate_root_controlled_file"):
            with self.assertRaisesRegex(MODULE.InventoryBlocked, "duplicate JSON key"):
                MODULE.load_inventory_policy(policy_path)

            policy_path.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "collector_uid": 0,
                        "inventory_path": str(self.inventory_path),
                        "maximum_age_seconds": 61,
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(MODULE.InventoryBlocked):
                MODULE.load_inventory_policy(policy_path)


class InventoryCliTests(unittest.TestCase):
    def write_network_config(self, directory):
        path = Path(directory) / "networks.json"
        path.write_text(
            json.dumps(
                {
                    "networks": [
                        {
                            "name": "Mgmt-LAN1",
                            "host_net_uuid": UUID_A,
                            "uplink": {
                                "interface": "vlan2",
                                "parent": "en7",
                                "vlan_id": 20,
                            },
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        return path

    def make_snapshot(self, members=None):
        return MODULE.InterfaceSnapshot(
            interfaces={"en7", "vlan2", "bridge100"},
            bridge_members={
                "bridge100": members if members is not None else {"vmenet0"}
            },
            fdb_entries={
                "bridge100": [MODULE.FdbEntry(MAC_A, 1, "vmenet0", 300)]
            },
            vlans={"vlan2": MODULE.VlanInfo(20, "en7")},
        )

    def test_fresh_inventory_flows_through_existing_planner(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = self.write_network_config(temp_dir)
            output = io.StringIO()
            with patch.object(MODULE.os, "geteuid", return_value=0), patch.object(
                MODULE, "validate_root_controlled_file"
            ), patch.object(
                MODULE,
                "load_inventory_policy",
                return_value=MODULE.InventoryPolicy(
                    TEST_COLLECTOR_UID, MODULE.INVENTORY_PATH, 60
                ),
            ), patch.object(
                MODULE,
                "read_inventory",
                return_value={UUID_A: {MAC_A}},
            ), patch.object(
                MODULE, "get_interface_snapshot", return_value=self.make_snapshot()
            ), patch.object(MODULE, "get_vm_networks") as get_vm_networks, patch.object(
                MODULE, "apply_networks"
            ) as apply_networks, contextlib.redirect_stdout(output):
                exit_code = MODULE.main(
                    [
                        "--inventory-policy",
                        str(MODULE.INVENTORY_POLICY_PATH),
                        "--config",
                        str(config_path),
                        "--dry-run",
                    ]
                )

        self.assertEqual(exit_code, 0)
        self.assertIn("DRY-RUN Mgmt-LAN1: ADD (bridge100)", output.getvalue())
        get_vm_networks.assert_not_called()
        apply_networks.assert_not_called()

    def test_v2_policy_allows_dry_run_when_full_allowlist_matches(self):
        policy = MODULE.InventoryPolicy(
            TEST_COLLECTOR_UID,
            MODULE.INVENTORY_PATH,
            60,
            schema_version=2,
            allowed_networks={UUID_A: {MAC_A}},
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = self.write_network_config(temp_dir)
            output = io.StringIO()
            with patch.object(MODULE.os, "geteuid", return_value=0), patch.object(
                MODULE, "validate_root_controlled_file"
            ), patch.object(
                MODULE, "load_inventory_policy", return_value=policy
            ), patch.object(
                MODULE, "read_inventory", return_value={UUID_A: {MAC_A}}
            ), patch.object(
                MODULE, "get_interface_snapshot", return_value=self.make_snapshot()
            ), patch.object(
                MODULE, "apply_networks"
            ) as apply_networks, contextlib.redirect_stdout(output):
                exit_code = MODULE.main(
                    [
                        "--inventory-policy",
                        str(MODULE.INVENTORY_POLICY_PATH),
                        "--config",
                        str(config_path),
                        "--dry-run",
                    ]
                )

        self.assertEqual(exit_code, 0)
        self.assertIn("DRY-RUN Mgmt-LAN1: ADD (bridge100)", output.getvalue())
        apply_networks.assert_not_called()

    def test_valid_empty_inventory_uses_planner_and_returns_wait(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = self.write_network_config(temp_dir)
            output = io.StringIO()
            with patch.object(MODULE.os, "geteuid", return_value=0), patch.object(
                MODULE, "validate_root_controlled_file"
            ), patch.object(
                MODULE,
                "load_inventory_policy",
                return_value=MODULE.InventoryPolicy(
                    TEST_COLLECTOR_UID, MODULE.INVENTORY_PATH, 60
                ),
            ), patch.object(MODULE, "read_inventory", return_value={}), patch.object(
                MODULE, "get_interface_snapshot", return_value=self.make_snapshot()
            ), patch.object(MODULE, "get_vm_networks") as get_vm_networks, contextlib.redirect_stdout(
                output
            ):
                exit_code = MODULE.main(
                    [
                        "--inventory-policy",
                        str(MODULE.INVENTORY_POLICY_PATH),
                        "--config",
                        str(config_path),
                        "--dry-run",
                    ]
                )

        self.assertEqual(exit_code, 2)
        self.assertIn("DRY-RUN Mgmt-LAN1: WAIT", output.getvalue())
        get_vm_networks.assert_not_called()

    def test_wait_and_block_inventory_errors_do_not_fall_back_to_vm_discovery(self):
        cases = (
            (MODULE.InventoryWait("inventory file is not present"), "WAIT", 2),
            (MODULE.InventoryBlocked("inventory mode is invalid"), "BLOCK", 3),
        )
        for error, action, expected_code in cases:
            with self.subTest(action=action), tempfile.TemporaryDirectory() as temp_dir:
                config_path = self.write_network_config(temp_dir)
                output = io.StringIO()
                with patch.object(MODULE.os, "geteuid", return_value=0), patch.object(
                    MODULE, "validate_root_controlled_file"
                ), patch.object(
                    MODULE,
                    "load_inventory_policy",
                    return_value=MODULE.InventoryPolicy(
                        TEST_COLLECTOR_UID, MODULE.INVENTORY_PATH, 60
                    ),
                ), patch.object(
                    MODULE, "read_inventory", side_effect=error
                ), patch.object(
                    MODULE, "get_vm_networks"
                ) as get_vm_networks, patch.object(
                    MODULE, "get_interface_snapshot"
                ) as get_snapshot, contextlib.redirect_stdout(output):
                    exit_code = MODULE.main(
                        [
                            "--inventory-policy",
                            str(MODULE.INVENTORY_POLICY_PATH),
                            "--config",
                            str(config_path),
                            "--dry-run",
                        ]
                    )

                self.assertEqual(exit_code, expected_code)
                self.assertIn(f"DRY-RUN Mgmt-LAN1: {action}", output.getvalue())
                get_vm_networks.assert_not_called()
                get_snapshot.assert_not_called()

    def test_inventory_mode_rejects_vm_dir_and_apply(self):
        with self.assertRaises(SystemExit) as error:
            MODULE.main(
                [
                "--inventory-policy",
                "policy.json",
                "--vm-dir",
                "somewhere",
                "--config",
                "networks.json",
                "--dry-run",
                ]
            )
        self.assertEqual(error.exception.code, 2)

    def test_inventory_v1_apply_is_rejected_without_executor(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = self.write_network_config(temp_dir)
            error_output = io.StringIO()
            with patch.object(MODULE.os, "geteuid", return_value=0), patch.object(
                MODULE, "validate_root_controlled_file"
            ), patch.object(
                MODULE, "validate_apply_paths"
            ), patch.object(
                MODULE,
                "load_inventory_policy",
                return_value=MODULE.InventoryPolicy(
                    TEST_COLLECTOR_UID, MODULE.INVENTORY_PATH, 60
                ),
            ), patch.object(
                MODULE,
                "inhibit_for_startup_apply_failure",
                return_value="persistent inhibition recorded",
            ), patch.object(
                MODULE, "apply_networks"
            ) as apply_networks, contextlib.redirect_stderr(error_output):
                exit_code = MODULE.main(
                    [
                        "--inventory-policy",
                        str(MODULE.INVENTORY_POLICY_PATH),
                        "--config",
                        str(config_path),
                        "--apply",
                    ]
                )

        self.assertEqual(exit_code, 3)
        self.assertIn("schema-version-2", error_output.getvalue())
        apply_networks.assert_not_called()

    def test_inventory_v2_apply_routes_through_shared_executor(self):
        policy = MODULE.InventoryPolicy(
            TEST_COLLECTOR_UID,
            MODULE.INVENTORY_PATH,
            60,
            schema_version=2,
            allowed_networks={UUID_A: {MAC_A}},
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = self.write_network_config(temp_dir)
            output = io.StringIO()
            with patch.object(MODULE.os, "geteuid", return_value=0), patch.object(
                MODULE, "validate_root_controlled_file"
            ), patch.object(
                MODULE, "validate_apply_paths"
            ), patch.object(
                MODULE, "load_inventory_policy", return_value=policy
            ), patch.object(
                MODULE,
                "apply_networks",
                return_value={
                    "Mgmt-LAN1": MODULE.ExecutionResult(
                        "APPLIED", "verified", "bridge100", "ADD"
                    )
                },
            ) as apply_networks, patch.object(
                MODULE, "get_vm_networks"
            ) as get_vm_networks, contextlib.redirect_stdout(output):
                exit_code = MODULE.main(
                    [
                        "--inventory-policy",
                        str(MODULE.INVENTORY_POLICY_PATH),
                        "--config",
                        str(config_path),
                        "--apply",
                    ]
                )

        self.assertEqual(exit_code, 0)
        self.assertIn("APPLY Mgmt-LAN1: APPLIED", output.getvalue())
        self.assertTrue(
            callable(apply_networks.call_args.kwargs["planning_state_reader"])
        )
        get_vm_networks.assert_not_called()

    def test_inventory_apply_passes_multiple_networks_to_shared_executor(self):
        policy = MODULE.InventoryPolicy(
            TEST_COLLECTOR_UID,
            MODULE.INVENTORY_PATH,
            60,
            schema_version=2,
            allowed_networks={UUID_A: {MAC_A}, UUID_B: {MAC_B}},
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = self.write_network_config(temp_dir)
            config_data = json.loads(config_path.read_text(encoding="utf-8"))
            second = json.loads(json.dumps(config_data["networks"][0]))
            second["name"] = "Mgmt-LAN2"
            second["host_net_uuid"] = UUID_B
            second["uplink"] = {
                "interface": "vlan3",
                "parent": "en7",
                "vlan_id": 30,
            }
            config_data["networks"].append(second)
            config_path.write_text(json.dumps(config_data), encoding="utf-8")
            output = io.StringIO()
            with patch.object(MODULE.os, "geteuid", return_value=0), patch.object(
                MODULE, "validate_root_controlled_file"
            ), patch.object(
                MODULE, "validate_apply_paths"
            ), patch.object(
                MODULE, "load_inventory_policy", return_value=policy
            ), patch.object(
                MODULE, "apply_networks",
                return_value={
                    "Mgmt-LAN1": MODULE.ExecutionResult("SKIPPED", "noop", plan_action="NOOP"),
                    "Mgmt-LAN2": MODULE.ExecutionResult("SKIPPED", "noop", plan_action="NOOP"),
                },
            ) as apply_networks, contextlib.redirect_stdout(
                output
            ):
                exit_code = MODULE.main(
                    [
                        "--inventory-policy",
                        str(MODULE.INVENTORY_POLICY_PATH),
                        "--config",
                        str(config_path),
                        "--apply",
                    ]
                )

        self.assertEqual(exit_code, 0)
        self.assertEqual(len(apply_networks.call_args.args[0]), 2)
        self.assertIn("APPLY Mgmt-LAN2", output.getvalue())

    def test_startup_persistence_failure_is_aborted_for_each_block_path(self):
        for failure in ("policy", "schema", "config-mode", "config-json"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp_dir:
                config_path = self.write_network_config(temp_dir)
                policy = MODULE.InventoryPolicy(
                    TEST_COLLECTOR_UID, MODULE.INVENTORY_PATH, 60,
                    schema_version=1 if failure == "schema" else 2,
                    allowed_networks={UUID_A: {MAC_A}},
                )

                def validate(_path, description, **_kwargs):
                    if failure == "config-mode" and description == "configuration":
                        raise PermissionError("configuration mode")

                policy_result = (
                    MODULE.InventoryBlocked("invalid policy")
                    if failure == "policy" else policy
                )
                errors = io.StringIO()
                with patch.object(MODULE.os, "geteuid", return_value=0), patch.object(
                    MODULE, "NETWORK_CONFIG_PATH", config_path
                ), patch.object(
                    MODULE, "validate_root_controlled_file", side_effect=validate
                ), patch.object(
                    MODULE, "validate_apply_paths"
                ), patch.object(
                    MODULE, "load_inventory_policy",
                    side_effect=policy_result if isinstance(policy_result, Exception) else None,
                    return_value=policy,
                ), patch.object(
                    MODULE, "load_network_config",
                    side_effect=ValueError("invalid config") if failure == "config-json" else None,
                ), patch.object(
                    MODULE, "inhibit_for_startup_apply_failure",
                    side_effect=MODULE.ExecutorStateError("disk failure"),
                ), patch.object(
                    MODULE, "run_ifconfig_addm"
                ) as command, contextlib.redirect_stderr(errors):
                    code = MODULE.main([
                        "--inventory-policy", str(MODULE.INVENTORY_POLICY_PATH),
                        "--config", str(config_path), "--apply",
                    ])
                self.assertEqual(code, 1)
                self.assertIn("ABORTED", errors.getvalue())
                self.assertIn("disk failure", errors.getvalue())
                command.assert_not_called()

    def test_inventory_mode_requires_root(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = self.write_network_config(temp_dir)
            error_output = io.StringIO()
            with patch.object(
                MODULE.os, "geteuid", return_value=TEST_COLLECTOR_UID
            ), contextlib.redirect_stderr(error_output):
                exit_code = MODULE.main(
                    [
                        "--inventory-policy",
                        "policy.json",
                        "--config",
                        str(config_path),
                        "--dry-run",
                    ]
                )

        self.assertEqual(exit_code, 4)
        self.assertIn("requires root", error_output.getvalue())


class InventoryTemplateTests(unittest.TestCase):
    def test_launchd_templates_use_inventory_handoff_without_apply(self):
        launchd_dir = SCRIPT_PATH.parents[0] / "launchd"
        daemon_path = launchd_dir / (
            "com.toshi104314g.homelab-bridge-manager.plist.template"
        )
        agent_path = launchd_dir / (
            "com.toshi104314g.homelab-bridge-manager.inventory.plist.template"
        )
        with daemon_path.open("rb") as file:
            daemon = plistlib.load(file)
        with agent_path.open("rb") as file:
            agent = plistlib.load(file)

        daemon_args = daemon["ProgramArguments"]
        agent_args = agent["ProgramArguments"]
        self.assertIn("--inventory-policy", daemon_args)
        self.assertNotIn("--vm-dir", daemon_args)
        self.assertEqual(daemon_args[-1], "--dry-run")
        self.assertNotIn("--apply", daemon_args)
        self.assertEqual(
            agent_args[agent_args.index("--output") + 1],
            "/Library/HomelabBridgeManager/inbox/utm-inventory.json",
        )
        self.assertEqual(daemon["StartInterval"], 30)
        self.assertEqual(agent["StartInterval"], 15)

    def test_auto_apply_template_is_separate_and_shares_daemon_label(self):
        launchd_dir = SCRIPT_PATH.parents[0] / "launchd"
        dry_run_path = launchd_dir / (
            "com.toshi104314g.homelab-bridge-manager.plist.template"
        )
        auto_apply_path = launchd_dir / (
            "com.toshi104314g.homelab-bridge-manager.auto-apply.plist.template"
        )
        with dry_run_path.open("rb") as file:
            dry_run = plistlib.load(file)
        with auto_apply_path.open("rb") as file:
            auto_apply = plistlib.load(file)

        arguments = auto_apply["ProgramArguments"]
        self.assertEqual(auto_apply["Label"], dry_run["Label"])
        self.assertEqual(auto_apply["UserName"], "root")
        self.assertEqual(arguments[:2], ["/usr/bin/python3", "-I"])
        self.assertEqual(arguments[-1], "--auto-apply")
        self.assertIn(
            "/Library/HomelabBridgeManager/inventory-policy.json",
            arguments,
        )
        self.assertIn(
            "/Library/HomelabBridgeManager/networks.json",
            arguments,
        )
        self.assertNotIn("--dry-run", arguments)
        self.assertNotIn("--apply", arguments)
        self.assertEqual(auto_apply["StartInterval"], 30)
        self.assertTrue(auto_apply["RunAtLoad"])
        self.assertFalse(auto_apply["KeepAlive"])
        self.assertEqual(
            auto_apply["StandardOutPath"],
            "/Library/Logs/HomelabBridgeManager/stdout.log",
        )
        self.assertEqual(
            auto_apply["StandardErrorPath"],
            "/Library/Logs/HomelabBridgeManager/stderr.log",
        )


if __name__ == "__main__":
    unittest.main()
