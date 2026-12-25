import contextlib
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "homelab-bridge-manager.py"
SPEC = importlib.util.spec_from_file_location("homelab_bridge_manager_auto", SCRIPT_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


UUID_A = "12345678-1234-1234-1234-123456789ABC"
MAC_A = "aa:bb:cc:dd:ee:01"
MAC_B = "aa:bb:cc:dd:ee:02"
CONFIG = MODULE.NetworkConfig("Mgmt-LAN1", UUID_A, "vlan2", "en7", 20)
NETWORKS = {UUID_A: {MAC_A}}
VALID_INDICES = {
    "bridge100": 100,
    "vlan2": 20,
    "en7": 7,
    "vmenet0": 50,
}


def make_planning_state(members=None):
    members = set(members if members is not None else {"vmenet0"})
    snapshot = MODULE.InterfaceSnapshot(
        interfaces={"en7", "vlan2", "bridge100", *members},
        bridge_members={"bridge100": members},
        fdb_entries={
            "bridge100": [MODULE.FdbEntry(MAC_A, 1, "vmenet0", 300)]
        },
        vlans={"vlan2": MODULE.VlanInfo(20, "en7")},
    )
    return (
        NETWORKS,
        snapshot,
        MODULE.resolve_discovery(NETWORKS, snapshot),
        VALID_INDICES,
    )


class AutoApplyTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.root = Path(self.temporary_directory.name) / "HomelabBridgeManager"
        self.root.mkdir(mode=0o755)
        self.inbox = self.root / "inbox"
        self.inbox.mkdir(mode=0o700)
        self.state_directory = self.root / "state"
        self.state_file = self.state_directory / MODULE.EXECUTOR_STATE_PATH.name
        self.guard_file = self.state_directory / MODULE.TRANSACTION_GUARD_PATH.name
        self.authorization_file = (
            self.state_directory / MODULE.AUTO_APPLY_AUTHORIZATION_PATH.name
        )
        self.lock_path = self.root / "manager.lock"
        self.policy_path = self.root / "inventory-policy.json"
        self.config_path = self.root / "networks.json"
        self.inventory_path = self.inbox / "utm-inventory.json"
        self.owner_uid = os.geteuid()
        self.owner_gid = os.getegid()
        self.write_policy()
        self.write_config()

        patches = (
            patch.object(MODULE, "HOMELAB_MANAGER_DIRECTORY", self.root),
            patch.object(MODULE, "INVENTORY_POLICY_PATH", self.policy_path),
            patch.object(MODULE, "NETWORK_CONFIG_PATH", self.config_path),
            patch.object(MODULE, "INVENTORY_DIRECTORY", self.inbox),
            patch.object(MODULE, "INVENTORY_PATH", self.inventory_path),
            patch.object(MODULE, "EXECUTOR_STATE_DIRECTORY", self.state_directory),
            patch.object(MODULE, "DEFAULT_APPLY_LOCK", self.lock_path),
            patch.object(MODULE, "ROOT_UID", self.owner_uid),
            patch.object(MODULE, "ROOT_GID", self.owner_gid),
            patch.object(MODULE, "validate_root_controlled_file"),
        )
        for item in patches:
            item.start()
            self.addCleanup(item.stop)

    def policy_document(self, macs=None):
        return {
            "schema_version": 2,
            "collector_uid": self.owner_uid,
            "inventory_path": str(self.inventory_path),
            "maximum_age_seconds": 60,
            "allowed_networks": [
                {"uuid": UUID_A, "macs": [MAC_A, MAC_B] if macs is None else macs}
            ],
        }

    def config_document(self, vlan_id=20):
        return {
            "networks": [
                {
                    "name": "Mgmt-LAN1",
                    "host_net_uuid": UUID_A,
                    "uplink": {
                        "interface": "vlan2",
                        "parent": "en7",
                        "vlan_id": vlan_id,
                    },
                }
            ]
        }

    def write_policy(self, document=None, raw=None, mode=0o600):
        if raw is None:
            raw = json.dumps(
                self.policy_document() if document is None else document
            )
        self.policy_path.write_text(raw, encoding="utf-8")
        self.policy_path.chmod(mode)

    def write_config(self, document=None, raw=None, mode=0o600):
        if raw is None:
            raw = json.dumps(
                self.config_document() if document is None else document
            )
        self.config_path.write_text(raw, encoding="utf-8")
        self.config_path.chmod(mode)

    def initialize(self):
        MODULE.initialize_executor_state(
            self.state_directory,
            self.root,
            self.owner_uid,
            self.owner_gid,
        )

    def read_state(self):
        return MODULE.read_executor_state(
            self.state_directory, self.root, self.owner_uid, self.owner_gid
        )

    def read_guard(self):
        return MODULE.read_transaction_guard(
            self.state_directory, self.root, self.owner_uid, self.owner_gid
        )

    def enable(self):
        self.initialize()
        return MODULE.enable_auto_apply("unit-test authorization")

    def run_auto_apply(self, states=None, inventory_error=None, arguments=None):
        states = list(states or [
            make_planning_state(),
            make_planning_state(),
            make_planning_state(),
            make_planning_state({"vmenet0", "vlan2"}),
        ])

        def reader_factory(_policy, _configs, configuration_revalidator=None):
            def reader(_vm_directories, _configurations):
                if inventory_error is not None:
                    raise inventory_error
                if not states:
                    raise AssertionError("unexpected planning-state discovery")
                return states.pop(0)

            return reader

        output = io.StringIO()
        errors = io.StringIO()
        with patch.object(
            MODULE, "make_inventory_planning_state_reader", side_effect=reader_factory
        ), patch.object(
            MODULE,
            "run_ifconfig_addm",
            return_value=subprocess.CompletedProcess(
                args=[], returncode=0, stdout="", stderr=""
            ),
        ) as run_addm, contextlib.redirect_stdout(output), contextlib.redirect_stderr(
            errors
        ):
                result = MODULE.main(arguments or ["--auto-apply"])
        return result, output.getvalue(), errors.getvalue(), run_addm

    def create_guard(self):
        MODULE._persist_transaction_guard(
            MODULE._make_transaction_guard("test guard"),
            self.state_directory,
            self.root,
            self.owner_uid,
            self.owner_gid,
        )

    def test_missing_authorization_skips_without_network_or_state_changes(self):
        self.initialize()
        original_state = self.state_file.read_bytes()

        result, output, _errors, run_addm = self.run_auto_apply()

        self.assertEqual(result, 0)
        self.assertIn("SKIPPED (authorization absent)", output)
        run_addm.assert_not_called()
        self.assertEqual(self.state_file.read_bytes(), original_state)
        self.assertIsNone(self.read_guard())

    def test_non_root_cannot_enable_auto_apply(self):
        self.initialize()
        with patch.object(MODULE.os, "geteuid", return_value=self.owner_uid + 1):
            result = MODULE.main(["--auto-enable", "approved"])

        self.assertEqual(result, 4)
        self.assertFalse(self.authorization_file.exists())

    def test_inhibited_executor_cannot_enable_auto_apply(self):
        self.initialize()
        MODULE._persist_executor_state(
            MODULE._make_executor_state("INHIBITED", "test inhibition"),
            self.state_directory,
            self.root,
            self.owner_uid,
            self.owner_gid,
            expected_current_status="READY",
        )

        with self.assertRaisesRegex(MODULE.ExecutorStateError, "READY"):
            MODULE.enable_auto_apply("approved")
        self.assertFalse(self.authorization_file.exists())

    def test_transaction_guard_prevents_auto_enable(self):
        self.initialize()
        self.create_guard()

        with self.assertRaisesRegex(MODULE.ExecutorStateError, "guard"):
            MODULE.enable_auto_apply("approved")
        self.assertFalse(self.authorization_file.exists())

    def test_enable_records_secure_authorization_without_network_changes(self):
        self.initialize()
        with patch.object(MODULE, "run_ifconfig_addm") as run_addm:
            authorization = MODULE.enable_auto_apply("approved for testing")

        self.assertTrue(self.authorization_file.exists())
        self.assertEqual(
            self.authorization_file.stat().st_mode & 0o777,
            0o600,
        )
        self.assertEqual(
            MODULE.read_auto_apply_authorization(
                self.state_directory, self.root, self.owner_uid, self.owner_gid
            ),
            authorization,
        )
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNone(self.read_guard())
        run_addm.assert_not_called()

    def test_authorized_auto_apply_reuses_executor_and_applies(self):
        self.enable()

        result, output, _errors, run_addm = self.run_auto_apply()

        self.assertEqual(result, 0)
        self.assertIn("APPLY Mgmt-LAN1: APPLIED [ADD] (bridge100)", output)
        run_addm.assert_called_once_with("bridge100", "vlan2")
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNone(self.read_guard())

    def test_auto_apply_accepts_only_the_fixed_launchd_paths(self):
        self.enable()
        arguments = [
            "--inventory-policy",
            str(self.policy_path),
            "--config",
            str(self.config_path),
            "--auto-apply",
        ]

        result, output, _errors, run_addm = self.run_auto_apply(arguments=arguments)

        self.assertEqual(result, 0)
        self.assertIn("APPLIED [ADD]", output)
        run_addm.assert_called_once()

    def test_missing_physical_uplink_returns_wait_without_inhibition(self):
        self.enable()

        result, output, _errors, run_addm = self.run_auto_apply(
            inventory_error=MODULE.InventoryWait("uplink vlan2 is not present")
        )

        self.assertEqual(result, 2)
        self.assertIn("SKIPPED [WAIT]", output)
        run_addm.assert_not_called()
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNone(self.read_guard())

    def test_connected_vlan_is_noop(self):
        self.enable()

        result, output, _errors, run_addm = self.run_auto_apply(
            states=[make_planning_state({"vmenet0", "vlan2"})]
        )

        self.assertEqual(result, 0)
        self.assertIn("SKIPPED [NOOP]", output)
        run_addm.assert_not_called()
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNone(self.read_guard())

    def test_policy_change_after_enable_blocks_and_inhibits(self):
        self.enable()
        self.write_policy(self.policy_document(macs=[MAC_A]))

        result, _output, errors, run_addm = self.run_auto_apply()

        self.assertEqual(result, 3)
        self.assertIn("BLOCK: auto-apply precondition failed", errors)
        run_addm.assert_not_called()
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNone(self.read_guard())

    def test_config_change_after_enable_blocks_and_inhibits(self):
        self.enable()
        self.write_config(self.config_document(vlan_id=21))

        result, _output, errors, run_addm = self.run_auto_apply()

        self.assertEqual(result, 3)
        self.assertIn("BLOCK: auto-apply precondition failed", errors)
        run_addm.assert_not_called()
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNone(self.read_guard())

    def test_semantically_equivalent_json_keeps_authorization(self):
        self.enable()
        self.write_policy(raw=json.dumps(self.policy_document(macs=[MAC_B, MAC_A]), indent=2))
        self.write_config(raw=json.dumps(self.config_document(), indent=2))

        result, output, _errors, run_addm = self.run_auto_apply()

        self.assertEqual(result, 0)
        self.assertIn("APPLIED [ADD]", output)
        run_addm.assert_called_once()

    def test_unsafe_authorization_mode_blocks_and_inhibits(self):
        self.enable()
        self.authorization_file.chmod(0o644)

        result, _output, errors, run_addm = self.run_auto_apply()

        self.assertEqual(result, 3)
        self.assertIn("authorization is invalid", errors)
        run_addm.assert_not_called()
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNone(self.read_guard())

    def test_disable_then_auto_apply_does_not_change_executor_state(self):
        self.enable()
        original_state = self.state_file.read_bytes()
        with contextlib.redirect_stdout(io.StringIO()):
            result = MODULE.main(["--auto-disable", "maintenance"])

        self.assertEqual(result, 0)
        self.assertFalse(self.authorization_file.exists())
        self.assertEqual(self.state_file.read_bytes(), original_state)
        auto_result, output, _errors, run_addm = self.run_auto_apply()
        self.assertEqual(auto_result, 0)
        self.assertIn("authorization absent", output)
        run_addm.assert_not_called()

    def test_disable_preserves_inhibited_state_and_existing_guard(self):
        self.enable()
        self.create_guard()
        MODULE._persist_executor_state(
            MODULE._make_executor_state("INHIBITED", "test inhibition"),
            self.state_directory,
            self.root,
            self.owner_uid,
            self.owner_gid,
            expected_current_status="READY",
        )
        original_state = self.state_file.read_bytes()
        original_guard = self.guard_file.read_bytes()

        with contextlib.redirect_stdout(io.StringIO()):
            result = MODULE.main(["--auto-disable", "incident response"])

        self.assertEqual(result, 0)
        self.assertFalse(self.authorization_file.exists())
        self.assertEqual(self.state_file.read_bytes(), original_state)
        self.assertEqual(self.guard_file.read_bytes(), original_guard)

    def test_concurrent_auto_apply_is_rejected_by_existing_lock(self):
        self.enable()
        with MODULE.exclusive_apply_lock(self.lock_path):
            result, _output, errors, run_addm = self.run_auto_apply()

        self.assertEqual(result, 1)
        self.assertIn("could not acquire apply lock", errors)
        run_addm.assert_not_called()
        self.assertEqual(self.read_state().status, "READY")

    def test_manual_inventory_apply_path_remains_available(self):
        self.initialize()
        expected = {
            "Mgmt-LAN1": MODULE.ExecutionResult(
                "SKIPPED", "already connected", "bridge100", "NOOP"
            )
        }
        with patch.object(MODULE, "apply_networks", return_value=expected) as apply:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = MODULE.main(
                    [
                        "--inventory-policy",
                        str(self.policy_path),
                        "--config",
                        str(self.config_path),
                        "--apply",
                    ]
                )

        self.assertEqual(result, 0)
        apply.assert_called_once()
        self.assertNotIn("lock_already_held", apply.call_args.kwargs)


if __name__ == "__main__":
    unittest.main()
