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
SPEC = importlib.util.spec_from_file_location("homelab_bridge_manager_policy", SCRIPT_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


UUID_A = "12345678-1234-1234-1234-123456789ABC"
UUID_B = "87654321-4321-4321-4321-CBA987654321"
MAC_A = "aa:bb:cc:dd:ee:01"
MAC_B = "aa:bb:cc:dd:ee:02"
MAC_C = "aa:bb:cc:dd:ee:03"
CONFIG = MODULE.NetworkConfig("Mgmt-LAN1", UUID_A, "vlan2", "en7", 20)
NETWORKS = {UUID_A: {MAC_A}}
POLICY_NETWORKS = {UUID_A: {MAC_A, MAC_B}, UUID_B: {MAC_C}}
VALID_INDICES = {
    "bridge100": 100,
    "vlan2": 20,
    "en7": 7,
    "vmenet0": 50,
}


def make_state(members=None):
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
    )


class DynamicPolicyTests(unittest.TestCase):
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
            patch.object(
                MODULE, "get_interface_indices", return_value=VALID_INDICES
            ),
        )
        for item in patches:
            item.start()
            self.addCleanup(item.stop)

    def policy_document(self):
        return {
            "schema_version": 2,
            "collector_uid": self.owner_uid,
            "inventory_path": str(self.inventory_path),
            "maximum_age_seconds": 60,
            "allowed_networks": [
                {"uuid": UUID_A, "macs": [MAC_A, MAC_B]},
                {"uuid": UUID_B, "macs": [MAC_C]},
            ],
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
                {"networks": [{
                    "name": "Mgmt-LAN1",
                    "host_net_uuid": UUID_A,
                    "uplink": {
                        "interface": "vlan2",
                        "parent": "en7",
                        "vlan_id": 20,
                    },
                }]} if document is None else document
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
            self.state_directory,
            self.root,
            self.owner_uid,
            self.owner_gid,
        )

    def read_guard(self):
        return MODULE.read_transaction_guard(
            self.state_directory,
            self.root,
            self.owner_uid,
            self.owner_gid,
        )

    def make_reader(self):
        policy = MODULE.load_inventory_policy(self.policy_path)
        configs = MODULE.load_network_config(self.config_path)
        self.configuration_revalidator = (
            MODULE.make_inventory_configuration_revalidator(
                policy,
                configs,
                policy_path=self.policy_path,
                config_path=self.config_path,
            )
        )
        return MODULE.make_inventory_planning_state_reader(
            policy,
            configs,
            configuration_revalidator=self.configuration_revalidator,
        )

    def run_apply(self, on_inventory_read=None, final_inventory_check=False):
        self.initialize()
        planning_reader = self.make_reader()
        read_count = 0
        states = [
            make_state(),
            make_state(),
            make_state(),
            make_state({"vmenet0", "vlan2"}),
        ]

        def read_inventory(_policy):
            nonlocal read_count
            read_count += 1
            if on_inventory_read is not None:
                on_inventory_read(read_count)
            return POLICY_NETWORKS

        with patch.object(
            MODULE, "read_inventory", side_effect=read_inventory
        ) as inventory_reader, patch.object(
            MODULE,
            "read_inventory_planning_state",
            side_effect=[state[:3] for state in states],
        ), patch.object(
            MODULE, "get_interface_indices", return_value=VALID_INDICES
        ), patch.object(
            MODULE,
            "run_ifconfig_addm",
            return_value=subprocess.CompletedProcess(
                args=[], returncode=0, stdout="", stderr=""
            ),
        ) as run_addm:
            result = MODULE.apply_networks(
                [CONFIG],
                [],
                self.lock_path,
                self.state_directory,
                self.root,
                self.owner_uid,
                self.owner_gid,
                planning_state_reader=planning_reader,
                configuration_revalidator=self.configuration_revalidator,
                inventory_revalidator=(
                    MODULE.make_inventory_final_revalidator(
                        [CONFIG], self.configuration_revalidator
                    )
                    if final_inventory_check else None
                ),
            )[CONFIG.name]
        return result, run_addm, inventory_reader

    def test_inventory_expired_after_final_discovery_waits_without_mutation(self):
        def expire(read_count):
            if read_count == 4:
                raise MODULE.InventoryWait("inventory is stale")

        result, addm, _ = self.run_apply(expire, final_inventory_check=True)
        self.assertEqual((result.status, result.plan_action), ("SKIPPED", "WAIT"))
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNone(self.read_guard())
        addm.assert_not_called()

    def test_inventory_missing_after_final_discovery_waits_without_mutation(self):
        def missing(read_count):
            if read_count == 4:
                raise MODULE.InventoryWait("inventory file is not present")

        result, addm, _ = self.run_apply(missing, final_inventory_check=True)
        self.assertEqual((result.status, result.plan_action), ("SKIPPED", "WAIT"))
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNone(self.read_guard())
        addm.assert_not_called()

    def test_inventory_incomplete_after_final_discovery_waits_without_mutation(self):
        def incomplete(read_count):
            if read_count == 4:
                raise MODULE.InventoryWait("inventory is marked incomplete")

        result, addm, _ = self.run_apply(incomplete, final_inventory_check=True)
        self.assertEqual((result.status, result.plan_action), ("SKIPPED", "WAIT"))
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNone(self.read_guard())
        addm.assert_not_called()

    def test_invalid_inventory_after_final_discovery_blocks_before_mutation(self):
        def invalid(read_count):
            if read_count == 4:
                raise MODULE.InventoryBlocked("invalid inventory")

        result, addm, _ = self.run_apply(invalid, final_inventory_check=True)
        self.assertEqual((result.status, result.plan_action), ("SKIPPED", "BLOCK"))
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNotNone(self.read_guard())
        addm.assert_not_called()

    def test_inventory_allowlist_change_after_final_discovery_blocks(self):
        self.initialize()
        reader = self.make_reader()
        count = 0

        def read_inventory(_policy):
            nonlocal count
            count += 1
            return {UUID_A: {MAC_A}} if count == 4 else POLICY_NETWORKS

        with patch.object(MODULE, "read_inventory", side_effect=read_inventory), patch.object(
            MODULE, "read_inventory_planning_state",
            side_effect=[make_state(), make_state(), make_state()],
        ), patch.object(MODULE, "run_ifconfig_addm") as addm:
            result = MODULE.apply_networks(
                [CONFIG], [], self.lock_path, self.state_directory, self.root,
                self.owner_uid, self.owner_gid, planning_state_reader=reader,
                configuration_revalidator=self.configuration_revalidator,
                inventory_revalidator=MODULE.make_inventory_final_revalidator(
                    [CONFIG], self.configuration_revalidator
                ),
            )[CONFIG.name]
        self.assertEqual((result.status, result.plan_action), ("SKIPPED", "BLOCK"))
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNotNone(self.read_guard())
        addm.assert_not_called()

    def test_policy_change_takes_precedence_over_final_inventory_wait(self):
        def change_and_expire(read_count):
            if read_count == 4:
                policy = self.policy_document()
                policy["maximum_age_seconds"] = 59
                self.write_policy(policy)
                raise MODULE.InventoryWait("inventory is stale")

        result, addm, _ = self.run_apply(change_and_expire, final_inventory_check=True)
        self.assertEqual((result.status, result.plan_action), ("SKIPPED", "BLOCK"))
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNotNone(self.read_guard())
        addm.assert_not_called()

    def test_inventory_expired_after_post_discovery_is_unverified(self):
        def expire(read_count):
            if read_count == 6:
                raise MODULE.InventoryWait("inventory is stale")

        result, addm, _ = self.run_apply(expire, final_inventory_check=True)
        self.assertEqual(result.status, "UNVERIFIED")
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNotNone(self.read_guard())
        addm.assert_called_once()

    def test_invalid_inventory_after_post_discovery_is_unverified(self):
        def invalid(read_count):
            if read_count == 6:
                raise MODULE.InventoryBlocked("invalid inventory")

        result, addm, _ = self.run_apply(invalid, final_inventory_check=True)
        self.assertEqual(result.status, "UNVERIFIED")
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNotNone(self.read_guard())
        addm.assert_called_once()

    def test_inventory_mismatch_after_post_discovery_is_unverified(self):
        self.initialize()
        reader = self.make_reader()
        count = 0

        def read_inventory(_policy):
            nonlocal count
            count += 1
            return {UUID_A: {MAC_A}} if count == 6 else POLICY_NETWORKS

        states = [
            make_state(), make_state(), make_state(),
            make_state({"vmenet0", "vlan2"}),
        ]
        with patch.object(MODULE, "read_inventory", side_effect=read_inventory), patch.object(
            MODULE, "read_inventory_planning_state", side_effect=states
        ), patch.object(
            MODULE, "run_ifconfig_addm",
            return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""),
        ) as addm:
            result = MODULE.apply_networks(
                [CONFIG], [], self.lock_path, self.state_directory, self.root,
                self.owner_uid, self.owner_gid, planning_state_reader=reader,
                configuration_revalidator=self.configuration_revalidator,
                inventory_revalidator=MODULE.make_inventory_final_revalidator(
                    [CONFIG], self.configuration_revalidator
                ),
            )[CONFIG.name]
        self.assertEqual(result.status, "UNVERIFIED")
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNotNone(self.read_guard())
        addm.assert_called_once()

    def assert_blocked_before_mutation(self, result, run_addm):
        self.assertEqual(result.status, "SKIPPED")
        self.assertEqual(result.plan_action, "BLOCK")
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNone(self.read_guard())
        run_addm.assert_not_called()

    def test_unchanged_policy_is_reloaded_at_each_apply_stage(self):
        result, run_addm, inventory_reader = self.run_apply()

        self.assertEqual(result.status, "APPLIED")
        self.assertEqual(inventory_reader.call_count, 4)
        run_addm.assert_called_once_with("bridge100", "vlan2")
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNone(self.read_guard())

    def test_policy_and_network_json_formatting_changes_are_semantically_equal(self):
        def reformat_after_first_read(read_count):
            if read_count == 1:
                policy = self.policy_document()
                policy["allowed_networks"].reverse()
                policy["allowed_networks"][1]["macs"].reverse()
                self.write_policy(policy, raw=json.dumps(policy, indent=2))
                config = {
                    "networks": [{
                        "uplink": {
                            "vlan_id": 20,
                            "parent": "en7",
                            "interface": "vlan2",
                        },
                        "host_net_uuid": UUID_A,
                        "name": "Mgmt-LAN1",
                    }]
                }
                self.write_config(config, raw=json.dumps(config, separators=(",", ":")))

        result, run_addm, _ = self.run_apply(reformat_after_first_read)

        self.assertEqual(result.status, "APPLIED")
        run_addm.assert_called_once_with("bridge100", "vlan2")
        self.assertEqual(self.read_state().status, "READY")

    def test_policy_changes_before_initial_discovery_persist_inhibition(self):
        self.initialize()
        planning_reader = self.make_reader()
        policy = self.policy_document()
        policy["allowed_networks"][0]["macs"][0] = "aa:bb:cc:dd:ee:04"
        self.write_policy(policy)
        with patch.object(
            MODULE, "read_inventory"
        ) as inventory_reader, patch.object(
            MODULE, "run_ifconfig_addm"
        ) as run_addm:
            result = MODULE.apply_networks(
                [CONFIG], [], self.lock_path, self.state_directory, self.root,
                self.owner_uid, self.owner_gid,
                planning_state_reader=planning_reader,
                configuration_revalidator=self.configuration_revalidator,
            )[CONFIG.name]

        self.assert_blocked_before_mutation(result, run_addm)
        inventory_reader.assert_not_called()

    def test_collector_uid_change_before_apply_is_blocked(self):
        self.initialize()
        planning_reader = self.make_reader()
        policy = self.policy_document()
        policy["collector_uid"] = self.owner_uid + 1
        self.write_policy(policy)
        with patch.object(
            MODULE, "read_inventory"
        ) as inventory_reader, patch.object(
            MODULE, "run_ifconfig_addm"
        ) as run_addm:
            result = MODULE.apply_networks(
                [CONFIG], [], self.lock_path, self.state_directory, self.root,
                self.owner_uid, self.owner_gid,
                planning_state_reader=planning_reader,
                configuration_revalidator=self.configuration_revalidator,
            )[CONFIG.name]

        self.assert_blocked_before_mutation(result, run_addm)
        inventory_reader.assert_not_called()

    def test_policy_change_during_preapply_revalidation_blocks_without_guard(self):
        def change_after_discovery(read_count):
            if read_count == 1:
                policy = self.policy_document()
                policy["allowed_networks"][0]["macs"][0] = "aa:bb:cc:dd:ee:04"
                self.write_policy(policy)

        result, run_addm, inventory_reader = self.run_apply(change_after_discovery)

        self.assert_blocked_before_mutation(result, run_addm)
        self.assertEqual(inventory_reader.call_count, 1)

    def test_policy_file_invalidity_before_apply_blocks_without_addm(self):
        self.initialize()
        for kind in (
            "missing",
            "mode",
            "invalid-json",
            "schema-v1",
            "inventory-path",
        ):
            with self.subTest(kind=kind):
                if self.read_state().status == "INHIBITED":
                    MODULE.clear_executor_inhibition(
                        "reset between policy validation cases",
                        self.state_directory,
                        self.root,
                        self.owner_uid,
                        self.owner_gid,
                    )
                self.write_policy()
                planning_reader = self.make_reader()
                if kind == "missing":
                    self.policy_path.unlink()
                elif kind == "mode":
                    self.policy_path.chmod(0o644)
                elif kind == "invalid-json":
                    self.write_policy(raw="{bad json")
                elif kind == "inventory-path":
                    policy = self.policy_document()
                    policy["inventory_path"] = str(self.root / "other-inventory.json")
                    self.write_policy(policy)
                else:
                    self.write_policy({
                        "schema_version": 1,
                        "collector_uid": self.owner_uid,
                        "inventory_path": str(self.inventory_path),
                        "maximum_age_seconds": 60,
                    })
                with patch.object(
                    MODULE, "read_inventory"
                ) as inventory_reader, patch.object(
                    MODULE, "run_ifconfig_addm"
                ) as run_addm:
                    result = MODULE.apply_networks(
                        [CONFIG], [], self.lock_path, self.state_directory,
                        self.root, self.owner_uid, self.owner_gid,
                        planning_state_reader=planning_reader,
                        configuration_revalidator=self.configuration_revalidator,
                    )[CONFIG.name]
                self.assert_blocked_before_mutation(result, run_addm)
                inventory_reader.assert_not_called()

    def test_policy_change_after_guard_is_blocked_and_keeps_guard(self):
        def change_after_preapply(read_count):
            if read_count == 2:
                policy = self.policy_document()
                policy["maximum_age_seconds"] = 59
                self.write_policy(policy)

        result, run_addm, _ = self.run_apply(change_after_preapply)

        self.assertEqual(result.status, "SKIPPED")
        self.assertEqual(result.plan_action, "BLOCK")
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNotNone(self.read_guard())
        run_addm.assert_not_called()

    def test_policy_change_during_final_discovery_blocks_before_ifconfig(self):
        def change_after_final_precheck(read_count):
            if read_count == 3:
                policy = self.policy_document()
                policy["allowed_networks"][0]["macs"][1] = "aa:bb:cc:dd:ee:04"
                self.write_policy(policy)

        result, run_addm, inventory_reader = self.run_apply(
            change_after_final_precheck
        )

        self.assertEqual(result.status, "SKIPPED")
        self.assertEqual(result.plan_action, "BLOCK")
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNotNone(self.read_guard())
        self.assertEqual(inventory_reader.call_count, 3)
        run_addm.assert_not_called()

    def test_wait_with_policy_change_during_final_discovery_reports_block(self):
        def change_policy_and_wait(read_count):
            if read_count == 3:
                policy = self.policy_document()
                policy["maximum_age_seconds"] = 59
                self.write_policy(policy)
                raise MODULE.InventoryWait("inventory became stale")

        result, run_addm, _ = self.run_apply(change_policy_and_wait)

        self.assertEqual(result.status, "SKIPPED")
        self.assertEqual(result.plan_action, "BLOCK")
        self.assertEqual(MODULE.apply_exit_code({CONFIG.name: result}), 3)
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNotNone(self.read_guard())
        run_addm.assert_not_called()

    def test_wait_with_policy_change_and_failed_inhibition_is_aborted(self):
        def change_policy_and_wait(read_count):
            if read_count == 3:
                policy = self.policy_document()
                policy["maximum_age_seconds"] = 59
                self.write_policy(policy)
                raise MODULE.InventoryWait("inventory became stale")

        persist_executor_state = MODULE._persist_executor_state

        def fail_inhibition(state, *args, **kwargs):
            if state.status == "INHIBITED":
                raise MODULE.ExecutorStateError("state storage unavailable")
            return persist_executor_state(state, *args, **kwargs)

        with patch.object(
            MODULE, "_persist_executor_state", side_effect=fail_inhibition
        ):
            result, run_addm, _ = self.run_apply(change_policy_and_wait)

        self.assertEqual(result.status, "ABORTED")
        self.assertEqual(result.plan_action, "BLOCK")
        self.assertEqual(MODULE.apply_exit_code({CONFIG.name: result}), 1)
        self.assertEqual(self.read_state().status, "IN_PROGRESS")
        self.assertIsNotNone(self.read_guard())
        run_addm.assert_not_called()

    def test_policy_change_during_post_discovery_is_unverified_and_keeps_guard(self):
        def change_during_post_discovery(read_count):
            if read_count == 4:
                policy = self.policy_document()
                policy["allowed_networks"][0]["macs"][1] = "aa:bb:cc:dd:ee:04"
                self.write_policy(policy)

        result, run_addm, _ = self.run_apply(change_during_post_discovery)

        self.assertEqual(result.status, "UNVERIFIED")
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNotNone(self.read_guard())
        run_addm.assert_called_once_with("bridge100", "vlan2")

    def test_blocked_apply_remains_inhibited_after_policy_is_restored(self):
        self.initialize()
        planning_reader = self.make_reader()
        changed = self.policy_document()
        changed["allowed_networks"][0]["macs"][0] = "aa:bb:cc:dd:ee:04"
        self.write_policy(changed)
        with patch.object(MODULE, "read_inventory"), patch.object(
            MODULE, "run_ifconfig_addm"
        ):
            blocked = MODULE.apply_networks(
                [CONFIG], [], self.lock_path, self.state_directory, self.root,
                self.owner_uid, self.owner_gid,
                planning_state_reader=planning_reader,
                configuration_revalidator=self.configuration_revalidator,
            )[CONFIG.name]
        self.assertEqual(blocked.plan_action, "BLOCK")
        self.assertEqual(self.read_state().status, "INHIBITED")

        self.write_policy()
        with patch.object(MODULE, "read_inventory") as read_inventory, patch.object(
            MODULE, "run_ifconfig_addm"
        ) as run_addm:
            retry = MODULE.apply_networks(
                [CONFIG], [], self.lock_path, self.state_directory, self.root,
                self.owner_uid, self.owner_gid,
                planning_state_reader=planning_reader,
                configuration_revalidator=self.configuration_revalidator,
            )[CONFIG.name]
        self.assertEqual(retry.status, "ABORTED")
        self.assertEqual(self.read_state().status, "INHIBITED")
        read_inventory.assert_not_called()
        run_addm.assert_not_called()

    def test_network_config_change_before_mutation_is_blocked(self):
        self.initialize()
        planning_reader = self.make_reader()
        changed = {
            "networks": [{
                "name": "Mgmt-LAN1",
                "host_net_uuid": UUID_A,
                "uplink": {
                    "interface": "vlan3",
                    "parent": "en7",
                    "vlan_id": 20,
                },
            }]
        }
        self.write_config(changed)
        with patch.object(MODULE, "read_inventory"), patch.object(
            MODULE, "run_ifconfig_addm"
        ) as run_addm:
            result = MODULE.apply_networks(
                [CONFIG], [], self.lock_path, self.state_directory, self.root,
                self.owner_uid, self.owner_gid,
                planning_state_reader=planning_reader,
                configuration_revalidator=self.configuration_revalidator,
            )[CONFIG.name]

        self.assert_blocked_before_mutation(result, run_addm)

    def test_network_config_change_during_final_discovery_blocks_before_ifconfig(self):
        def change_during_final_discovery(read_count):
            if read_count == 3:
                changed = {
                    "networks": [{
                        "name": "Mgmt-LAN1",
                        "host_net_uuid": UUID_A,
                        "uplink": {
                            "interface": "vlan3",
                            "parent": "en7",
                            "vlan_id": 20,
                        },
                    }]
                }
                self.write_config(changed)

        result, run_addm, inventory_reader = self.run_apply(
            change_during_final_discovery
        )

        self.assertEqual(result.status, "SKIPPED")
        self.assertEqual(result.plan_action, "BLOCK")
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNotNone(self.read_guard())
        self.assertEqual(inventory_reader.call_count, 3)
        run_addm.assert_not_called()

    def test_network_config_change_during_post_discovery_is_unverified(self):
        def change_during_post_discovery(read_count):
            if read_count == 4:
                changed = {
                    "networks": [{
                        "name": "Mgmt-LAN1",
                        "host_net_uuid": UUID_A,
                        "uplink": {
                            "interface": "vlan3",
                            "parent": "en7",
                            "vlan_id": 20,
                        },
                    }]
                }
                self.write_config(changed)

        result, run_addm, _ = self.run_apply(change_during_post_discovery)

        self.assertEqual(result.status, "UNVERIFIED")
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNotNone(self.read_guard())
        run_addm.assert_called_once_with("bridge100", "vlan2")

    def test_network_config_file_error_before_mutation_is_blocked(self):
        self.initialize()
        planning_reader = self.make_reader()
        self.write_config(raw="{bad json")
        with patch.object(MODULE, "read_inventory"), patch.object(
            MODULE, "run_ifconfig_addm"
        ) as run_addm:
            result = MODULE.apply_networks(
                [CONFIG], [], self.lock_path, self.state_directory, self.root,
                self.owner_uid, self.owner_gid,
                planning_state_reader=planning_reader,
                configuration_revalidator=self.configuration_revalidator,
            )[CONFIG.name]

        self.assert_blocked_before_mutation(result, run_addm)

    def test_inventory_generated_at_changes_between_reads_allow_apply(self):
        self.initialize()
        planning_reader = self.make_reader()
        now = MODULE.datetime.datetime.now(MODULE.datetime.timezone.utc)

        def document(generated_at):
            return {
                "schema_version": 1,
                "generated_at": generated_at,
                "complete": True,
                "networks": [
                    {"uuid": host_net_uuid, "macs": sorted(macs)}
                    for host_net_uuid, macs in POLICY_NETWORKS.items()
                ],
                "errors": [],
            }

        inventory_path = self.inventory_path
        inventory_path.write_text(
            json.dumps(document(now.isoformat().replace("+00:00", "Z"))),
            encoding="utf-8",
        )
        inventory_path.chmod(0o600)
        read_count = 0
        actual_read_inventory = MODULE.read_inventory

        def read_inventory(policy):
            nonlocal read_count, now
            result = actual_read_inventory(policy)
            read_count += 1
            now += MODULE.datetime.timedelta(microseconds=100)
            inventory_path.write_text(
                json.dumps(document(now.isoformat().replace("+00:00", "Z"))),
                encoding="utf-8",
            )
            inventory_path.chmod(0o600)
            return result

        with patch.object(
            MODULE, "read_inventory", side_effect=read_inventory
        ), patch.object(
            MODULE,
            "read_inventory_planning_state",
            side_effect=[
                make_state()[:3],
                make_state()[:3],
                make_state()[:3],
                make_state({"vmenet0", "vlan2"})[:3],
            ],
        ), patch.object(
            MODULE, "get_interface_indices", return_value=VALID_INDICES
        ), patch.object(
            MODULE,
            "run_ifconfig_addm",
            return_value=subprocess.CompletedProcess(
                args=[], returncode=0, stdout="", stderr=""
            ),
        ) as run_addm:
            result = MODULE.apply_networks(
                [CONFIG], [], self.lock_path, self.state_directory, self.root,
                self.owner_uid, self.owner_gid,
                planning_state_reader=planning_reader,
                configuration_revalidator=self.configuration_revalidator,
            )[CONFIG.name]

        self.assertEqual(read_count, 4)
        self.assertEqual(result.status, "APPLIED")
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNone(self.read_guard())
        run_addm.assert_called_once_with("bridge100", "vlan2")

    def test_startup_policy_error_inhibits_but_wrong_cli_path_does_not(self):
        self.initialize()
        self.write_policy(raw="{bad json")
        output = io.StringIO()
        errors = io.StringIO()
        arguments = [
            "--config", str(self.config_path),
            "--inventory-policy", str(self.policy_path),
            "--apply",
        ]
        with patch.object(MODULE.os, "geteuid", return_value=self.owner_uid), \
                contextlib.redirect_stdout(output), \
                contextlib.redirect_stderr(errors):
            result = MODULE.main(arguments)
        self.assertEqual(result, 3)
        self.assertIn("persistent inhibition recorded", errors.getvalue())
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNone(self.read_guard())

        MODULE.clear_executor_inhibition(
            "test setup recovery",
            self.state_directory,
            self.root,
            self.owner_uid,
            self.owner_gid,
        )
        self.write_policy({
            "schema_version": 1,
            "collector_uid": self.owner_uid,
            "inventory_path": str(self.inventory_path),
            "maximum_age_seconds": 60,
        })
        errors = io.StringIO()
        with patch.object(MODULE.os, "geteuid", return_value=self.owner_uid), \
                contextlib.redirect_stderr(errors):
            result = MODULE.main(arguments)
        self.assertEqual(result, 3)
        self.assertIn("persistent inhibition recorded", errors.getvalue())
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNone(self.read_guard())

        MODULE.clear_executor_inhibition(
            "test setup recovery",
            self.state_directory,
            self.root,
            self.owner_uid,
            self.owner_gid,
        )
        errors = io.StringIO()
        arguments[3] = str(self.root / "wrong-policy.json")
        with patch.object(MODULE.os, "geteuid", return_value=self.owner_uid), \
                contextlib.redirect_stderr(errors):
            result = MODULE.main(arguments)
        self.assertEqual(result, 4)
        self.assertIn("Executor state was not changed", errors.getvalue())
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNone(self.read_guard())

    def test_startup_canonical_config_errors_inhibit_and_recovery_stays_blocked(self):
        self.initialize()
        for kind in ("missing", "mode", "invalid-json"):
            with self.subTest(kind=kind):
                if self.read_state().status == "INHIBITED":
                    MODULE.clear_executor_inhibition(
                        "reset between startup config cases",
                        self.state_directory,
                        self.root,
                        self.owner_uid,
                        self.owner_gid,
                    )
                self.write_config()
                if kind == "missing":
                    self.config_path.unlink()
                elif kind == "mode":
                    self.config_path.chmod(0o644)
                else:
                    self.write_config(raw="{bad json")

                def validate_root_file(path, description, **_kwargs):
                    if Path(path) != self.config_path:
                        return
                    if not self.config_path.is_file():
                        raise ValueError("configuration is missing")
                    if self.config_path.stat().st_mode & 0o777 != 0o600:
                        raise PermissionError("configuration mode must be 0600")

                errors = io.StringIO()
                with patch.object(
                    MODULE, "validate_root_controlled_file",
                    side_effect=validate_root_file,
                ), patch.object(
                    MODULE.os, "geteuid", return_value=self.owner_uid
                ), patch.object(
                    MODULE, "run_ifconfig_addm"
                ) as run_addm, contextlib.redirect_stderr(errors):
                    result = MODULE.main([
                        "--inventory-policy", str(self.policy_path),
                        "--config", str(self.config_path),
                        "--apply",
                    ])
                self.assertEqual(result, 3)
                self.assertIn("BLOCK:", errors.getvalue())
                self.assertEqual(self.read_state().status, "INHIBITED")
                self.assertIsNone(self.read_guard())
                run_addm.assert_not_called()

                self.write_config()
                with patch.object(
                    MODULE.os, "geteuid", return_value=self.owner_uid
                ), patch.object(
                    MODULE, "run_ifconfig_addm"
                ) as run_addm, contextlib.redirect_stderr(io.StringIO()):
                    retry = MODULE.main([
                        "--inventory-policy", str(self.policy_path),
                        "--config", str(self.config_path),
                        "--apply",
                    ])
                self.assertEqual(retry, 1)
                self.assertEqual(self.read_state().status, "INHIBITED")
                run_addm.assert_not_called()

    def test_invalid_config_dry_run_is_blocked_without_state_change(self):
        self.initialize()
        self.write_config(raw="{bad json")
        errors = io.StringIO()
        with patch.object(
            MODULE.os, "geteuid", return_value=self.owner_uid
        ), contextlib.redirect_stderr(errors):
            result = MODULE.main([
                "--inventory-policy", str(self.policy_path),
                "--config", str(self.config_path),
                "--dry-run",
            ])

        self.assertEqual(result, 3)
        self.assertIn("configuration is invalid", errors.getvalue())
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNone(self.read_guard())

    def test_invalid_custom_apply_config_is_cli_error_without_inhibition(self):
        self.initialize()
        custom_path = self.root / "manual-networks.json"
        custom_path.write_text("{bad json", encoding="utf-8")
        errors = io.StringIO()
        with patch.object(
            MODULE.os, "geteuid", return_value=self.owner_uid
        ), contextlib.redirect_stderr(errors):
            result = MODULE.main([
                "--inventory-policy", str(self.policy_path),
                "--config", str(custom_path),
                "--apply",
            ])

        self.assertEqual(result, 4)
        self.assertIn("configuration is invalid", errors.getvalue())
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNone(self.read_guard())


if __name__ == "__main__":
    unittest.main()
