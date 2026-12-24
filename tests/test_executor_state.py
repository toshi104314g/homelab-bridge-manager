import contextlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "homelab-bridge-manager.py"
SPEC = importlib.util.spec_from_file_location("homelab_bridge_manager_state", SCRIPT_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


UUID_A = "12345678-1234-1234-1234-123456789ABC"
MAC_A = "aa:bb:cc:dd:ee:01"
CONFIG = MODULE.NetworkConfig("Mgmt-LAN1", UUID_A, "vlan2", "en7", 20)
NETWORKS = {UUID_A: {MAC_A}}
VALID_INDICES = {
    "bridge100": 100,
    "vlan2": 20,
    "en7": 7,
    "vmenet0": 50,
}


def make_state(bridge="bridge100", members=None, fdb_entries=None, interfaces=None):
    members = set(members if members is not None else {"vmenet0"})
    interfaces = set(
        interfaces
        if interfaces is not None
        else {"en7", "vlan2", bridge, *members}
    )
    if fdb_entries is None:
        fdb_entries = [MODULE.FdbEntry(MAC_A, 1, "vmenet0", 300)]
    snapshot = MODULE.InterfaceSnapshot(
        interfaces=interfaces,
        bridge_members={bridge: members},
        fdb_entries={bridge: fdb_entries},
        vlans={"vlan2": MODULE.VlanInfo(20, "en7")},
    )
    return NETWORKS, snapshot, MODULE.resolve_discovery(NETWORKS, snapshot)


class ExecutorPersistentStateTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.parent_directory = Path(self.temporary_directory.name)
        self.state_directory = self.parent_directory / "state"
        self.state_file = self.state_directory / MODULE.EXECUTOR_STATE_PATH.name
        self.guard_file = self.state_directory / MODULE.TRANSACTION_GUARD_PATH.name
        self.lock_path = self.parent_directory / "manager.lock"
        self.owner_uid = os.geteuid()
        self.owner_gid = os.getegid()

    def initialize(self):
        MODULE.initialize_executor_state(
            self.state_directory,
            self.parent_directory,
            self.owner_uid,
            self.owner_gid,
        )

    def read_state(self):
        return MODULE.read_executor_state(
            self.state_directory,
            self.parent_directory,
            self.owner_uid,
            self.owner_gid,
        )

    def read_guard(self):
        return MODULE.read_transaction_guard(
            self.state_directory,
            self.parent_directory,
            self.owner_uid,
            self.owner_gid,
        )

    def create_guard(self, reason="test transaction"):
        MODULE._persist_transaction_guard(
            MODULE._make_transaction_guard(reason),
            self.state_directory,
            self.parent_directory,
            self.owner_uid,
            self.owner_gid,
        )

    def apply_with(self, states, command_result=None, command_error=None):
        state_reads = [(*state, VALID_INDICES) for state in states]
        command_result = command_result or subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""
        )
        with patch.object(
            MODULE, "read_consistent_planning_state", side_effect=state_reads
        ), patch.object(
            MODULE,
            "run_ifconfig_addm",
            side_effect=command_error,
            return_value=command_result,
        ) as run_addm:
            results = MODULE.apply_networks(
                [CONFIG],
                [self.parent_directory],
                self.lock_path,
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
            )
        return results[CONFIG.name], run_addm

    def apply_with_inventory(
        self,
        inventory_reads,
        states,
        command_result=None,
        policy_networks=None,
    ):
        policy_networks = NETWORKS if policy_networks is None else policy_networks
        policy = MODULE.InventoryPolicy(
            self.owner_uid,
            MODULE.INVENTORY_PATH,
            60,
            schema_version=2,
            allowed_networks=policy_networks,
        )
        planning_reader = MODULE.make_inventory_planning_state_reader(
            policy, [CONFIG]
        )
        planning_state_reads = list(states)
        command_result = command_result or subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""
        )
        with patch.object(
            MODULE, "read_inventory", side_effect=inventory_reads
        ) as read_inventory, patch.object(
            MODULE,
            "read_inventory_planning_state",
            side_effect=planning_state_reads,
        ), patch.object(
            MODULE,
            "get_interface_indices",
            side_effect=[VALID_INDICES]
            * (len(inventory_reads) + len(planning_state_reads)),
        ), patch.object(
            MODULE,
            "run_ifconfig_addm",
            return_value=command_result,
        ) as run_addm:
            results = MODULE.apply_networks(
                [CONFIG],
                [],
                self.lock_path,
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
                planning_state_reader=planning_reader,
            )
        return results[CONFIG.name], run_addm, read_inventory

    def apply_main_with_test_paths(self, arguments):
        with patch.object(MODULE, "DEFAULT_APPLY_LOCK", self.lock_path), patch.object(
            MODULE, "EXECUTOR_STATE_DIRECTORY", self.state_directory
        ), patch.object(
            MODULE, "HOMELAB_MANAGER_DIRECTORY", self.parent_directory
        ), patch.object(
            MODULE, "ROOT_UID", self.owner_uid
        ), patch.object(
            MODULE, "ROOT_GID", self.owner_gid
        ), patch.object(
            MODULE.os, "geteuid", return_value=self.owner_uid
        ), patch.object(
            MODULE, "validate_root_controlled_file"
        ):
            return MODULE.main(arguments)

    def test_uninitialized_apply_is_refused_before_discovery(self):
        with patch.object(
            MODULE, "read_consistent_planning_state"
        ) as read_planning_state, patch.object(
            MODULE, "run_ifconfig_addm"
        ) as run_addm:
            results = MODULE.apply_networks(
                [CONFIG],
                [],
                self.lock_path,
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
            )

        self.assertEqual(results[CONFIG.name].status, "ABORTED")
        self.assertIn("run --state-init", results[CONFIG.name].reason)
        read_planning_state.assert_not_called()
        run_addm.assert_not_called()

    def test_init_creates_root_restricted_ready_state_and_cannot_overwrite(self):
        self.initialize()

        self.assertEqual(self.read_state().status, "READY")
        self.assertEqual(self.state_directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.state_file.stat().st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(MODULE.ExecutorStateError, "already exists"):
            self.initialize()

    def test_ready_state_with_transaction_guard_refuses_apply_before_discovery(self):
        self.initialize()
        self.create_guard("previous transaction requires review")

        with patch.object(
            MODULE, "read_consistent_planning_state"
        ) as read_planning_state, patch.object(
            MODULE, "run_ifconfig_addm"
        ) as run_addm:
            results = MODULE.apply_networks(
                [CONFIG],
                [],
                self.lock_path,
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
            )

        self.assertEqual(results[CONFIG.name].status, "ABORTED")
        self.assertIn("transaction guard is present", results[CONFIG.name].reason)
        read_planning_state.assert_not_called()
        run_addm.assert_not_called()

    def test_malformed_transaction_guard_fails_closed(self):
        self.initialize()
        self.guard_file.write_text("{bad json", encoding="utf-8")
        self.guard_file.chmod(0o600)
        with patch.object(
            MODULE, "read_consistent_planning_state"
        ) as read_planning_state, patch.object(
            MODULE, "run_ifconfig_addm"
        ) as run_addm:
            results = MODULE.apply_networks(
                [CONFIG],
                [],
                self.lock_path,
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
            )

        self.assertEqual(results[CONFIG.name].status, "ABORTED")
        read_planning_state.assert_not_called()
        run_addm.assert_not_called()
        output = io.StringIO()
        errors = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            status_result = self.apply_main_with_test_paths(["--state-status"])
        self.assertEqual(status_result, 3)
        self.assertIn("TRANSACTION GUARD: INVALID", errors.getvalue())

    def test_transaction_guard_reader_validates_owner_mode_and_symlinks(self):
        self.initialize()
        self.create_guard()
        with self.assertRaisesRegex(MODULE.ExecutorStateError, "owned by UID"):
            MODULE.read_transaction_guard(
                self.state_directory,
                self.parent_directory,
                self.owner_uid + 1,
                self.owner_gid,
            )

        self.guard_file.chmod(0o640)
        with self.assertRaisesRegex(MODULE.ExecutorStateError, "mode must be 0600"):
            self.read_guard()
        self.guard_file.unlink()
        target = self.parent_directory / "outside-guard.json"
        target.write_text("{}", encoding="utf-8")
        self.guard_file.symlink_to(target)
        with self.assertRaises(MODULE.ExecutorStateError):
            self.read_guard()

    def test_state_init_cannot_bypass_existing_transaction_guard(self):
        directory_descriptor = MODULE._open_executor_state_directory(
            self.state_directory,
            self.parent_directory,
            True,
            self.owner_uid,
            self.owner_gid,
        )
        os.close(directory_descriptor)
        self.create_guard()

        with self.assertRaisesRegex(
            MODULE.ExecutorStateError, "cannot bypass"
        ):
            self.initialize()
        self.assertFalse(self.state_file.exists())
        self.assertIsNotNone(self.read_guard())

    def test_ready_apply_persists_in_progress_before_ifconfig_then_ready(self):
        self.initialize()
        states = [
            make_state(),
            make_state(),
            make_state(),
            make_state(members={"vmenet0", "vlan2"}),
        ]
        state_reads = [(*state, VALID_INDICES) for state in states]

        def verify_in_progress(bridge, interface):
            self.assertEqual(self.read_state().status, "IN_PROGRESS")
            self.assertIsNotNone(self.read_guard())
            guard_metadata = self.guard_file.stat()
            self.assertEqual(guard_metadata.st_uid, self.owner_uid)
            self.assertEqual(guard_metadata.st_gid, self.owner_gid)
            self.assertEqual(guard_metadata.st_mode & 0o777, 0o600)
            return subprocess.CompletedProcess(
                args=[], returncode=0, stdout="", stderr=""
            )

        with patch.object(
            MODULE, "read_consistent_planning_state", side_effect=state_reads
        ), patch.object(
            MODULE, "run_ifconfig_addm", side_effect=verify_in_progress
        ) as run_addm:
            results = MODULE.apply_networks(
                [CONFIG],
                [self.parent_directory],
                self.lock_path,
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
            )

        self.assertEqual(results[CONFIG.name].status, "APPLIED")
        run_addm.assert_called_once_with("bridge100", "vlan2")
        final_state = self.read_state()
        self.assertEqual(final_state.status, "READY")
        self.assertIn("verified", final_state.reason)
        self.assertIsNone(self.read_guard())

    def test_final_revalidation_observes_durable_guard_and_in_progress(self):
        self.initialize()
        states = [
            make_state(),
            make_state(),
            make_state(),
            make_state(members={"vmenet0", "vlan2"}),
        ]
        state_reads = [(*state, VALID_INDICES) for state in states]
        read_count = 0

        def verify_final_read(vm_directories, configs):
            nonlocal read_count
            read_count += 1
            if read_count == 3:
                self.assertEqual(self.read_state().status, "IN_PROGRESS")
                self.assertIsNotNone(self.read_guard())
            return state_reads[read_count - 1]

        with patch.object(
            MODULE,
            "read_consistent_planning_state",
            side_effect=verify_final_read,
        ), patch.object(
            MODULE,
            "run_ifconfig_addm",
            return_value=subprocess.CompletedProcess(
                args=[], returncode=0, stdout="", stderr=""
            ),
        ) as run_addm:
            results = MODULE.apply_networks(
                [CONFIG],
                [self.parent_directory],
                self.lock_path,
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
            )

        self.assertEqual(read_count, 4)
        self.assertEqual(results[CONFIG.name].status, "APPLIED")
        run_addm.assert_called_once_with("bridge100", "vlan2")
        self.assertIsNone(self.read_guard())

    def test_final_revalidation_change_prevents_ifconfig(self):
        self.initialize()
        result, run_addm = self.apply_with(
            [
                make_state(),
                make_state(),
                make_state(fdb_entries=[]),
            ]
        )

        self.assertEqual(result.status, "ABORTED")
        self.assertIn("after persistent pre-Apply state", result.reason)
        run_addm.assert_not_called()
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNone(self.read_guard())

    def test_inventory_v2_apply_rechecks_identity_at_each_stage(self):
        self.initialize()
        result, run_addm, read_inventory = self.apply_with_inventory(
            [NETWORKS, NETWORKS, NETWORKS, NETWORKS],
            [
                make_state(),
                make_state(),
                make_state(),
                make_state(members={"vmenet0", "vlan2"}),
            ],
        )

        self.assertEqual(result.status, "APPLIED")
        self.assertEqual(read_inventory.call_count, 4)
        run_addm.assert_called_once_with("bridge100", "vlan2")
        self.assertIsNone(self.read_guard())

    def test_inventory_wait_before_discovery_does_not_change_executor_state(self):
        self.initialize()
        state_before = self.state_file.read_bytes()
        result, run_addm, read_inventory = self.apply_with_inventory(
            [MODULE.InventoryWait("inventory is stale")],
            [],
        )

        self.assertEqual(result.status, "SKIPPED")
        self.assertEqual(result.plan_action, "WAIT")
        self.assertEqual(self.state_file.read_bytes(), state_before)
        self.assertIsNone(self.read_guard())
        self.assertEqual(read_inventory.call_count, 1)
        run_addm.assert_not_called()

    def test_inventory_apply_cannot_bypass_ready_state_transaction_guard(self):
        self.initialize()
        self.create_guard("previous Inventory transaction")
        policy = MODULE.InventoryPolicy(
            self.owner_uid,
            MODULE.INVENTORY_PATH,
            60,
            schema_version=2,
            allowed_networks=NETWORKS,
        )
        planning_reader = MODULE.make_inventory_planning_state_reader(
            policy, [CONFIG]
        )
        with patch.object(MODULE, "read_inventory") as read_inventory, patch.object(
            MODULE, "run_ifconfig_addm"
        ) as run_addm:
            results = MODULE.apply_networks(
                [CONFIG],
                [],
                self.lock_path,
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
                planning_state_reader=planning_reader,
            )

        self.assertEqual(results[CONFIG.name].status, "ABORTED")
        self.assertIn("transaction guard is present", results[CONFIG.name].reason)
        read_inventory.assert_not_called()
        run_addm.assert_not_called()

    def test_inventory_allowlist_mismatch_during_prevalidation_inhibits(self):
        self.initialize()
        changed_inventory = {UUID_A: {"aa:bb:cc:dd:ee:02"}}
        result, run_addm, read_inventory = self.apply_with_inventory(
            [NETWORKS, changed_inventory],
            [make_state()],
        )

        self.assertEqual(result.status, "SKIPPED")
        self.assertEqual(result.plan_action, "BLOCK")
        self.assertIn("does not exactly match policy allowed_networks", result.reason)
        self.assertEqual(read_inventory.call_count, 2)
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNone(self.read_guard())
        run_addm.assert_not_called()

    def test_inventory_allowlist_mismatch_after_guard_inhibits_and_keeps_guard(self):
        self.initialize()
        changed_inventory = {UUID_A: {"aa:bb:cc:dd:ee:02"}}
        result, run_addm, read_inventory = self.apply_with_inventory(
            [NETWORKS, NETWORKS, changed_inventory],
            [make_state(), make_state()],
        )

        self.assertEqual(result.status, "SKIPPED")
        self.assertEqual(result.plan_action, "BLOCK")
        self.assertIn("does not exactly match policy allowed_networks", result.reason)
        self.assertEqual(read_inventory.call_count, 3)
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNotNone(self.read_guard())
        run_addm.assert_not_called()

    def test_inventory_wait_after_guard_is_nonmutating_wait(self):
        self.initialize()
        result, run_addm, read_inventory = self.apply_with_inventory(
            [
                NETWORKS,
                NETWORKS,
                MODULE.InventoryWait("inventory became stale"),
            ],
            [make_state(), make_state()],
        )

        self.assertEqual(result.status, "SKIPPED")
        self.assertEqual(result.plan_action, "WAIT")
        self.assertIn("after guard persistence", result.reason)
        self.assertEqual(read_inventory.call_count, 3)
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNone(self.read_guard())
        run_addm.assert_not_called()

    def test_inventory_failure_after_ifconfig_inhibits_and_preserves_guard(self):
        self.initialize()
        result, run_addm, read_inventory = self.apply_with_inventory(
            [
                NETWORKS,
                NETWORKS,
                NETWORKS,
                MODULE.InventoryWait("inventory collection incomplete"),
            ],
            [
                make_state(),
                make_state(),
                make_state(),
            ],
            command_result=subprocess.CompletedProcess(
                args=[], returncode=0, stdout="", stderr=""
            ),
        )

        self.assertEqual(result.status, "UNVERIFIED")
        self.assertIn("post-execution", result.reason)
        self.assertEqual(read_inventory.call_count, 4)
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNotNone(self.read_guard())
        run_addm.assert_called_once_with("bridge100", "vlan2")

    def test_inventory_allowlist_mismatch_after_ifconfig_is_unverified_and_inhibits(self):
        self.initialize()
        changed_inventory = {UUID_A: {"aa:bb:cc:dd:ee:02"}}
        result, run_addm, read_inventory = self.apply_with_inventory(
            [NETWORKS, NETWORKS, NETWORKS, changed_inventory],
            [
                make_state(),
                make_state(),
                make_state(),
            ],
            command_result=subprocess.CompletedProcess(
                args=[], returncode=0, stdout="", stderr=""
            ),
        )

        self.assertEqual(result.status, "UNVERIFIED")
        self.assertIn("post-execution", result.reason)
        self.assertEqual(read_inventory.call_count, 4)
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNotNone(self.read_guard())
        run_addm.assert_called_once_with("bridge100", "vlan2")

    def test_v2_allowlist_mismatch_blocks_and_persistently_inhibits(self):
        self.initialize()
        result, run_addm, read_inventory = self.apply_with_inventory(
            [{UUID_A: {"aa:bb:cc:dd:ee:02"}}],
            [],
        )

        self.assertEqual(result.status, "SKIPPED")
        self.assertEqual(result.plan_action, "BLOCK")
        self.assertEqual(read_inventory.call_count, 1)
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIsNone(self.read_guard())
        run_addm.assert_not_called()

    def test_wait_and_noop_leave_state_file_unchanged(self):
        for plan_state in (
            make_state(fdb_entries=[]),
            make_state(members={"vmenet0", "vlan2"}),
        ):
            with self.subTest(plan=plan_state[1].bridge_members):
                self.initialize()
                before = self.state_file.read_bytes()
                result, run_addm = self.apply_with([plan_state])
                self.assertEqual(result.status, "SKIPPED")
                self.assertEqual(self.state_file.read_bytes(), before)
                run_addm.assert_not_called()
                self.state_file.unlink()
                self.state_directory.rmdir()

    def test_prechange_abort_leaves_ready_state_unchanged(self):
        self.initialize()
        before = self.state_file.read_bytes()
        moved = make_state(
            bridge="bridge101",
            members={"vmenet1"},
            fdb_entries=[MODULE.FdbEntry(MAC_A, 1, "vmenet1", 300)],
            interfaces={"en7", "vlan2", "bridge101", "vmenet1"},
        )
        states = [make_state(), moved]
        state_reads = [(*state, VALID_INDICES) for state in states]
        with patch.object(
            MODULE, "read_consistent_planning_state", side_effect=state_reads
        ), patch.object(MODULE, "run_ifconfig_addm") as run_addm:
            results = MODULE.apply_networks(
                [CONFIG],
                [self.parent_directory],
                self.lock_path,
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
            )

        self.assertEqual(results[CONFIG.name].status, "ABORTED")
        self.assertEqual(self.state_file.read_bytes(), before)
        self.assertEqual(self.read_state().status, "READY")
        run_addm.assert_not_called()

    def test_apply_block_persists_inhibition_without_running_ifconfig(self):
        self.initialize()
        result, run_addm = self.apply_with(
            [make_state(members={"vmenet0", "feth1"})]
        )

        self.assertEqual(result.status, "SKIPPED")
        self.assertEqual(result.plan_action, "BLOCK")
        self.assertEqual(self.read_state().status, "INHIBITED")
        run_addm.assert_not_called()

    def test_block_during_revalidation_persists_inhibition(self):
        self.initialize()
        result, run_addm = self.apply_with(
            [
                make_state(),
                make_state(members={"vmenet0", "feth1"}),
            ]
        )

        self.assertEqual(result.status, "SKIPPED")
        self.assertEqual(result.plan_action, "BLOCK")
        self.assertIn("pre-Apply revalidation", result.reason)
        self.assertEqual(self.read_state().status, "INHIBITED")
        run_addm.assert_not_called()

    def test_in_progress_after_restart_blocks_another_apply(self):
        self.initialize()
        MODULE._persist_executor_state(
            MODULE._make_executor_state("IN_PROGRESS", "simulated interrupted apply"),
            self.state_directory,
            self.parent_directory,
            self.owner_uid,
            self.owner_gid,
            expected_current_status="READY",
        )
        with patch.object(
            MODULE, "read_consistent_planning_state"
        ) as read_planning_state, patch.object(
            MODULE, "run_ifconfig_addm"
        ) as run_addm:
            results = MODULE.apply_networks(
                [CONFIG],
                [],
                self.lock_path,
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
            )

        self.assertEqual(results[CONFIG.name].status, "ABORTED")
        self.assertIn("IN_PROGRESS", results[CONFIG.name].reason)
        self.assertEqual(self.read_state().status, "IN_PROGRESS")
        read_planning_state.assert_not_called()
        run_addm.assert_not_called()

    def test_fsync_failure_before_addm_keeps_apply_refused(self):
        self.initialize()
        states = [make_state(), make_state()]
        state_reads = [(*state, VALID_INDICES) for state in states]
        with patch.object(
            MODULE, "read_consistent_planning_state", side_effect=state_reads
        ), patch.object(
            MODULE.os, "fsync", side_effect=OSError("simulated fsync failure")
        ), patch.object(MODULE, "run_ifconfig_addm") as run_addm:
            results = MODULE.apply_networks(
                [CONFIG],
                [self.parent_directory],
                self.lock_path,
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
            )

        self.assertEqual(results[CONFIG.name].status, "ABORTED")
        self.assertIn("transaction guard", results[CONFIG.name].reason)
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNone(self.read_guard())
        run_addm.assert_not_called()

    def test_guard_directory_fsync_failure_still_prevents_addm(self):
        self.initialize()
        states = [make_state(), make_state()]
        state_reads = [(*state, VALID_INDICES) for state in states]
        real_fsync = os.fsync
        fsync_calls = []

        def fail_directory_sync(descriptor):
            fsync_calls.append(descriptor)
            if len(fsync_calls) == 2:
                raise OSError("simulated directory fsync failure")
            return real_fsync(descriptor)

        with patch.object(
            MODULE, "read_consistent_planning_state", side_effect=state_reads
        ), patch.object(
            MODULE.os, "fsync", side_effect=fail_directory_sync
        ), patch.object(MODULE, "run_ifconfig_addm") as run_addm:
            results = MODULE.apply_networks(
                [CONFIG],
                [self.parent_directory],
                self.lock_path,
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
            )

        self.assertEqual(results[CONFIG.name].status, "ABORTED")
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNotNone(self.read_guard())
        run_addm.assert_not_called()

    def test_in_progress_persistence_failure_leaves_guard_and_prevents_addm(self):
        self.initialize()
        state_reads = [(*make_state(), VALID_INDICES) for _ in range(2)]
        real_fsync = os.fsync
        directory_syncs = 0

        def fail_in_progress_directory_sync(descriptor):
            nonlocal directory_syncs
            if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                directory_syncs += 1
                if directory_syncs == 2:
                    raise OSError("simulated IN_PROGRESS directory fsync failure")
            return real_fsync(descriptor)

        with patch.object(
            MODULE, "read_consistent_planning_state", side_effect=state_reads
        ), patch.object(
            MODULE.os, "fsync", side_effect=fail_in_progress_directory_sync
        ), patch.object(MODULE, "run_ifconfig_addm") as run_addm:
            results = MODULE.apply_networks(
                [CONFIG],
                [self.parent_directory],
                self.lock_path,
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
            )

        self.assertEqual(results[CONFIG.name].status, "ABORTED")
        self.assertIn("IN_PROGRESS", results[CONFIG.name].reason)
        self.assertEqual(self.read_state().status, "IN_PROGRESS")
        self.assertIsNotNone(self.read_guard())
        run_addm.assert_not_called()

    def test_timeout_inhibits_and_next_invocation_is_refused(self):
        self.initialize()
        result, run_addm = self.apply_with(
            [make_state(), make_state(), make_state()],
            command_error=subprocess.TimeoutExpired("ifconfig", 5),
        )

        self.assertEqual(result.status, "UNVERIFIED")
        self.assertEqual(self.read_state().status, "INHIBITED")
        run_addm.assert_called_once()

        with patch.object(
            MODULE, "read_consistent_planning_state"
        ) as read_planning_state, patch.object(
            MODULE, "run_ifconfig_addm"
        ) as next_run_addm:
            next_results = MODULE.apply_networks(
                [CONFIG],
                [],
                self.lock_path,
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
            )
        self.assertEqual(next_results[CONFIG.name].status, "ABORTED")
        read_planning_state.assert_not_called()
        next_run_addm.assert_not_called()

    def test_failed_ifconfig_command_inhibits(self):
        self.initialize()
        failed = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="simulated ifconfig failure"
        )
        result, run_addm = self.apply_with(
            [make_state(), make_state(), make_state()], command_result=failed
        )

        self.assertEqual(result.status, "FAILED")
        self.assertIn("simulated ifconfig failure", result.reason)
        self.assertEqual(self.read_state().status, "INHIBITED")
        run_addm.assert_called_once()

    def test_post_execution_verification_failure_inhibits(self):
        self.initialize()
        result, run_addm = self.apply_with(
            [make_state(), make_state(), make_state(), make_state()]
        )

        self.assertEqual(result.status, "UNVERIFIED")
        self.assertEqual(self.read_state().status, "INHIBITED")
        run_addm.assert_called_once()

    def test_failed_ready_transition_falls_back_to_inhibited(self):
        self.initialize()
        states = [
            make_state(),
            make_state(),
            make_state(),
            make_state(members={"vmenet0", "vlan2"}),
        ]
        state_reads = [(*state, VALID_INDICES) for state in states]
        persist_state = MODULE._persist_executor_state

        def fail_ready_transition(state, *args, **kwargs):
            if (
                state.status == "READY"
                and state.reason == "all attempted network changes were verified"
            ):
                raise MODULE.ExecutorStateError("simulated READY persistence failure")
            return persist_state(state, *args, **kwargs)

        with patch.object(
            MODULE, "read_consistent_planning_state", side_effect=state_reads
        ), patch.object(
            MODULE, "_persist_executor_state", side_effect=fail_ready_transition
        ), patch.object(
            MODULE,
            "run_ifconfig_addm",
            return_value=subprocess.CompletedProcess(
                args=[], returncode=0, stdout="", stderr=""
            ),
        ) as run_addm:
            results = MODULE.apply_networks(
                [CONFIG],
                [self.parent_directory],
                self.lock_path,
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
            )

        self.assertEqual(results[CONFIG.name].status, "UNVERIFIED")
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertIn("READY persistence failure", results[CONFIG.name].reason)
        run_addm.assert_called_once()

    def test_ready_and_inhibited_persistence_failures_keep_guard_fail_closed(self):
        self.initialize()
        states = [
            make_state(),
            make_state(),
            make_state(),
            make_state(members={"vmenet0", "vlan2"}),
        ]
        state_reads = [(*state, VALID_INDICES) for state in states]
        real_fsync = os.fsync
        file_syncs = 0
        directory_syncs = 0

        def fail_finalization_and_fallback_syncs(descriptor):
            nonlocal file_syncs, directory_syncs
            if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                directory_syncs += 1
                if directory_syncs == 3:
                    raise OSError("simulated READY directory fsync failure")
            else:
                file_syncs += 1
                if file_syncs == 4:
                    raise OSError("simulated INHIBITED file fsync failure")
            return real_fsync(descriptor)

        with patch.object(
            MODULE, "read_consistent_planning_state", side_effect=state_reads
        ), patch.object(
            MODULE.os, "fsync", side_effect=fail_finalization_and_fallback_syncs
        ), patch.object(
            MODULE,
            "run_ifconfig_addm",
            return_value=subprocess.CompletedProcess(
                args=[], returncode=0, stdout="", stderr=""
            ),
        ) as run_addm:
            results = MODULE.apply_networks(
                [CONFIG],
                [self.parent_directory],
                self.lock_path,
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
            )

        result = results[CONFIG.name]
        self.assertEqual(result.status, "UNVERIFIED")
        self.assertIn("fallback inhibition", result.reason)
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNotNone(self.read_guard())
        run_addm.assert_called_once()

        with patch.object(
            MODULE, "read_consistent_planning_state"
        ) as read_planning_state, patch.object(
            MODULE, "run_ifconfig_addm"
        ) as next_run_addm:
            next_results = MODULE.apply_networks(
                [CONFIG],
                [],
                self.lock_path,
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
            )
        self.assertEqual(next_results[CONFIG.name].status, "ABORTED")
        read_planning_state.assert_not_called()
        next_run_addm.assert_not_called()

    def test_guard_cleanup_failure_is_reported_separately_and_blocks_next_apply(self):
        self.initialize()
        states = [
            make_state(),
            make_state(),
            make_state(),
            make_state(members={"vmenet0", "vlan2"}),
        ]
        with patch.object(
            MODULE,
            "_remove_transaction_guard",
            side_effect=MODULE.ExecutorStateError("simulated guard fsync failure"),
        ):
            result, run_addm = self.apply_with(states)

        self.assertEqual(result.status, "APPLIED")
        self.assertIn("guard cleanup failed", result.state_error)
        self.assertEqual(MODULE.apply_exit_code({CONFIG.name: result}), 1)
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNotNone(self.read_guard())
        run_addm.assert_called_once()

    def test_state_file_missing_corrupt_symlink_or_bad_mode_blocks_apply(self):
        for kind in ("missing", "corrupt", "symlink", "mode"):
            with self.subTest(kind=kind):
                self.initialize()
                if kind == "missing":
                    self.state_file.unlink()
                elif kind == "corrupt":
                    self.state_file.write_text("{bad json", encoding="utf-8")
                elif kind == "symlink":
                    self.state_file.unlink()
                    target = self.parent_directory / "outside-state.json"
                    target.write_text("{}", encoding="utf-8")
                    self.state_file.symlink_to(target)
                else:
                    self.state_file.chmod(0o640)

                with patch.object(
                    MODULE, "read_consistent_planning_state"
                ) as read_planning_state, patch.object(
                    MODULE, "run_ifconfig_addm"
                ) as run_addm:
                    results = MODULE.apply_networks(
                        [CONFIG],
                        [],
                        self.lock_path,
                        self.state_directory,
                        self.parent_directory,
                        self.owner_uid,
                        self.owner_gid,
                    )
                self.assertEqual(results[CONFIG.name].status, "ABORTED")
                read_planning_state.assert_not_called()
                run_addm.assert_not_called()
                if kind == "symlink":
                    self.state_file.unlink()
                    target.unlink()
                else:
                    self.state_file.unlink(missing_ok=True)
                self.state_directory.rmdir()

    def test_state_reader_rejects_bad_owner_schema_duplicate_keys_and_directory(self):
        self.initialize()
        with self.assertRaisesRegex(MODULE.ExecutorStateError, "owned by UID"):
            MODULE.read_executor_state(
                self.state_directory,
                self.parent_directory,
                self.owner_uid + 1,
                self.owner_gid,
            )

        self.state_file.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "status": "READY",
                    "updated_at": "2026-01-01T00:00:00Z",
                    "reason": "test",
                }
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(MODULE.ExecutorStateError, "schema_version"):
            self.read_state()

        self.state_file.write_text(
            '{"schema_version":1,"schema_version":1,'
            '"status":"READY","updated_at":"2026-01-01T00:00:00Z",'
            '"reason":"test"}',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(MODULE.ExecutorStateError, "duplicate JSON key"):
            self.read_state()

        self.state_file.unlink()
        real_directory = self.parent_directory / "real-state"
        self.state_directory.rename(real_directory)
        self.state_directory.symlink_to(real_directory, target_is_directory=True)
        with self.assertRaises(MODULE.ExecutorStateError):
            self.read_state()
        self.state_directory.unlink()
        real_directory.rmdir()

    def test_clear_requires_reason_and_records_manual_recovery(self):
        self.initialize()
        with self.assertRaisesRegex(MODULE.ExecutorStateError, "not inhibited"):
            MODULE.clear_executor_inhibition(
                "should not clear a ready state",
                self.state_directory,
                self.parent_directory,
                self.owner_uid,
                self.owner_gid,
            )
        MODULE._persist_executor_state(
            MODULE._make_executor_state("INHIBITED", "simulated failure"),
            self.state_directory,
            self.parent_directory,
            self.owner_uid,
            self.owner_gid,
            expected_current_status="READY",
        )
        self.create_guard("simulated failure")
        with self.assertRaisesRegex(MODULE.ExecutorStateError, "reason"):
            MODULE.clear_executor_inhibition(
                "", self.state_directory, self.parent_directory,
                self.owner_uid, self.owner_gid
            )

        MODULE.clear_executor_inhibition(
            "verified bridge membership and VLAN state",
            self.state_directory,
            self.parent_directory,
            self.owner_uid,
            self.owner_gid,
        )
        state = self.read_state()
        self.assertEqual(state.status, "READY")
        self.assertIn("verified bridge membership", state.reason)
        self.assertIsNone(self.read_guard())

    def test_status_command_does_not_initialize_missing_state(self):
        output = io.StringIO()
        errors = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            result = self.apply_main_with_test_paths(["--state-status"])

        self.assertEqual(result, 3)
        self.assertIn("BLOCKED", errors.getvalue())
        self.assertFalse(self.state_directory.exists())

    def test_state_cli_initializes_reports_and_clears_with_reason(self):
        self.assertEqual(
            self.apply_main_with_test_paths(["--state-init"]), 0
        )
        status_output = io.StringIO()
        with contextlib.redirect_stdout(status_output):
            self.assertEqual(
                self.apply_main_with_test_paths(["--state-status"]), 0
            )
        self.assertIn("READY", status_output.getvalue())
        self.assertIn("TRANSACTION GUARD: ABSENT", status_output.getvalue())

        MODULE._persist_executor_state(
            MODULE._make_executor_state("INHIBITED", "test inhibition"),
            self.state_directory,
            self.parent_directory,
            self.owner_uid,
            self.owner_gid,
            expected_current_status="READY",
        )
        self.create_guard("awaiting administrator review")
        status_output = io.StringIO()
        with contextlib.redirect_stdout(status_output):
            self.assertEqual(
                self.apply_main_with_test_paths(["--state-status"]), 0
            )
        self.assertIn("TRANSACTION GUARD: PRESENT", status_output.getvalue())
        self.assertEqual(
            self.apply_main_with_test_paths(
                ["--clear-inhibit", "manual inspection completed"]
            ),
            0,
        )
        self.assertEqual(self.read_state().status, "READY")
        self.assertIn("manual inspection completed", self.read_state().reason)

    def test_state_cli_requires_root_and_rejects_planner_options(self):
        with patch.object(MODULE, "ROOT_UID", 0), patch.object(
            MODULE.os, "geteuid", return_value=self.owner_uid + 1
        ), contextlib.redirect_stderr(io.StringIO()) as errors:
            result = MODULE.main(["--state-status"])
        self.assertEqual(result, 4)
        self.assertIn("require root", errors.getvalue())

        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                self.apply_main_with_test_paths(
                    ["--state-status", "--config", "ignored.json"]
                )
        self.assertEqual(error.exception.code, 2)

    def test_dry_run_does_not_read_or_mutate_executor_state(self):
        self.initialize()
        before = self.state_file.read_bytes()
        networks, snapshot, discovery = make_state()
        output = io.StringIO()
        with patch.object(
            MODULE, "load_network_config", return_value=[CONFIG]
        ), patch.object(
            MODULE, "read_planning_state", return_value=(networks, snapshot, discovery)
        ), patch.object(MODULE, "run_ifconfig_addm") as run_addm, contextlib.redirect_stdout(
            output
        ):
            result = MODULE.main(
                ["--config", "ignored.json", "--dry-run"]
            )

        self.assertEqual(result, 0)
        self.assertIn("DRY-RUN Mgmt-LAN1: ADD", output.getvalue())
        self.assertEqual(self.state_file.read_bytes(), before)
        run_addm.assert_not_called()


if __name__ == "__main__":
    unittest.main()
