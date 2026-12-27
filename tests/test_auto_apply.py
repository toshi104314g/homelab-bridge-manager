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
SPEC = importlib.util.spec_from_file_location("homelab_bridge_manager_auto", SCRIPT_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


UUID_A = "12345678-1234-1234-1234-123456789ABC"
UUID_B = "87654321-4321-4321-4321-CBA987654321"
MAC_A = "aa:bb:cc:dd:ee:01"
MAC_B = "aa:bb:cc:dd:ee:02"
MAC_C = "aa:bb:cc:dd:ee:03"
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


def make_multi_planning_state(applied=False):
    networks = {UUID_A: {MAC_A, MAC_B}, UUID_B: {MAC_C}}
    indices = {
        "bridge100": 100, "bridge101": 101, "vlan2": 20, "vlan3": 30,
        "en7": 7, "vmenet0": 50, "vmenet1": 51,
    }
    snapshot = MODULE.InterfaceSnapshot(
        interfaces=set(indices),
        bridge_members={
            "bridge100": {"vmenet0", *({"vlan2"} if applied else set())},
            "bridge101": {"vmenet1"},
        },
        fdb_entries={
            "bridge100": [MODULE.FdbEntry(MAC_A, 1, "vmenet0", 300)],
            "bridge101": [MODULE.FdbEntry(MAC_C, 1, "vmenet1", 300)],
        },
        vlans={
            "vlan2": MODULE.VlanInfo(20, "en7"),
            "vlan3": MODULE.VlanInfo(30, "en7"),
        },
    )
    return networks, snapshot, MODULE.resolve_discovery(networks, snapshot), indices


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

    def multi_documents(self):
        policy = self.policy_document()
        policy["allowed_networks"].append({"uuid": UUID_B, "macs": [MAC_C]})
        config = self.config_document()
        config["networks"].append({
            "name": "Mgmt-LAN2",
            "host_net_uuid": UUID_B,
            "uplink": {"interface": "vlan3", "parent": "en7", "vlan_id": 30},
        })
        return policy, config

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
            MODULE, "read_inventory", return_value={UUID_A: {MAC_A, MAC_B}}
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

    def test_multi_auto_apply_reports_targets_and_defers_second_add(self):
        policy, config = self.multi_documents()
        self.write_policy(policy)
        self.write_config(config)
        self.enable()
        status = io.StringIO()
        with contextlib.redirect_stdout(status):
            self.assertEqual(MODULE.main(["--auto-status"]), 0)
        self.assertIn(f"Mgmt-LAN1 ({UUID_A})", status.getvalue())
        self.assertIn(f"Mgmt-LAN2 ({UUID_B})", status.getvalue())
        self.assertIn("EFFECTIVE: ENABLED", status.getvalue())

        before, after = make_multi_planning_state(), make_multi_planning_state(True)
        states = iter([before, before, before, before, after, after])

        def reader_factory(_policy, _configs, configuration_revalidator=None):
            return lambda _dirs, _current: next(states)

        output = io.StringIO()
        with patch.object(
            MODULE, "make_inventory_planning_state_reader", side_effect=reader_factory
        ), patch.object(
            MODULE, "read_inventory", return_value={UUID_A: {MAC_A, MAC_B}, UUID_B: {MAC_C}}
        ), patch.object(
            MODULE, "run_ifconfig_addm",
            return_value=subprocess.CompletedProcess([], 0, "", ""),
        ) as command, contextlib.redirect_stdout(output):
            code = MODULE.main(["--auto-apply"])

        self.assertEqual(code, 5)
        command.assert_called_once_with("bridge100", "vlan2")
        self.assertIn("Mgmt-LAN1: APPLIED [ADD]", output.getvalue())
        self.assertIn("Mgmt-LAN2: DEFERRED [ADD]", output.getvalue())
        self.assertEqual(self.read_state().status, "READY")
        self.assertIsNone(self.read_guard())

    def test_adding_authorized_policy_target_stales_config_authorization(self):
        policy, config = self.multi_documents()
        self.write_policy(policy)
        self.enable()
        self.write_config(config)

        code, _output, errors, command = self.run_auto_apply()
        self.assertEqual(code, 3)
        self.assertIn("authorized fingerprint", errors)
        command.assert_not_called()
        self.assertEqual(self.read_state().status, "INHIBITED")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(MODULE.main(["--clear-inhibit", "reviewed"]), 0)
        self.assertIsNone(MODULE.read_auto_apply_authorization())
        code, output, _errors, command = self.run_auto_apply()
        self.assertEqual(code, 0)
        self.assertIn("authorization absent", output)
        command.assert_not_called()

    def test_multi_enable_rejects_empty_mac_allowlist(self):
        policy, config = self.multi_documents()
        policy["allowed_networks"][1]["macs"] = []
        self.write_policy(policy)
        self.write_config(config)
        self.initialize()
        with self.assertRaisesRegex(MODULE.InventoryBlocked, "non-empty"):
            MODULE.enable_auto_apply("approved")
        self.assertIsNone(MODULE.read_auto_apply_authorization())
        self.assertIsNone(self.read_guard())

    def test_disabled_status_lists_all_targets(self):
        policy, config = self.multi_documents()
        self.write_policy(policy)
        self.write_config(config)
        self.initialize()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(MODULE.main(["--auto-status"]), 0)
        self.assertIn("AUTHORIZATION: DISABLED", output.getvalue())
        self.assertIn(UUID_A, output.getvalue())
        self.assertIn(UUID_B, output.getvalue())

    def test_status_shows_ineffective_authorization_if_targets_are_invalid(self):
        self.enable()
        self.write_config(raw="{invalid")
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            code = MODULE.main(["--auto-status"])
        self.assertEqual(code, 3)
        self.assertIn("AUTHORIZATION: PRESENT", output.getvalue())
        self.assertIn("EFFECTIVE: DISABLED", output.getvalue())
        self.assertIn("managed targets could not be validated", errors.getvalue())

    @contextlib.contextmanager
    def lock_fault(self, *, unlock=False, close=False, acquire=False):
        real_open = os.open
        real_close = os.close
        real_flock = MODULE.fcntl.flock
        lock_fds = set()
        closed = []

        def tracked_open(path, *args, **kwargs):
            fd = real_open(path, *args, **kwargs)
            if os.fspath(path) == str(self.lock_path):
                lock_fds.add(fd)
            return fd

        def fault_flock(fd, operation):
            if fd in lock_fds and operation == MODULE.fcntl.LOCK_UN and unlock:
                raise OSError("injected unlock failure")
            if fd in lock_fds and operation != MODULE.fcntl.LOCK_UN and acquire:
                raise OSError("injected acquire failure")
            return real_flock(fd, operation)

        def fault_close(fd):
            if fd in lock_fds:
                closed.append(fd)
                lock_fds.remove(fd)
                real_close(fd)
                if close:
                    raise OSError("injected lock close failure")
                return
            return real_close(fd)

        with patch.object(MODULE.os, "open", side_effect=tracked_open), patch.object(
            MODULE.os, "close", side_effect=fault_close
        ), patch.object(MODULE.fcntl, "flock", side_effect=fault_flock):
            yield closed

    def assert_committed_enable_lock_fault(self, *, unlock=False, close=False):
        self.initialize()
        output, errors = io.StringIO(), io.StringIO()
        with self.lock_fault(unlock=unlock, close=close) as closed, \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            code = MODULE.main(["--auto-enable", "approved"])
        self.assertEqual(code, 0)
        self.assertIn("AUTO-APPLY: ENABLED", output.getvalue())
        self.assertIn("authorization committed", errors.getvalue())
        self.assertIn("lock cleanup failed", errors.getvalue())
        if unlock:
            self.assertIn("injected unlock failure", errors.getvalue())
        if close:
            self.assertIn("injected lock close failure", errors.getvalue())
        self.assertEqual(len(closed), 1)
        self.assertTrue(self.authorization_file.exists())
        self.assertIsNone(self.read_guard())
        status = io.StringIO()
        with contextlib.redirect_stdout(status):
            self.assertEqual(MODULE.main(["--auto-status"]), 0)
        self.assertIn("EFFECTIVE: ENABLED", status.getvalue())
        code, output, _errors, addm = self.run_auto_apply()
        self.assertEqual(code, 0)
        self.assertIn("APPLIED [ADD]", output)
        addm.assert_called_once()

    def test_committed_enable_unlock_failure_warns_and_attempts_close(self):
        self.assert_committed_enable_lock_fault(unlock=True)

    def test_committed_enable_lock_close_failure_warns(self):
        self.assert_committed_enable_lock_fault(close=True)

    def test_committed_enable_reports_both_lock_cleanup_failures(self):
        self.assert_committed_enable_lock_fault(unlock=True, close=True)

    def test_precommit_persistence_and_lock_cleanup_failures_preserve_error(self):
        self.initialize()
        errors = io.StringIO()
        persist = MODULE._persist_auto_apply_authorization

        def fail_after_persist(authorization):
            persist(authorization)
            raise MODULE.ExecutorStateError("injected persistence failure")

        with self.lock_fault(unlock=True, close=True) as closed, patch.object(
            MODULE, "_persist_auto_apply_authorization",
            side_effect=fail_after_persist,
        ), contextlib.redirect_stderr(errors):
            code = MODULE.main(["--auto-enable", "approved"])
        self.assertEqual(code, 3)
        self.assertIn("injected persistence failure", errors.getvalue())
        self.assertIn("injected unlock failure", errors.getvalue())
        self.assertIn("injected lock close failure", errors.getvalue())
        self.assertEqual(len(closed), 1)
        self.assertIsNotNone(self.read_guard())
        self.assertTrue(self.authorization_file.exists())
        code, _output, _errors, addm = self.run_auto_apply()
        self.assertEqual(code, 1)
        addm.assert_not_called()

    def test_enable_lock_acquisition_failure_is_not_success(self):
        self.initialize()
        errors = io.StringIO()
        with self.lock_fault(acquire=True, close=True) as closed, \
                contextlib.redirect_stderr(errors):
            code = MODULE.main(["--auto-enable", "approved"])
        self.assertEqual(code, 3)
        self.assertIn("could not acquire apply lock", errors.getvalue())
        self.assertIn("injected lock close failure", errors.getvalue())
        self.assertEqual(len(closed), 1)
        self.assertFalse(self.authorization_file.exists())
        self.assertIsNone(self.read_guard())

    def test_manual_apply_lock_cleanup_failure_remains_aborted(self):
        self.initialize()
        with self.lock_fault(unlock=True) as closed, patch.object(
            MODULE, "run_ifconfig_addm"
        ) as addm:
            results = MODULE.apply_networks(
                [CONFIG], [], self.lock_path, self.state_directory, self.root,
                self.owner_uid, self.owner_gid,
                planning_state_reader=lambda *_args: make_planning_state(
                    {"vmenet0", "vlan2"}
                ),
            )
        self.assertEqual(results[CONFIG.name].status, "ABORTED")
        self.assertIn("lock cleanup failed", results[CONFIG.name].reason)
        self.assertEqual(len(closed), 1)
        addm.assert_not_called()

    def test_auto_apply_lock_cleanup_failure_remains_aborted(self):
        self.enable()
        with self.lock_fault(unlock=True) as closed:
            code, _output, errors, addm = self.run_auto_apply(
                states=[make_planning_state({"vmenet0", "vlan2"})]
            )
        self.assertEqual(code, 1)
        self.assertIn("lock cleanup failed", errors)
        self.assertEqual(len(closed), 1)
        addm.assert_not_called()

    def test_clear_inhibit_lock_cleanup_failure_remains_reported(self):
        self.enable()
        MODULE._persist_executor_state(
            MODULE._make_executor_state("INHIBITED", "fault"),
            self.state_directory, self.root, self.owner_uid, self.owner_gid,
            expected_current_status="READY",
        )
        errors = io.StringIO()
        with self.lock_fault(unlock=True) as closed, \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(errors):
            code = MODULE.main(["--clear-inhibit", "reviewed"])
        self.assertEqual(code, 3)
        self.assertIn("lock cleanup failed", errors.getvalue())
        self.assertEqual(len(closed), 1)
        self.assertFalse(self.authorization_file.exists())

    def test_auto_disable_lock_cleanup_failure_remains_reported(self):
        self.enable()
        errors = io.StringIO()
        with self.lock_fault(unlock=True) as closed, \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(errors):
            code = MODULE.main(["--auto-disable", "maintenance"])
        self.assertEqual(code, 3)
        self.assertIn("lock cleanup failed", errors.getvalue())
        self.assertEqual(len(closed), 1)
        self.assertFalse(self.authorization_file.exists())

    def test_auth_post_rename_fsync_failure_keeps_guard_and_blocks_apply(self):
        self.initialize()
        real_fsync = os.fsync

        def fail_auth_directory_sync(fd):
            if (
                stat.S_ISDIR(os.fstat(fd).st_mode)
                and self.authorization_file.exists()
            ):
                raise OSError("injected authorization fsync failure")
            return real_fsync(fd)

        with patch.object(MODULE.os, "fsync", side_effect=fail_auth_directory_sync):
            with self.assertRaises(MODULE.ExecutorStateError):
                MODULE.enable_auto_apply("approved")
        self.assertTrue(self.authorization_file.exists())
        self.assertIsNotNone(self.read_guard())
        code, _out, _err, addm = self.run_auto_apply()
        self.assertEqual(code, 1)
        addm.assert_not_called()

    def test_auth_interruption_after_write_keeps_guard_and_blocks_apply(self):
        self.initialize()
        persist = MODULE._persist_auto_apply_authorization

        def interrupt_after_write(authorization):
            persist(authorization)
            raise KeyboardInterrupt()

        with patch.object(
            MODULE, "_persist_auto_apply_authorization",
            side_effect=interrupt_after_write,
        ):
            with self.assertRaises(KeyboardInterrupt):
                MODULE.enable_auto_apply("approved")
        self.assertTrue(self.authorization_file.exists())
        self.assertIsNotNone(self.read_guard())
        code, _out, _err, addm = self.run_auto_apply()
        self.assertEqual(code, 1)
        addm.assert_not_called()

    def test_auth_write_and_cleanup_failure_cannot_remove_guard(self):
        self.initialize()
        real_write = os.write
        real_unlink = os.unlink

        def fail_auth_write(fd, data):
            if b'"enabled_at"' in data:
                raise OSError("injected authorization write failure")
            return real_write(fd, data)

        def fail_auth_cleanup(path, *args, **kwargs):
            if str(path).startswith(".auto-apply-authorization.json."):
                raise OSError("injected temporary-file cleanup failure")
            return real_unlink(path, *args, **kwargs)

        with patch.object(
            MODULE.os, "write", side_effect=fail_auth_write,
        ), patch.object(MODULE.os, "unlink", side_effect=fail_auth_cleanup):
            with self.assertRaises(MODULE.ExecutorStateError):
                MODULE.enable_auto_apply("approved")
        self.assertIsNotNone(self.read_guard())
        code, _out, _err, addm = self.run_auto_apply()
        self.assertEqual(code, 0)
        addm.assert_not_called()

    def test_guard_unlink_fsync_failure_is_reported_as_post_commit_warning(self):
        self.initialize()
        real_fsync = os.fsync

        def fail_after_guard_removal(fd):
            if (
                stat.S_ISDIR(os.fstat(fd).st_mode)
                and self.authorization_file.exists()
                and not self.guard_file.exists()
            ):
                raise OSError("injected guard removal fsync failure")
            return real_fsync(fd)

        errors = io.StringIO()
        with patch.object(MODULE.os, "fsync", side_effect=fail_after_guard_removal), \
                contextlib.redirect_stderr(errors):
            authorization = MODULE.enable_auto_apply("approved")
        self.assertEqual(authorization.reason, "approved")
        self.assertIn("ENABLED, but", errors.getvalue())
        self.assertIsNone(self.read_guard())

    def test_guard_unlink_failure_keeps_authorization_blocked(self):
        self.initialize()
        real_unlink = os.unlink

        def fail_guard_unlink(path, *args, **kwargs):
            if path == MODULE.TRANSACTION_GUARD_PATH.name:
                raise OSError("injected guard unlink failure")
            return real_unlink(path, *args, **kwargs)

        with patch.object(MODULE.os, "unlink", side_effect=fail_guard_unlink):
            with self.assertRaises(MODULE.ExecutorStateError):
                MODULE.enable_auto_apply("approved")
        self.assertTrue(self.authorization_file.exists())
        self.assertIsNotNone(self.read_guard())
        code, _out, _err, addm = self.run_auto_apply()
        self.assertEqual(code, 1)
        addm.assert_not_called()

    def test_existing_authorization_requires_explicit_disable_before_enable(self):
        self.enable()
        with self.assertRaisesRegex(MODULE.ExecutorStateError, "disable it first"):
            MODULE.enable_auto_apply("second approval")
        self.assertIsNone(self.read_guard())

    def test_clear_inhibit_invalidates_old_authorization_before_ready(self):
        self.enable()
        self.write_policy(self.policy_document(macs=[MAC_A]))
        code, _out, _err, _addm = self.run_auto_apply()
        self.assertEqual(code, 3)
        self.write_policy()
        with contextlib.redirect_stdout(io.StringIO()):
            code = MODULE.main(["--clear-inhibit", "reviewed and resolved"])
        self.assertEqual(code, 0)
        self.assertEqual(self.read_state().status, "READY")
        self.assertFalse(self.authorization_file.exists())
        code, output, _err, addm = self.run_auto_apply()
        self.assertEqual(code, 0)
        self.assertIn("authorization absent", output)
        addm.assert_not_called()
        MODULE.enable_auto_apply("explicit reapproval")
        code, output, _err, addm = self.run_auto_apply()
        self.assertEqual(code, 0)
        self.assertIn("APPLIED [ADD]", output)
        addm.assert_called_once()

    def test_clear_inhibit_invalidation_failure_keeps_inhibited(self):
        self.enable()
        MODULE._persist_executor_state(
            MODULE._make_executor_state("INHIBITED", "fault"),
            self.state_directory, self.root, self.owner_uid, self.owner_gid,
            expected_current_status="READY",
        )
        with patch.object(
            MODULE, "_remove_auto_apply_authorization",
            side_effect=MODULE.ExecutorStateError("invalidation failed"),
        ), contextlib.redirect_stderr(io.StringIO()):
            code = MODULE.main(["--clear-inhibit", "reviewed"])
        self.assertEqual(code, 3)
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertTrue(self.authorization_file.exists())

    def test_clear_inhibit_sync_failure_retries_sync_even_if_file_absent(self):
        self.enable()
        MODULE._persist_executor_state(
            MODULE._make_executor_state("INHIBITED", "fault"),
            self.state_directory, self.root, self.owner_uid, self.owner_gid,
            expected_current_status="READY",
        )
        real_fsync = os.fsync

        def fail_directory_sync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("injected invalidation fsync failure")
            return real_fsync(fd)

        with patch.object(MODULE.os, "fsync", side_effect=fail_directory_sync), \
                contextlib.redirect_stderr(io.StringIO()):
            code = MODULE.main(["--clear-inhibit", "reviewed"])
        self.assertEqual(code, 3)
        self.assertEqual(self.read_state().status, "INHIBITED")
        self.assertFalse(self.authorization_file.exists())
        with patch.object(MODULE.os, "fsync", side_effect=fail_directory_sync), \
                contextlib.redirect_stderr(io.StringIO()):
            code = MODULE.main(["--clear-inhibit", "retry"])
        self.assertEqual(code, 3)
        self.assertEqual(self.read_state().status, "INHIBITED")
        with contextlib.redirect_stdout(io.StringIO()):
            code = MODULE.main(["--clear-inhibit", "retry after storage repair"])
        self.assertEqual(code, 0)
        self.assertEqual(self.read_state().status, "READY")
        self.assertFalse(self.authorization_file.exists())

    def test_auto_status_distinguishes_authorization_from_inhibited_state(self):
        self.enable()
        MODULE._persist_executor_state(
            MODULE._make_executor_state("INHIBITED", "fault"),
            self.state_directory, self.root, self.owner_uid, self.owner_gid,
            expected_current_status="READY",
        )
        self.create_guard()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = MODULE.main(["--auto-status"])
        self.assertEqual(code, 0)
        self.assertIn("AUTHORIZATION: ENABLED", output.getvalue())
        self.assertIn("EXECUTOR STATE: INHIBITED", output.getvalue())
        self.assertIn("TRANSACTION GUARD: PRESENT", output.getvalue())
        self.assertIn("EFFECTIVE: DISABLED", output.getvalue())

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
