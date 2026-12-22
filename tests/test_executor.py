import contextlib
import importlib.util
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "homelab-bridge-manager.py"
SPEC = importlib.util.spec_from_file_location("homelab_bridge_manager_executor", SCRIPT_PATH)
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


def make_state(
    bridge="bridge100",
    members=None,
    fdb_entries=None,
    interfaces=None,
    expires=300,
):
    members = set(members if members is not None else {"vmenet0"})
    interfaces = set(
        interfaces
        if interfaces is not None
        else {"en7", "vlan2", bridge, *members}
    )
    if fdb_entries is None:
        fdb_entries = [MODULE.FdbEntry(MAC_A, 1, "vmenet0", expires)]

    snapshot = MODULE.InterfaceSnapshot(
        interfaces=interfaces,
        bridge_members={bridge: members},
        fdb_entries={bridge: fdb_entries},
        vlans={"vlan2": MODULE.VlanInfo(20, "en7")},
    )
    return NETWORKS, snapshot, MODULE.resolve_discovery(NETWORKS, snapshot)


class ExecutorTests(unittest.TestCase):
    def apply_with(self, states, indices=None, command_result=None, command_error=None):
        indices = indices or [VALID_INDICES, VALID_INDICES]
        command_result = command_result or subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.object(
                MODULE, "read_planning_state", side_effect=states
            ), patch.object(
                MODULE, "get_interface_indices", side_effect=indices
            ), patch.object(
                MODULE,
                "run_ifconfig_addm",
                side_effect=command_error,
                return_value=command_result,
            ) as run_addm:
                results = MODULE.apply_networks(
                    [CONFIG], [Path(temp_dir)], Path(temp_dir) / "manager.lock"
                )
        return results[CONFIG.name], run_addm

    def test_apply_option_absent_remains_read_only(self):
        networks, snapshot, discovery = make_state()
        output = io.StringIO()
        with patch.object(MODULE, "load_network_config", return_value=[CONFIG]), patch.object(
            MODULE,
            "read_planning_state",
            return_value=(networks, snapshot, discovery),
        ), patch.object(MODULE, "run_ifconfig_addm") as run_addm, contextlib.redirect_stdout(
            output
        ):
            result = MODULE.main(["--config", "ignored.json", "--dry-run"])

        self.assertEqual(result, 0)
        self.assertIn("DRY-RUN Mgmt-LAN1: ADD", output.getvalue())
        run_addm.assert_not_called()

    def test_apply_requires_root(self):
        output = io.StringIO()
        with patch.object(MODULE, "load_network_config", return_value=[CONFIG]), patch.object(
            MODULE.os, "geteuid", return_value=1000
        ), patch.object(
            MODULE, "apply_networks"
        ) as apply, contextlib.redirect_stderr(output):
            result = MODULE.main(["--config", "ignored.json", "--apply"])

        self.assertEqual(result, 2)
        self.assertIn("requires root", output.getvalue())
        apply.assert_not_called()

    def test_apply_rejects_user_writable_installation_paths(self):
        output = io.StringIO()
        with patch.object(MODULE.os, "geteuid", return_value=0), patch.object(
            MODULE, "apply_networks"
        ) as apply, contextlib.redirect_stderr(output):
            result = MODULE.main(["--config", "ignored.json", "--apply"])

        self.assertEqual(result, 2)
        self.assertIn("root-owned", output.getvalue())
        apply.assert_not_called()

    def test_add_plan_runs_addm_and_verifies_applied_state(self):
        state = make_state()
        result, run_addm = self.apply_with([state, state, make_state(members={"vmenet0", "vlan2"})])

        self.assertEqual(result.status, "APPLIED")
        run_addm.assert_called_once_with("bridge100", "vlan2")

    def test_noop_plan_skips_addm(self):
        state = make_state(members={"vmenet0", "vlan2"})
        result, run_addm = self.apply_with([state])

        self.assertEqual(result.status, "SKIPPED")
        self.assertIn("already a member", result.reason)
        run_addm.assert_not_called()

    def test_wait_plan_skips_addm(self):
        state = make_state(fdb_entries=[])
        result, run_addm = self.apply_with([state])

        self.assertEqual(result.status, "SKIPPED")
        self.assertIn("no learned FDB entry", result.reason)
        run_addm.assert_not_called()

    def test_block_plan_skips_addm(self):
        state = make_state(members={"vmenet0", "feth1"})
        result, run_addm = self.apply_with([state])

        self.assertEqual(result.status, "SKIPPED")
        self.assertIn("unexpected bridge members", result.reason)
        run_addm.assert_not_called()

    def test_changed_bridge_assignment_aborts(self):
        initial = make_state()
        moved = make_state(
            bridge="bridge101",
            members={"vmenet1"},
            fdb_entries=[MODULE.FdbEntry(MAC_A, 1, "vmenet1", 300)],
            interfaces={"en7", "vlan2", "bridge101", "vmenet1"},
        )
        indices = [VALID_INDICES]
        result, run_addm = self.apply_with([initial, moved], indices=indices)

        self.assertEqual(result.status, "ABORTED")
        self.assertIn("planner result changed", result.reason)
        run_addm.assert_not_called()

    def test_same_bridge_name_with_new_ifindex_aborts(self):
        changed = dict(VALID_INDICES, bridge100=101)
        result, run_addm = self.apply_with(
            [make_state(), make_state()], indices=[VALID_INDICES, changed]
        )

        self.assertEqual(result.status, "ABORTED")
        self.assertIn("identity changed", result.reason)
        run_addm.assert_not_called()

    def test_vlan_ifindex_change_aborts(self):
        changed = dict(VALID_INDICES, vlan2=21)
        result, run_addm = self.apply_with(
            [make_state(), make_state()], indices=[VALID_INDICES, changed]
        )

        self.assertEqual(result.status, "ABORTED")
        run_addm.assert_not_called()

    def test_parent_ifindex_change_aborts(self):
        changed = dict(VALID_INDICES, en7=8)
        result, run_addm = self.apply_with(
            [make_state(), make_state()], indices=[VALID_INDICES, changed]
        )

        self.assertEqual(result.status, "ABORTED")
        run_addm.assert_not_called()

    def test_bridge_member_change_aborts(self):
        changed_state = make_state(
            members={"vmenet0", "vmenet2"},
            interfaces={"en7", "vlan2", "bridge100", "vmenet0", "vmenet2"},
        )
        changed_indices = dict(VALID_INDICES, vmenet2=52)
        result, run_addm = self.apply_with(
            [make_state(), changed_state],
            indices=[VALID_INDICES, changed_indices],
        )

        self.assertEqual(result.status, "ABORTED")
        run_addm.assert_not_called()

    def test_bridge_member_ifindex_change_aborts(self):
        changed = dict(VALID_INDICES, vmenet0=51)
        result, run_addm = self.apply_with(
            [make_state(), make_state()], indices=[VALID_INDICES, changed]
        )

        self.assertEqual(result.status, "ABORTED")
        run_addm.assert_not_called()

    def test_fdb_disappearance_during_revalidation_aborts(self):
        result, run_addm = self.apply_with(
            [make_state(), make_state(fdb_entries=[])]
        )

        self.assertEqual(result.status, "ABORTED")
        self.assertIn("planner result changed", result.reason)
        run_addm.assert_not_called()

    def test_fdb_expiry_change_does_not_abort(self):
        result, run_addm = self.apply_with(
            [make_state(expires=300), make_state(expires=299), make_state(members={"vmenet0", "vlan2"})]
        )

        self.assertEqual(result.status, "APPLIED")
        run_addm.assert_called_once_with("bridge100", "vlan2")

    def test_lock_acquisition_failure_aborts_without_addm(self):
        with patch.object(
            MODULE,
            "exclusive_apply_lock",
            side_effect=MODULE.LockUnavailable("lock busy"),
        ), patch.object(MODULE, "run_ifconfig_addm") as run_addm:
            result = MODULE.apply_networks([CONFIG], [])

        self.assertEqual(result[CONFIG.name].status, "ABORTED")
        self.assertIn("lock busy", result[CONFIG.name].reason)
        run_addm.assert_not_called()

    def test_ifconfig_failure_returns_failed(self):
        failed = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="operation failed"
        )
        result, run_addm = self.apply_with(
            [make_state(), make_state()], command_result=failed
        )

        self.assertEqual(result.status, "FAILED")
        self.assertIn("operation failed", result.reason)
        run_addm.assert_called_once_with("bridge100", "vlan2")

    def test_ifconfig_execution_error_returns_failed(self):
        result, run_addm = self.apply_with(
            [make_state(), make_state()],
            command_error=OSError("ifconfig unavailable"),
        )

        self.assertEqual(result.status, "FAILED")
        self.assertIn("could not execute", result.reason)
        run_addm.assert_called_once_with("bridge100", "vlan2")

    def test_missing_interface_index_aborts_before_addm(self):
        incomplete_indices = dict(VALID_INDICES)
        del incomplete_indices["vlan2"]
        result, run_addm = self.apply_with(
            [make_state()],
            indices=[incomplete_indices],
        )

        self.assertEqual(result.status, "ABORTED")
        self.assertIn("indices are unavailable", result.reason)
        run_addm.assert_not_called()

    def test_command_timeout_returns_unverified_without_retry(self):
        result, run_addm = self.apply_with(
            [make_state(), make_state()],
            command_error=subprocess.TimeoutExpired("ifconfig", 5),
        )

        self.assertEqual(result.status, "UNVERIFIED")
        run_addm.assert_called_once_with("bridge100", "vlan2")

    def test_membership_mismatch_after_success_returns_unverified(self):
        result, run_addm = self.apply_with(
            [make_state(), make_state(), make_state()]
        )

        self.assertEqual(result.status, "UNVERIFIED")
        self.assertIn("post-execution verification failed", result.reason)
        run_addm.assert_called_once_with("bridge100", "vlan2")

    def test_addm_invokes_only_the_allowlisted_command(self):
        completed = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""
        )
        with patch.object(MODULE.subprocess, "run", return_value=completed) as run:
            result = MODULE.run_ifconfig_addm("bridge100", "vlan2")

        self.assertEqual(result.returncode, 0)
        run.assert_called_once_with(
            ["/sbin/ifconfig", "bridge100", "addm", "vlan2"],
            capture_output=True,
            text=True,
            timeout=MODULE.APPLY_TIMEOUT_SECONDS,
            check=False,
        )

    def test_apply_and_dry_run_are_mutually_exclusive(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                MODULE.main(["--config", "ignored.json", "--apply", "--dry-run"])

        self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
