import contextlib
import importlib.util
import io
import os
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
        result, run_addm, _ = self.apply_with_state(
            states, indices, command_result, command_error
        )
        return result, run_addm

    def apply_with_state(
        self, states, indices=None, command_result=None, command_error=None
    ):
        indices = list(indices or [])
        if not indices:
            indices = [VALID_INDICES] * len(states)
        elif len(indices) < len(states):
            indices.extend([indices[-1]] * (len(states) - len(indices)))
        command_result = command_result or subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""
        )
        state_reads = [
            (*state, indices[index])
            for index, state in enumerate(states)
        ]
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            state_directory = temp_path / "state"
            MODULE.initialize_executor_state(
                state_directory,
                temp_path,
                os.geteuid(),
                os.getegid(),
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
                    [temp_path],
                    temp_path / "manager.lock",
                    state_directory,
                    temp_path,
                    os.geteuid(),
                    os.getegid(),
                )
            final_state = MODULE.read_executor_state(
                state_directory, temp_path, os.geteuid(), os.getegid()
            )
        return results[CONFIG.name], run_addm, final_state

    def test_snapshot_capture_detects_interface_index_change(self):
        state = make_state()
        changed_indices = dict(VALID_INDICES, bridge100=101)
        with patch.object(
            MODULE, "get_interface_indices", side_effect=[VALID_INDICES, changed_indices]
        ), patch.object(
            MODULE, "read_planning_state", return_value=state
        ) as read_state:
            networks, snapshot, discovery, _ = MODULE.read_consistent_planning_state(
                [Path(".")], [CONFIG]
            )

        read_state.assert_called_once_with([Path(".")])
        result = MODULE.plan_network(CONFIG, networks, discovery, snapshot)
        self.assertEqual(result.action, "WAIT")
        self.assertIn("changed while taking snapshot", result.reason)

    def test_snapshot_capture_detects_new_vmenet(self):
        state = make_state()
        after_indices = dict(VALID_INDICES, vmenet2=52)
        with patch.object(
            MODULE, "get_interface_indices", side_effect=[VALID_INDICES, after_indices]
        ), patch.object(MODULE, "read_planning_state", return_value=state):
            networks, snapshot, discovery, _ = MODULE.read_consistent_planning_state(
                [Path(".")], [CONFIG]
            )

        result = MODULE.plan_network(CONFIG, networks, discovery, snapshot)
        self.assertEqual(result.action, "WAIT")
        self.assertIn("vmenet2", result.reason)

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

        self.assertEqual(result, 4)
        self.assertIn("requires root", output.getvalue())
        apply.assert_not_called()

    def test_apply_rejects_user_writable_installation_paths(self):
        output = io.StringIO()
        with patch.object(MODULE.os, "geteuid", return_value=0), patch.object(
            MODULE, "apply_networks"
        ) as apply, contextlib.redirect_stderr(output):
            result = MODULE.main(["--config", "ignored.json", "--apply"])

        self.assertEqual(result, 4)
        self.assertIn("root-owned", output.getvalue())
        apply.assert_not_called()

    def test_add_plan_runs_addm_and_verifies_applied_state(self):
        state = make_state()
        result, run_addm = self.apply_with(
            [state, state, state, make_state(members={"vmenet0", "vlan2"})]
        )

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
            fdb_entries=[MODULE.FdbEntry(MAC_A, 1, "vmenet0", 300),
                         MODULE.FdbEntry(MAC_A, 1, "vmenet2", 300)],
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
            [
                make_state(expires=300),
                make_state(expires=299),
                make_state(expires=298),
                make_state(members={"vmenet0", "vlan2"}),
            ]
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
            [make_state(), make_state(), make_state()], command_result=failed
        )

        self.assertEqual(result.status, "FAILED")
        self.assertIn("operation failed", result.reason)
        run_addm.assert_called_once_with("bridge100", "vlan2")

    def test_ifconfig_execution_error_returns_failed(self):
        result, run_addm = self.apply_with(
            [make_state(), make_state(), make_state()],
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
            [make_state(), make_state(), make_state()],
            command_error=subprocess.TimeoutExpired("ifconfig", 5),
        )

        self.assertEqual(result.status, "UNVERIFIED")
        run_addm.assert_called_once_with("bridge100", "vlan2")

    def test_membership_mismatch_after_success_returns_unverified(self):
        result, run_addm = self.apply_with(
            [make_state(), make_state(), make_state(), make_state()]
        )

        self.assertEqual(result.status, "UNVERIFIED")
        self.assertIn("post-execution verification failed", result.reason)
        run_addm.assert_called_once_with("bridge100", "vlan2")

    def test_unverified_result_aborts_later_network_changes(self):
        second_config = MODULE.NetworkConfig(
            "Mgmt-LAN2",
            "87654321-4321-4321-4321-CBA987654321",
            "vlan3",
            "en7",
            30,
        )
        states = [make_state(), make_state(), make_state(), make_state()]
        state_reads = [(*state, VALID_INDICES) for state in states]
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            state_directory = temp_path / "state"
            MODULE.initialize_executor_state(
                state_directory,
                temp_path,
                os.geteuid(),
                os.getegid(),
            )
            with patch.object(
                MODULE, "read_consistent_planning_state", side_effect=state_reads
            ) as read_state, patch.object(
                MODULE, "run_ifconfig_addm", return_value=subprocess.CompletedProcess(
                    args=[], returncode=0, stdout="", stderr=""
                )
            ) as run_addm:
                results = MODULE.apply_networks(
                    [CONFIG, second_config],
                    [temp_path],
                    temp_path / "manager.lock",
                    state_directory,
                    temp_path,
                    os.geteuid(),
                    os.getegid(),
                )

        self.assertEqual(results[CONFIG.name].status, "UNVERIFIED")
        self.assertEqual(results[second_config.name].status, "ABORTED")
        self.assertIn("previous network", results[second_config.name].reason)
        self.assertEqual(read_state.call_count, 4)
        run_addm.assert_called_once_with("bridge100", "vlan2")

    def test_post_execution_ifindex_change_is_unverified(self):
        for interface_name, changed_index in (
            ("bridge100", 101),
            ("vlan2", 21),
            ("en7", 8),
            ("vmenet0", 51),
        ):
            with self.subTest(interface_name=interface_name):
                changed = dict(VALID_INDICES, **{interface_name: changed_index})
                result, run_addm = self.apply_with(
                    [
                        make_state(),
                        make_state(),
                        make_state(),
                        make_state(members={"vmenet0", "vlan2"}),
                    ],
                    indices=[
                        VALID_INDICES,
                        VALID_INDICES,
                        VALID_INDICES,
                        changed,
                    ],
                )

                self.assertEqual(result.status, "UNVERIFIED")
                run_addm.assert_called_once_with("bridge100", "vlan2")

    def test_post_execution_other_bridge_change_is_unverified(self):
        post_state = make_state(members={"vmenet0", "vlan2"})
        post_networks, post_snapshot, _ = post_state
        post_snapshot.interfaces.update({"bridge101", "vmenet1"})
        post_snapshot.bridge_members["bridge101"] = {"vmenet1"}
        post_snapshot.fdb_entries["bridge101"] = []
        post_state = (
            post_networks,
            post_snapshot,
            MODULE.resolve_discovery(post_networks, post_snapshot),
        )
        post_indices = dict(VALID_INDICES, bridge101=101, vmenet1=51)
        result, run_addm = self.apply_with(
            [make_state(), make_state(), make_state(), post_state],
            indices=[
                VALID_INDICES,
                VALID_INDICES,
                VALID_INDICES,
                post_indices,
            ],
        )

        self.assertEqual(result.status, "UNVERIFIED")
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

    def test_apply_logs_planner_action_and_returns_distinct_exit_codes(self):
        for action, expected_code in (("NOOP", 0), ("WAIT", 2), ("BLOCK", 3)):
            with self.subTest(action=action):
                output = io.StringIO()
                result = {
                    CONFIG.name: MODULE.ExecutionResult(
                        "SKIPPED", "planner reason", "bridge100", action
                    )
                }
                with patch.object(
                    MODULE.os, "geteuid", return_value=0
                ), patch.object(
                    MODULE, "validate_apply_paths"
                ), patch.object(
                    MODULE, "load_network_config", return_value=[CONFIG]
                ), patch.object(
                    MODULE, "apply_networks", return_value=result
                ), contextlib.redirect_stdout(output):
                    exit_code = MODULE.main(
                        ["--config", "ignored.json", "--apply"]
                    )

                self.assertEqual(exit_code, expected_code)
                self.assertIn(f"SKIPPED [{action}]", output.getvalue())


if __name__ == "__main__":
    unittest.main()
