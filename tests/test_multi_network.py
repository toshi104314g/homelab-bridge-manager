import copy
import datetime
import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "homelab-bridge-manager.py"
SPEC = importlib.util.spec_from_file_location("multi_network_manager", SCRIPT_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

UUID_A = "12345678-1234-1234-1234-123456789ABC"
UUID_B = "87654321-4321-4321-4321-CBA987654321"
MAC_A = "aa:bb:cc:dd:ee:01"
MAC_B = "aa:bb:cc:dd:ee:02"
CONFIG_A = MODULE.NetworkConfig("A", UUID_A, "vlan2", "en7", 20)
CONFIG_B = MODULE.NetworkConfig("B", UUID_B, "vlan3", "en7", 30)
NETWORKS = {UUID_A: {MAC_A}, UUID_B: {MAC_B}}
INDICES = {
    "en7": 7, "vlan2": 20, "vlan3": 30,
    "bridge100": 100, "bridge101": 101, "vmenet0": 50, "vmenet1": 51,
}


def planning_state(applied=False, wait_b=False, ttl=300):
    snapshot = MODULE.InterfaceSnapshot(
        interfaces=set(INDICES),
        bridge_members={
            "bridge100": {"vmenet0", *({"vlan2"} if applied else set())},
            "bridge101": {"vmenet1"},
        },
        fdb_entries={
            "bridge100": [MODULE.FdbEntry(MAC_A, 1, "vmenet0", ttl)],
            "bridge101": [] if wait_b else [MODULE.FdbEntry(MAC_B, 1, "vmenet1", ttl)],
        },
        vlans={
            "vlan2": MODULE.VlanInfo(20, "en7"),
            "vlan3": MODULE.VlanInfo(30, "en7"),
        },
    )
    return NETWORKS, snapshot, MODULE.resolve_discovery(NETWORKS, snapshot), dict(INDICES)


def changed_state(state, change):
    networks, snapshot, _discovery, indices = copy.deepcopy(state)
    change(networks, snapshot, indices)
    return networks, snapshot, MODULE.resolve_discovery(networks, snapshot), indices


class MultiNetworkExecutorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state_directory = self.root / "state"
        self.lock_path = self.root / "apply.lock"
        self.uid = os.geteuid()
        self.gid = os.getegid()
        MODULE.initialize_executor_state(
            self.state_directory, self.root, self.uid, self.gid
        )

    def state(self):
        return MODULE.read_executor_state(
            self.state_directory, self.root, self.uid, self.gid
        ).status

    def guard(self):
        return MODULE.read_transaction_guard(
            self.state_directory, self.root, self.uid, self.gid
        )

    def apply(self, states, configs=None, **options):
        if configs is None:
            configs = [CONFIG_B, CONFIG_A]
        reader = options.pop(
            "planning_state_reader", unittest.mock.Mock(side_effect=states)
        )
        with patch.object(
            MODULE, "run_ifconfig_addm",
            return_value=subprocess.CompletedProcess([], 0, "", ""),
        ) as command:
            results = MODULE.apply_networks(
                configs, [], self.lock_path, self.state_directory, self.root,
                self.uid, self.gid,
                planning_state_reader=reader,
                **options,
            )
        return results, command

    def test_selects_lowest_uuid_and_defers_other_add(self):
        before, after = planning_state(), planning_state(applied=True, ttl=299)
        results, command = self.apply([before, before, before, before, after, after])

        command.assert_called_once_with("bridge100", "vlan2")
        self.assertEqual(results["A"].status, "APPLIED")
        self.assertEqual(results["B"].status, "DEFERRED")
        self.assertEqual(MODULE.apply_exit_code(results), 5)
        self.assertEqual(self.state(), "READY")
        self.assertIsNone(self.guard())
        summary = MODULE.format_execution_summary([CONFIG_B, CONFIG_A], results)
        self.assertIn("selected=A; attempted=1; verified_changed=A; pending=B", summary)
        self.assertIn("final_state=READY; guard=ABSENT", summary)

    def test_wait_on_independent_target_does_not_prevent_verified_add(self):
        before = planning_state(wait_b=True)
        after = planning_state(applied=True, wait_b=True, ttl=299)
        results, command = self.apply([before, before, before, before, after, after])

        command.assert_called_once_with("bridge100", "vlan2")
        self.assertEqual(results["B"].plan_action, "WAIT")
        self.assertEqual(results["A"].status, "APPLIED")
        self.assertEqual(MODULE.apply_exit_code(results), 5)
        self.assertEqual(self.state(), "READY")
        self.assertIsNone(self.guard())

    def test_selects_later_uuid_when_first_target_waits(self):
        def wait_a(_networks, snapshot, _indices):
            snapshot.fdb_entries["bridge100"] = []

        before = changed_state(planning_state(), wait_a)

        def add_b(_networks, snapshot, _indices):
            snapshot.bridge_members["bridge101"].add("vlan3")

        after = changed_state(before, add_b)
        results, command = self.apply([before, before, before, before, after, after])
        command.assert_called_once_with("bridge101", "vlan3")
        self.assertEqual(results["A"].plan_action, "WAIT")
        self.assertEqual(results["B"].status, "APPLIED")
        self.assertEqual(MODULE.apply_exit_code(results), 5)

    def test_all_noop_is_success_without_command(self):
        before = changed_state(
            planning_state(applied=True),
            lambda _n, snapshot, _i: snapshot.bridge_members["bridge101"].add("vlan3"),
        )
        results, command = self.apply([before])
        command.assert_not_called()
        self.assertEqual([result.plan_action for result in results.values()], ["NOOP", "NOOP"])
        self.assertEqual(MODULE.apply_exit_code(results), 0)
        self.assertEqual(self.state(), "READY")
        self.assertIsNone(self.guard())

    def test_block_is_not_hidden_by_another_target_wait(self):
        before = planning_state(wait_b=True)
        before = changed_state(
            before, lambda _n, snapshot, _i: snapshot.vlans.update(
                {"vlan2": MODULE.VlanInfo(99, "en7")}
            )
        )
        results, command = self.apply([before])

        command.assert_not_called()
        self.assertEqual(results["A"].plan_action, "BLOCK")
        self.assertEqual(results["B"].plan_action, "WAIT")
        self.assertEqual(MODULE.apply_exit_code(results), 3)
        self.assertEqual(self.state(), "INHIBITED")
        self.assertIsNone(self.guard())

    def test_failed_block_inhibition_is_aborted(self):
        before = planning_state(wait_b=True)
        before = changed_state(
            before, lambda _n, snapshot, _i: snapshot.vlans.update(
                {"vlan2": MODULE.VlanInfo(99, "en7")}
            )
        )
        with patch.object(
            MODULE, "_persist_executor_state",
            side_effect=MODULE.ExecutorStateError("disk failure"),
        ):
            results, command = self.apply([before])

        command.assert_not_called()
        self.assertEqual(MODULE.apply_exit_code(results), 1)
        self.assertEqual(self.state(), "READY")

    def test_shared_bridge_is_blocked_even_if_one_vlan_is_missing(self):
        def share(_networks, snapshot, indices):
            snapshot.interfaces.remove("vlan3")
            snapshot.vlans.pop("vlan3")
            indices.pop("vlan3")
            snapshot.bridge_members["bridge101"].remove("vmenet1")
            snapshot.bridge_members["bridge100"].add("vmenet1")
            snapshot.fdb_entries["bridge100"].append(
                MODULE.FdbEntry(MAC_B, 1, "vmenet1", 300)
            )
            snapshot.fdb_entries["bridge101"] = []

        results, command = self.apply([changed_state(planning_state(), share)])
        command.assert_not_called()
        self.assertEqual(MODULE.apply_exit_code(results), 3)
        self.assertEqual(self.state(), "INHIBITED")

    def test_multiple_configured_vlans_on_unknown_bridge_block(self):
        def share(_networks, snapshot, _indices):
            snapshot.bridge_members["bridge100"].update({"vlan2", "vlan3"})
            snapshot.fdb_entries = {"bridge100": [], "bridge101": []}

        results, command = self.apply([changed_state(planning_state(), share)])
        command.assert_not_called()
        self.assertEqual(MODULE.apply_exit_code(results), 3)
        self.assertEqual(self.state(), "INHIBITED")

    def test_unknown_vmenet_prevents_an_unproven_isolation(self):
        def share(_networks, snapshot, _indices):
            snapshot.bridge_members["bridge101"].remove("vmenet1")
            snapshot.bridge_members["bridge100"].add("vmenet1")
            snapshot.fdb_entries["bridge101"] = []

        results, command = self.apply([changed_state(planning_state(), share)])
        command.assert_not_called()
        self.assertEqual(MODULE.apply_exit_code(results), 2)
        self.assertEqual(self.state(), "READY")
        self.assertIsNone(self.guard())

    def test_unexpected_member_blocks_even_with_unverified_vmenet(self):
        def add_unexpected(_networks, snapshot, indices):
            snapshot.bridge_members["bridge100"].update({"vmenet2", "feth1"})
            snapshot.interfaces.update({"vmenet2", "feth1"})
            indices.update({"vmenet2": 52, "feth1": 60})

        results, command = self.apply([changed_state(planning_state(), add_unexpected)])
        command.assert_not_called()
        self.assertEqual(MODULE.apply_exit_code(results), 3)
        self.assertEqual(self.state(), "INHIBITED")

    def test_pre_ifconfig_other_target_block_keeps_guard_and_reports_block(self):
        before = planning_state()
        changed = changed_state(
            before, lambda _n, snapshot, _i: snapshot.vlans.update(
                {"vlan3": MODULE.VlanInfo(99, "en7")}
            )
        )
        results, command = self.apply([before, before, changed], [CONFIG_A, CONFIG_B])

        command.assert_not_called()
        self.assertEqual(MODULE.apply_exit_code(results), 3)
        self.assertEqual(self.state(), "INHIBITED")
        self.assertIsNotNone(self.guard())
        self.assertEqual(results["A"].plan_action, "BLOCK")

    def test_other_target_block_during_inventory_revalidation_prevents_add(self):
        before = planning_state()
        changed = changed_state(
            before, lambda _n, snapshot, _i: snapshot.vlans.update(
                {"vlan3": MODULE.VlanInfo(99, "en7")}
            )
        )
        revalidator = unittest.mock.Mock()
        results, command = self.apply(
            [before, before, before, changed], [CONFIG_A, CONFIG_B],
            inventory_revalidator=revalidator,
        )
        revalidator.assert_called_once()
        command.assert_not_called()
        self.assertEqual(MODULE.apply_exit_code(results), 3)
        self.assertEqual(self.state(), "INHIBITED")
        self.assertIsNotNone(self.guard())

    def test_last_discovery_wait_safely_finalizes_without_switching(self):
        before = planning_state()
        changed = changed_state(
            before, lambda _n, snapshot, _i: snapshot.fdb_entries.update(
                {"bridge100": []}
            )
        )
        results, command = self.apply([before, before, before, changed])
        command.assert_not_called()
        self.assertEqual(results["A"].plan_action, "WAIT")
        self.assertEqual(results["B"].status, "DEFERRED")
        self.assertEqual(MODULE.apply_exit_code(results), 2)
        self.assertEqual(self.state(), "READY")
        self.assertIsNone(self.guard())

    def test_selected_candidate_does_not_switch_after_guard(self):
        before = planning_state()
        changed = changed_state(
            before, lambda _n, snapshot, _i: snapshot.fdb_entries.update(
                {"bridge100": []}
            )
        )
        results, command = self.apply([before, before, changed])

        command.assert_not_called()
        self.assertTrue(results["A"].selected)
        self.assertEqual(results["B"].status, "DEFERRED")
        self.assertEqual(MODULE.apply_exit_code(results), 1)
        self.assertEqual(self.state(), "READY")
        self.assertIsNone(self.guard())

    def test_post_change_other_bridge_membership_is_unverified(self):
        before, after = planning_state(), planning_state(applied=True)

        def add_extra(_networks, snapshot, indices):
            snapshot.bridge_members["bridge101"].add("vmenet2")
            snapshot.interfaces.add("vmenet2")
            indices["vmenet2"] = 52

        changed = changed_state(after, add_extra)
        results, command = self.apply([before, before, before, before, changed])
        command.assert_called_once()
        self.assertEqual(results["A"].status, "UNVERIFIED")
        self.assertEqual(MODULE.apply_exit_code(results), 1)
        self.assertEqual(self.state(), "INHIBITED")
        self.assertIsNotNone(self.guard())

    def test_other_target_changes_during_post_inventory_check_are_unverified(self):
        before, after = planning_state(), planning_state(applied=True)
        changed = changed_state(
            after, lambda _n, snapshot, _i: snapshot.vlans.update(
                {"vlan3": MODULE.VlanInfo(99, "en7")}
            )
        )
        revalidator = unittest.mock.Mock()
        results, command = self.apply(
            [before, before, before, before, after, changed],
            [CONFIG_A, CONFIG_B], inventory_revalidator=revalidator,
        )
        command.assert_called_once_with("bridge100", "vlan2")
        self.assertEqual(revalidator.call_count, 3)
        self.assertEqual(results["A"].status, "UNVERIFIED")
        self.assertEqual(MODULE.apply_exit_code(results), 1)
        self.assertEqual(self.state(), "INHIBITED")
        self.assertIsNotNone(self.guard())

    def test_post_change_other_wait_identity_change_is_unverified(self):
        def add_unknown(_networks, snapshot, indices):
            snapshot.bridge_members["bridge101"].add("vmenet2")
            snapshot.interfaces.add("vmenet2")
            indices["vmenet2"] = 52

        before = changed_state(planning_state(), add_unknown)
        after = changed_state(planning_state(applied=True), add_unknown)
        after = changed_state(
            after, lambda _n, snapshot, _i: snapshot.fdb_entries.update(
                {"bridge101": [MODULE.FdbEntry(MAC_B, 1, "vmenet2", 299)]}
            )
        )
        results, command = self.apply([before, before, before, before, after])
        command.assert_called_once()
        self.assertEqual(results["A"].status, "UNVERIFIED")
        self.assertEqual(self.state(), "INHIBITED")
        self.assertIsNotNone(self.guard())

    def test_post_change_fdb_vlan_difference_is_unverified(self):
        for bridge, mac, port in (
            ("bridge100", MAC_A, "vmenet0"),
            ("bridge101", MAC_B, "vmenet1"),
        ):
            with self.subTest(bridge=bridge), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                state_dir = root / "state"
                MODULE.initialize_executor_state(state_dir, root, self.uid, self.gid)
                before, after = planning_state(), planning_state(applied=True)
                changed = changed_state(
                    after, lambda _n, snapshot, _i: snapshot.fdb_entries.update({
                        bridge: [MODULE.FdbEntry(mac, 2, port, 299)]
                    })
                )
                reader = unittest.mock.Mock(
                    side_effect=[before, before, before, before, changed]
                )
                with patch.object(
                    MODULE, "run_ifconfig_addm",
                    return_value=subprocess.CompletedProcess([], 0, "", ""),
                ) as command:
                    results = MODULE.apply_networks(
                        [CONFIG_A, CONFIG_B], [], root / "lock", state_dir, root,
                        self.uid, self.gid, planning_state_reader=reader,
                    )
                command.assert_called_once()
                self.assertEqual(results["A"].status, "UNVERIFIED")
                self.assertEqual(MODULE.apply_exit_code(results), 1)
                self.assertIsNotNone(MODULE.read_transaction_guard(
                    state_dir, root, self.uid, self.gid
                ))

    def test_final_policy_failure_targets_applied_network_not_deferred(self):
        before, after = planning_state(), planning_state(applied=True)
        revalidator = unittest.mock.Mock(side_effect=[
            None, None, None, None, MODULE.InventoryBlocked("policy changed"),
        ])
        results, command = self.apply(
            [before, before, before, before, after, after], [CONFIG_A, CONFIG_B],
            configuration_revalidator=revalidator,
        )
        command.assert_called_once()
        self.assertEqual(results["A"].status, "UNVERIFIED")
        self.assertEqual(MODULE.apply_exit_code(results), 1)
        self.assertEqual(self.state(), "INHIBITED")
        self.assertIsNotNone(self.guard())

    def test_guard_cleanup_failure_never_returns_exit_five(self):
        before, after = planning_state(), planning_state(applied=True)
        with patch.object(
            MODULE, "_remove_transaction_guard",
            side_effect=MODULE.ExecutorStateError("cleanup failed"),
        ):
            results, command = self.apply([before, before, before, before, after, after])
        command.assert_called_once()
        self.assertEqual(MODULE.apply_exit_code(results), 1)
        self.assertIn(
            "verified_changed=-",
            MODULE.format_execution_summary([CONFIG_B, CONFIG_A], results),
        )
        self.assertEqual(self.state(), "READY")
        self.assertIsNotNone(self.guard())

    def test_ready_persistence_failure_never_returns_exit_five(self):
        before, after = planning_state(), planning_state(applied=True)
        persist = MODULE._persist_executor_state

        def fail_ready(state, *args, **kwargs):
            if state.status == "READY":
                raise MODULE.ExecutorStateError("READY write failed")
            return persist(state, *args, **kwargs)

        with patch.object(MODULE, "_persist_executor_state", side_effect=fail_ready):
            results, command = self.apply([before, before, before, before, after, after])
        command.assert_called_once()
        self.assertEqual(MODULE.apply_exit_code(results), 1)
        self.assertEqual(self.state(), "INHIBITED")
        self.assertIsNotNone(self.guard())

    def test_shared_lock_prevents_concurrent_apply(self):
        with MODULE.exclusive_apply_lock(self.lock_path):
            results, command = self.apply([planning_state()])
        command.assert_not_called()
        self.assertEqual(MODULE.apply_exit_code(results), 1)
        self.assertEqual(self.state(), "READY")

    def test_global_plan_reports_block_before_wait(self):
        before = planning_state(wait_b=True)
        before = changed_state(
            before, lambda _n, snapshot, _i: snapshot.vlans.update(
                {"vlan2": MODULE.VlanInfo(99, "en7")}
            )
        )
        networks, snapshot, discovery, _indices = before
        plans = MODULE.plan_networks([CONFIG_B, CONFIG_A], networks, discovery, snapshot)
        self.assertEqual([plan.action for plan in plans], ["WAIT", "BLOCK"])
        self.assertEqual(MODULE.planner_exit_code(plans), 3)

    def test_inventory_timestamp_refresh_and_fdb_countdown_are_allowed(self):
        now = datetime.datetime(2026, 1, 1, 0, 0, 10, tzinfo=datetime.timezone.utc)
        timestamps = iter([
            "2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z",
            "2026-01-01T00:00:02Z", "2026-01-01T00:00:03Z",
            "2026-01-01T00:00:04Z", "2026-01-01T00:00:05Z",
            "2026-01-01T00:00:06Z", "2026-01-01T00:00:07Z",
            "2026-01-01T00:00:08Z", "2026-01-01T00:00:09Z",
        ])
        policy = MODULE.InventoryPolicy(self.uid, self.root / "inventory.json", 60, 2, NETWORKS)
        revalidate = lambda: policy
        reader = MODULE.make_inventory_planning_state_reader(
            policy, [CONFIG_A, CONFIG_B], configuration_revalidator=revalidate
        )
        snapshots = iter([
            planning_state(ttl=300), planning_state(ttl=299),
            planning_state(ttl=298), planning_state(ttl=297),
            planning_state(applied=True, ttl=296),
            planning_state(applied=True, ttl=295),
        ])

        def inventory(_policy):
            document = {
                "schema_version": 1, "generated_at": next(timestamps),
                "complete": True,
                "networks": [
                    {"uuid": UUID_A, "macs": [MAC_A]},
                    {"uuid": UUID_B, "macs": [MAC_B]},
                ],
                "errors": [],
            }
            return MODULE._validate_inventory_document(document, 60, now=now)

        def discover(networks):
            _networks, snapshot, discovery, _indices = next(snapshots)
            return networks, snapshot, discovery

        with patch.object(MODULE, "read_inventory", side_effect=inventory), patch.object(
            MODULE, "get_interface_indices", return_value=INDICES
        ), patch.object(MODULE, "read_inventory_planning_state", side_effect=discover):
            results, command = self.apply(
                [], planning_state_reader=reader, configuration_revalidator=revalidate,
                inventory_revalidator=MODULE.make_inventory_final_revalidator(
                    [CONFIG_A, CONFIG_B], revalidate
                ),
            )
        command.assert_called_once_with("bridge100", "vlan2")
        self.assertEqual(MODULE.apply_exit_code(results), 5)
        self.assertEqual(self.state(), "READY")
        self.assertIsNone(self.guard())

    def test_nonselected_inventory_mismatch_before_or_after_change(self):
        for bad_read in (4, 7):
            with self.subTest(bad_read=bad_read), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                state_dir = root / "state"
                MODULE.initialize_executor_state(state_dir, root, self.uid, self.gid)
                policy = MODULE.InventoryPolicy(self.uid, root / "inventory.json", 60, 2, NETWORKS)
                revalidate = lambda: policy
                reader = MODULE.make_inventory_planning_state_reader(
                    policy, [CONFIG_A, CONFIG_B], configuration_revalidator=revalidate
                )
                snapshots = iter([
                    planning_state(), planning_state(), planning_state(),
                    planning_state(), planning_state(applied=True),
                ])
                count = 0

                def inventory(_policy):
                    nonlocal count
                    count += 1
                    if count == bad_read:
                        return {UUID_A: {MAC_A}, UUID_B: {MAC_B, "aa:bb:cc:dd:ee:ff"}}
                    return NETWORKS

                def discover(networks):
                    _networks, snapshot, discovery, _indices = next(snapshots)
                    return networks, snapshot, discovery

                with patch.object(MODULE, "read_inventory", side_effect=inventory), patch.object(
                    MODULE, "get_interface_indices", return_value=INDICES
                ), patch.object(
                    MODULE, "read_inventory_planning_state", side_effect=discover
                ), patch.object(
                    MODULE, "run_ifconfig_addm",
                    return_value=subprocess.CompletedProcess([], 0, "", ""),
                ) as command:
                    results = MODULE.apply_networks(
                        [CONFIG_A, CONFIG_B], [], root / "lock", state_dir, root,
                        self.uid, self.gid, planning_state_reader=reader,
                        configuration_revalidator=revalidate,
                        inventory_revalidator=MODULE.make_inventory_final_revalidator(
                            [CONFIG_A, CONFIG_B], revalidate
                        ),
                    )

                self.assertEqual(command.call_count, 0 if bad_read == 4 else 1)
                self.assertEqual(MODULE.apply_exit_code(results), 3 if bad_read == 4 else 1)
                self.assertEqual(
                    MODULE.read_executor_state(state_dir, root, self.uid, self.gid).status,
                    "INHIBITED",
                )
                self.assertIsNotNone(MODULE.read_transaction_guard(
                    state_dir, root, self.uid, self.gid
                ))


if __name__ == "__main__":
    unittest.main()
