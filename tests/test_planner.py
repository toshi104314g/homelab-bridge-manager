import contextlib
import copy
import importlib.util
import io
import json
import tempfile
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


def make_config(vlan_id=20, parent="en7"):
    return MODULE.NetworkConfig("Mgmt-LAN1", UUID_A, "vlan2", parent, vlan_id)


def make_state(
    fdb=None,
    members=None,
    networks=None,
    errors=None,
    vlan_info=None,
    interfaces=None,
):
    networks = networks or {UUID_A: {MAC_A}}
    snapshot = MODULE.InterfaceSnapshot(
        interfaces=set(interfaces or {"en7", "vlan2", "bridge100", "bridge101"}),
        bridge_members=members
        or {
            "bridge100": {"vmenet0"},
            "bridge101": {"vmenet1"},
        },
        fdb_entries=fdb
        or {
            "bridge100": [MODULE.FdbEntry(MAC_A, 1, "vmenet0", 300)],
            "bridge101": [],
        },
        vlans={"vlan2": vlan_info or MODULE.VlanInfo(20, "en7")},
        errors=list(errors or []),
    )
    return networks, snapshot, MODULE.resolve_discovery(networks, snapshot)


def fdb_entry(mac=MAC_A, port="vmenet0"):
    return MODULE.FdbEntry(mac, 1, port, 300)


class PlannerTests(unittest.TestCase):
    def test_plans_add_for_unique_uuid_and_unassigned_vlan(self):
        networks, snapshot, discovery = make_state(
            fdb={
                "bridge100": [fdb_entry(), fdb_entry(MAC_B, "vmenet2")],
                "bridge101": [],
            },
            members={
                "bridge100": {"vmenet0", "vmenet2"},
                "bridge101": {"vmenet1"},
            },
            networks={UUID_A: {MAC_A, MAC_B}},
        )

        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "ADD")
        self.assertEqual(result.bridge, "bridge100")

    def test_plans_noop_when_vlan_is_on_unique_matching_bridge(self):
        networks, snapshot, discovery = make_state(
            members={"bridge100": {"vmenet0", "vlan2"}, "bridge101": {"vmenet1"}}
        )

        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "NOOP")
        self.assertEqual(result.bridge, "bridge100")

    def test_unknown_fdb_without_vlan_membership_waits(self):
        networks, snapshot, discovery = make_state(fdb={"bridge100": [], "bridge101": []})

        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "WAIT")
        self.assertIn("no learned FDB entry", result.reason)

    def test_expired_or_static_fdb_entries_cannot_authorize_add(self):
        entries = (
            MODULE.FdbEntry(MAC_A, 1, "vmenet0", 0, False),
            MODULE.FdbEntry(MAC_A, 1, "vmenet0", 0, True),
        )
        for entry in entries:
            with self.subTest(entry=entry):
                networks, snapshot, discovery = make_state(
                    fdb={"bridge100": [entry], "bridge101": []}
                )

                result = MODULE.plan_network(
                    make_config(), networks, discovery, snapshot
                )

                self.assertEqual(result.action, "WAIT")

    def test_unknown_fdb_with_existing_vlan_membership_preserves_it(self):
        networks, snapshot, discovery = make_state(
            fdb={"bridge100": [], "bridge101": []},
            members={"bridge100": {"vlan2"}, "bridge101": {"vmenet1"}},
        )

        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "WAIT")
        self.assertIn("preserving existing membership", result.reason)

    def test_unlearned_attached_bridge_checks_known_defects_before_wait(self):
        for defect in ("member", "FDB", "owner"):
            with self.subTest(defect=defect):
                networks, snapshot, _discovery = make_state(
                    networks={UUID_A: {MAC_A}, UUID_B: {MAC_B}},
                    fdb={"bridge100": [], "bridge101": []},
                    members={
                        "bridge100": {"vlan2", "vmenet0"},
                        "bridge101": {"vmenet1"},
                    },
                )
                if defect == "member":
                    snapshot.bridge_members["bridge100"].add("vlan4")
                elif defect == "FDB":
                    snapshot.fdb_entries["bridge100"].append(
                        fdb_entry(mac="aa:bb:cc:dd:ee:ff", port="vmenet9")
                    )
                else:
                    snapshot.fdb_entries["bridge100"].append(
                        fdb_entry(mac=MAC_B, port="vmenet0")
                    )
                discovery = MODULE.resolve_discovery(networks, snapshot)
                result = MODULE.plan_network(make_config(), networks, discovery, snapshot)
                self.assertEqual(result.action, "BLOCK")
                self.assertEqual(result.bridge, "bridge100")

    def test_both_matched_and_already_attached_bridges_are_checked(self):
        for bad_bridge in ("bridge100", "bridge101"):
            with self.subTest(bad_bridge=bad_bridge):
                networks, snapshot, _discovery = make_state(
                    members={
                        "bridge100": {"vmenet0"},
                        "bridge101": {"vmenet1", "vlan2"},
                    }
                )
                snapshot.fdb_entries[bad_bridge].append(
                    fdb_entry(mac="aa:bb:cc:dd:ee:ff", port="vmenet9")
                )
                discovery = MODULE.resolve_discovery(networks, snapshot)
                result = MODULE.plan_network(make_config(), networks, discovery, snapshot)
                self.assertEqual(result.action, "BLOCK")
                self.assertEqual(result.bridge, bad_bridge)
                self.assertIn("FDB ports are not bridge members", result.reason)

    def test_missing_physical_vlan_waits(self):
        networks, snapshot, discovery = make_state(
            interfaces={"en7", "bridge100"},
            vlan_info=None,
        )
        snapshot.vlans = {}

        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "WAIT")

    def test_unverified_vmenet_member_waits(self):
        networks, snapshot, discovery = make_state(
            members={
                "bridge100": {"vmenet0", "vmenet2"},
                "bridge101": {"vmenet1"},
            }
        )

        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "WAIT")
        self.assertIn("vmenet2", result.reason)

    def test_unknown_additional_mac_on_confirmed_vmenet_is_not_a_conflict(self):
        networks, snapshot, discovery = make_state(
            fdb={
                "bridge100": [
                    fdb_entry(),
                    fdb_entry(mac="00:00:5e:00:01:14"),
                ],
                "bridge101": [],
            }
        )

        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "ADD")

    def test_nonmember_fdb_port_for_another_uuid_blocks_target_bridge(self):
        networks, snapshot, discovery = make_state(
            networks={UUID_A: {MAC_A}, UUID_B: {MAC_B}},
            fdb={
                "bridge100": [
                    fdb_entry(),
                    fdb_entry(mac=MAC_B, port="vmenet9"),
                ],
                "bridge101": [],
            },
            members={"bridge100": {"vmenet0"}, "bridge101": {"vmenet1"}},
        )

        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "BLOCK")
        self.assertIn("FDB ports are not bridge members", result.reason)

    def test_missing_parent_interface_waits(self):
        networks, snapshot, discovery = make_state(interfaces={"vlan2", "bridge100"})

        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "WAIT")
        self.assertIn("parent interface en7 is not present", result.reason)

    def test_incomplete_discovery_waits_even_if_a_match_was_seen(self):
        networks, snapshot, discovery = make_state(errors=["bridge101: FDB read failed"])

        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "WAIT")
        self.assertIn("discovery is incomplete", result.reason)

    def test_duplicate_mac_across_uuids_blocks(self):
        networks, snapshot, discovery = make_state(
            networks={UUID_A: {MAC_A}, UUID_B: {MAC_A}}
        )

        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "BLOCK")
        self.assertIn("shared across HostNetUuid", result.reason)

    def test_same_uuid_matching_multiple_bridges_blocks(self):
        networks, snapshot, discovery = make_state(
            fdb={
                "bridge100": [fdb_entry()],
                "bridge101": [fdb_entry(port="vmenet1")],
            }
        )

        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "BLOCK")
        self.assertIn("multiple bridges", result.reason)

    def test_multiple_uuids_matching_one_bridge_blocks(self):
        networks, snapshot, discovery = make_state(
            networks={UUID_A: {MAC_A}, UUID_B: {MAC_B}},
            fdb={
                "bridge100": [fdb_entry(), fdb_entry(MAC_B, "vmenet2")],
                "bridge101": [],
            },
            members={"bridge100": {"vmenet0", "vmenet2"}, "bridge101": set()},
        )

        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "BLOCK")
        self.assertIn("multiple HostNetUuid", result.reason)

    def test_fdb_port_not_listed_as_bridge_member_blocks(self):
        networks, snapshot, discovery = make_state(
            members={"bridge100": set(), "bridge101": {"vmenet1"}}
        )

        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "BLOCK")
        self.assertIn("ports not listed as bridge members", result.reason)

    def test_matching_mac_learned_on_physical_vlan_port_is_not_a_bridge_match(self):
        networks, snapshot, discovery = make_state(
            fdb={
                "bridge100": [fdb_entry(port="vlan2")],
                "bridge101": [],
            },
            members={"bridge100": {"vlan2"}, "bridge101": {"vmenet1"}},
        )

        self.assertEqual(discovery.matches[UUID_A], [])
        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "WAIT")

    def test_vlan_id_mismatch_blocks(self):
        networks, snapshot, discovery = make_state()

        result = MODULE.plan_network(make_config(vlan_id=30), networks, discovery, snapshot)

        self.assertEqual(result.action, "BLOCK")
        self.assertIn("expected 30", result.reason)

    def test_vlan_parent_mismatch_blocks(self):
        networks, snapshot, discovery = make_state()

        result = MODULE.plan_network(make_config(parent="en8"), networks, discovery, snapshot)

        self.assertEqual(result.action, "BLOCK")
        self.assertIn("expected en8", result.reason)

    def test_vlan_already_on_different_bridge_blocks(self):
        networks, snapshot, discovery = make_state(
            members={"bridge100": {"vmenet0"}, "bridge101": {"vmenet1", "vlan2"}}
        )

        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "BLOCK")
        self.assertIn("belongs to bridge101", result.reason)

    def test_vlan_on_multiple_bridges_blocks(self):
        networks, snapshot, discovery = make_state(
            members={
                "bridge100": {"vmenet0", "vlan2"},
                "bridge101": {"vmenet1", "vlan2"},
            }
        )

        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "BLOCK")
        self.assertIn("multiple bridges", result.reason)

    def test_target_bridge_blocks_unexpected_physical_vlan_or_feth_member(self):
        for unexpected_member in ("vlan1", "en7", "feth1"):
            with self.subTest(unexpected_member=unexpected_member):
                networks, snapshot, discovery = make_state(
                    members={
                        "bridge100": {"vmenet0", unexpected_member},
                        "bridge101": {"vmenet1"},
                    }
                )

                result = MODULE.plan_network(
                    make_config(), networks, discovery, snapshot
                )

                self.assertEqual(result.action, "BLOCK")
                self.assertIn(unexpected_member, result.reason)

    def test_planner_does_not_mutate_snapshot_or_networks(self):
        networks, snapshot, discovery = make_state()
        original_networks = copy.deepcopy(networks)
        original_snapshot = copy.deepcopy(snapshot)

        MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(networks, original_networks)
        self.assertEqual(snapshot, original_snapshot)

    def test_mapping_is_recomputed_after_vm_startup(self):
        networks, snapshot, discovery = make_state(fdb={"bridge100": [], "bridge101": []})
        self.assertEqual(
            MODULE.plan_network(make_config(), networks, discovery, snapshot).action,
            "WAIT",
        )

        snapshot.fdb_entries["bridge100"] = [fdb_entry()]
        discovery = MODULE.resolve_discovery(networks, snapshot)
        result = MODULE.plan_network(make_config(), networks, discovery, snapshot)

        self.assertEqual(result.action, "ADD")
        self.assertEqual(result.bridge, "bridge100")

    def test_cli_dry_run_prints_plan_without_executor(self):
        networks, snapshot, _ = make_state()
        config_data = {
            "networks": [
                {
                    "name": "Mgmt-LAN1",
                    "host_net_uuid": UUID_A,
                    "uplink": {"interface": "vlan2", "parent": "en7", "vlan_id": 20},
                }
            ]
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "networks.json"
            config_path.write_text(json.dumps(config_data), encoding="utf-8")
            output = io.StringIO()
            with patch.object(MODULE, "get_vm_networks", return_value=networks), patch.object(
                MODULE, "get_interface_snapshot", return_value=snapshot
            ) as get_snapshot, contextlib.redirect_stdout(output):
                exit_code = MODULE.main(["--config", str(config_path), "--dry-run"])

        self.assertEqual(exit_code, 0)
        self.assertIn("DRY-RUN Mgmt-LAN1: ADD (bridge100)", output.getvalue())
        get_snapshot.assert_called_once_with()

    def test_cli_malformed_host_nic_fails_closed_with_wait(self):
        config_data = {
            "networks": [
                {
                    "name": "Mgmt-LAN1",
                    "host_net_uuid": UUID_A,
                    "uplink": {"interface": "vlan2", "parent": "en7", "vlan_id": 20},
                }
            ]
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "networks.json"
            config_path.write_text(json.dumps(config_data), encoding="utf-8")
            output = io.StringIO()
            with patch.object(
                MODULE,
                "get_vm_networks",
                side_effect=ValueError("invalid Host NIC config"),
            ), patch.object(MODULE, "get_interface_snapshot"), contextlib.redirect_stdout(
                output
            ):
                exit_code = MODULE.main(["--config", str(config_path), "--dry-run"])

        self.assertEqual(exit_code, 2)
        self.assertIn("DRY-RUN Mgmt-LAN1: WAIT", output.getvalue())
        self.assertIn("invalid Host NIC config", output.getvalue())

    def test_cli_dry_run_distinguishes_wait_and_block_exit_codes(self):
        noop_state = make_state(
            members={"bridge100": {"vmenet0", "vlan2"}, "bridge101": {"vmenet1"}}
        )
        wait_state = make_state(fdb={"bridge100": [], "bridge101": []})
        block_state = make_state(
            members={"bridge100": {"vmenet0", "feth1"}, "bridge101": {"vmenet1"}}
        )
        for state, expected_action, expected_code in (
            (noop_state, "NOOP", 0),
            (wait_state, "WAIT", 2),
            (block_state, "BLOCK", 3),
        ):
            with self.subTest(expected_action=expected_action):
                output = io.StringIO()
                with patch.object(
                    MODULE, "load_network_config", return_value=[make_config()]
                ), patch.object(
                    MODULE, "read_planning_state", return_value=state
                ), contextlib.redirect_stdout(output):
                    exit_code = MODULE.main(
                        ["--config", "ignored.json", "--dry-run"]
                    )

                self.assertEqual(exit_code, expected_code)
                self.assertIn(f"DRY-RUN Mgmt-LAN1: {expected_action}", output.getvalue())


if __name__ == "__main__":
    unittest.main()
