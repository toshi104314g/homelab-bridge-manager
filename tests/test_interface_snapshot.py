import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "homelab-bridge-manager.py"
SPEC = importlib.util.spec_from_file_location("homelab_bridge_manager", SCRIPT_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


SAMPLE_IFCONFIG = """\
bridge100: flags=8a63<UP,BROADCAST,RUNNING> mtu 1500
\tmember: vmenet0 flags=3<LEARNING,DISCOVER>
\tmember: vlan2 flags=3<LEARNING,DISCOVER>
\tAddress cache:
\t\t02:00:00:00:00:02 Vlan1 vmenet0 644 flags=0<>
vlan2: flags=8843<UP,BROADCAST,RUNNING> mtu 1500
\tvlan: 20 parent interface: en7
en7: flags=8843<UP,BROADCAST,RUNNING> mtu 1500
"""


class InterfaceSnapshotTests(unittest.TestCase):
    def test_parses_fdb_entry_details(self):
        entries = MODULE.parse_fdb_entries(
            "02:00:00:00:00:02 Vlan1 vmenet0 644 flags=0<>\n"
            "aa:bb:cc:dd:ee:ff Vlan20 vlan2 static flags=0<STATIC>\n"
            "aa:bb:cc:dd:ee:02 Vlan1 vmenet1 0 flags=0<>\n"
            "aa:bb:cc:dd:ee:03 Vlan1 vmenet2 300 flags=0<STATIC>"
        )

        self.assertEqual(
            entries,
            [
                MODULE.FdbEntry("02:00:00:00:00:02", 1, "vmenet0", 644),
                MODULE.FdbEntry("aa:bb:cc:dd:ee:ff", 20, "vlan2", 0, True),
                MODULE.FdbEntry("aa:bb:cc:dd:ee:02", 1, "vmenet1", 0, False),
                MODULE.FdbEntry("aa:bb:cc:dd:ee:03", 1, "vmenet2", 300, True),
            ],
        )
        self.assertTrue(MODULE.is_live_fdb_entry(entries[0]))
        self.assertFalse(MODULE.is_live_fdb_entry(entries[1]))
        self.assertFalse(MODULE.is_live_fdb_entry(entries[2]))
        self.assertFalse(MODULE.is_live_fdb_entry(entries[3]))

    def test_short_fdb_mac_octets_match_canonical_inventory_and_plan_add(self):
        interface_output = SAMPLE_IFCONFIG.replace(
            "\tmember: vlan2 flags=3<LEARNING,DISCOVER>\n", ""
        )
        with patch.object(
            MODULE,
            "ifconfig",
            side_effect=[interface_output, "2:0:Ab:c:0:2 Vlan1 vmenet0 644 flags=0<>"],
        ):
            snapshot = MODULE.get_interface_snapshot()

        uuid = "12345678-1234-1234-1234-123456789ABC"
        networks = {uuid: {"02:00:ab:0c:00:02"}}
        config = MODULE.NetworkConfig("Lab", uuid, "vlan2", "en7", 20)
        discovery = MODULE.resolve_discovery(networks, snapshot)
        result = MODULE.plan_network(config, networks, discovery, snapshot)

        self.assertEqual(snapshot.errors, [])
        self.assertEqual(
            snapshot.fdb_entries["bridge100"],
            [MODULE.FdbEntry("02:00:ab:0c:00:02", 1, "vmenet0", 644)],
        )
        self.assertEqual((result.action, result.bridge), ("ADD", "bridge100"))

    def test_parses_bridge_members_and_vlan_parent(self):
        snapshot = MODULE.parse_interface_snapshot(SAMPLE_IFCONFIG)

        self.assertEqual(
            MODULE.parse_bridge_members(SAMPLE_IFCONFIG.split("vlan2:")[0]),
            {"vmenet0", "vlan2"},
        )
        self.assertEqual(snapshot.vlans["vlan2"], MODULE.VlanInfo(20, "en7"))
        self.assertEqual(snapshot.bridge_members["bridge100"], {"vmenet0", "vlan2"})
        self.assertEqual(snapshot.fdb_entries["bridge100"], [])
        self.assertEqual(snapshot.errors, [])

    def test_snapshot_reads_interface_structure_then_each_bridge_fdb(self):
        with patch.object(
            MODULE,
            "ifconfig",
            side_effect=[
                SAMPLE_IFCONFIG,
                "02:00:00:00:00:02 Vlan1 vmenet0 644 flags=0<>",
            ],
        ) as ifconfig:
            snapshot = MODULE.get_interface_snapshot()

        self.assertEqual(
            [call.args for call in ifconfig.call_args_list],
            [("-a",), ("bridge100", "addr")],
        )
        self.assertIn("vlan2", snapshot.interfaces)
        self.assertEqual(
            snapshot.fdb_entries["bridge100"],
            [MODULE.FdbEntry("02:00:00:00:00:02", 1, "vmenet0", 644)],
        )

    def test_bridge_fdb_command_failure_marks_snapshot_incomplete(self):
        with patch.object(
            MODULE,
            "ifconfig",
            side_effect=[
                "bridge100: flags=8a63<UP,BROADCAST,RUNNING> mtu 1500\n",
                MODULE.subprocess.CalledProcessError(1, ["ifconfig"]),
            ],
        ):
            snapshot = MODULE.get_interface_snapshot()

        self.assertIn("bridge100: could not read FDB", snapshot.errors[0])

    def test_malformed_fdb_entry_marks_snapshot_incomplete(self):
        with patch.object(
            MODULE,
            "ifconfig",
            side_effect=[
                "bridge100: flags=8a63<UP,BROADCAST,RUNNING> mtu 1500\n",
                "aa:bb:cc:dd:ee:01 Vlan1 vmenet0 unknown flags=0<>",
            ],
        ):
            snapshot = MODULE.get_interface_snapshot()

        self.assertIn("bridge100: could not parse FDB entry", snapshot.errors[0])

    def test_malformed_short_mac_fdb_entry_marks_snapshot_incomplete(self):
        with patch.object(
            MODULE,
            "ifconfig",
            side_effect=[
                "bridge100: flags=8a63<UP,BROADCAST,RUNNING> mtu 1500\n",
                "2:0:ab:c:0:2 Vlan1 vmenet0 unknown flags=0<>",
            ],
        ):
            snapshot = MODULE.get_interface_snapshot()

        self.assertIn("bridge100: could not parse FDB entry", snapshot.errors[0])

    def test_invalid_fdb_lines_prevent_add_even_with_valid_match(self):
        interface_output = SAMPLE_IFCONFIG.replace(
            "\tmember: vlan2 flags=3<LEARNING,DISCOVER>\n", ""
        )
        uuid = "12345678-1234-1234-1234-123456789ABC"
        networks = {uuid: {"02:00:ab:0c:00:02"}}
        config = MODULE.NetworkConfig("Lab", uuid, "vlan2", "en7", 20)
        invalid_macs = (
            "002:00:ab:0c:00:02",
            "02:00:ag:0c:00:02",
            "02:00:ab:0c:00",
            "02:00:ab:0c:00:02:ff",
            "02::ab:0c:00:02",
            "-2:00:ab:0c:00:02",
            "invalid",
        )
        for invalid_mac in invalid_macs:
            with self.subTest(mac=invalid_mac), patch.object(
                MODULE,
                "ifconfig",
                side_effect=[
                    interface_output,
                    "2:0:ab:c:0:2 Vlan1 vmenet0 644 flags=0<>\n"
                    f"{invalid_mac} Vlan1 vmenet0 644 flags=0<>",
                ],
            ):
                snapshot = MODULE.get_interface_snapshot()
                discovery = MODULE.resolve_discovery(networks, snapshot)
                result = MODULE.plan_network(config, networks, discovery, snapshot)
                self.assertIn("could not parse FDB entry", snapshot.errors[0])
                self.assertEqual(result.action, "WAIT")

    def test_normalized_duplicate_mac_on_different_ports_prevents_add(self):
        interface_output = SAMPLE_IFCONFIG.replace(
            "\tmember: vlan2 flags=3<LEARNING,DISCOVER>\n", ""
        ).replace(
            "\tmember: vmenet0 flags=3<LEARNING,DISCOVER>\n",
            "\tmember: vmenet0 flags=3<LEARNING,DISCOVER>\n"
            "\tmember: vmenet1 flags=3<LEARNING,DISCOVER>\n",
        )
        with patch.object(
            MODULE,
            "ifconfig",
            side_effect=[
                interface_output,
                "2:0:Ab:c:0:2 Vlan1 vmenet0 644 flags=0<>\n"
                "02:00:ab:0c:00:02 Vlan1 vmenet1 644 flags=0<>",
            ],
        ):
            snapshot = MODULE.get_interface_snapshot()

        uuid = "12345678-1234-1234-1234-123456789ABC"
        networks = {uuid: {"02:00:ab:0c:00:02"}}
        config = MODULE.NetworkConfig("Lab", uuid, "vlan2", "en7", 20)
        discovery = MODULE.resolve_discovery(networks, snapshot)
        result = MODULE.plan_network(config, networks, discovery, snapshot)
        self.assertIn("duplicate FDB MAC 02:00:ab:0c:00:02", snapshot.errors[0])
        self.assertEqual(result.action, "WAIT")

    def plan_two_bridges(self, extra_fdb100="", extra_fdb101=""):
        interface_output = "".join(
            f"bridge{100 + index}: flags=8a63<UP,BROADCAST,RUNNING> mtu 1500\n"
            f"\tmember: vmenet{index} flags=3<LEARNING,DISCOVER>\n"
            f"\tmember: vlan{index} flags=3<LEARNING,DISCOVER>\n"
            f"vlan{index}: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n"
            f"\tvlan: {20 + index} parent interface: en7\n"
            for index in range(2)
        ) + "en7: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n"
        uuids = [
            "12345678-1234-1234-1234-123456789AB0",
            "12345678-1234-1234-1234-123456789AB1",
        ]
        networks = {uuid: {f"02:00:00:00:00:0{i}"} for i, uuid in enumerate(uuids)}
        configs = [
            MODULE.NetworkConfig(f"net{i}", uuid, f"vlan{i}", "en7", 20 + i)
            for i, uuid in enumerate(uuids)
        ]
        with patch.object(
            MODULE,
            "ifconfig",
            side_effect=[
                interface_output,
                f"2:0:0:0:0:0 Vlan1 vmenet0 644 flags=0<>\n{extra_fdb100}",
                f"2:0:0:0:0:1 Vlan1 vmenet1 644 flags=0<>\n{extra_fdb101}",
            ],
        ):
            snapshot = MODULE.get_interface_snapshot()
        discovery = MODULE.resolve_discovery(networks, snapshot)
        actions = [
            MODULE.plan_network(config, networks, discovery, snapshot).action
            for config in configs
        ]
        return actions, discovery.errors

    def test_external_mac_in_separate_bridges_and_vlans_is_not_a_duplicate(self):
        actions, errors = self.plan_two_bridges(
            "0:a0:de:0:0:1 Vlan1 vlan0 1141 flags=0<>\n"
            "0:a0:de:0:0:1 Vlan2 vmenet0 1141 flags=0<>",
            "0:a0:de:0:0:1 Vlan1 vlan1 1120 flags=0<>",
        )

        self.assertEqual(errors, [])
        self.assertEqual(actions, ["NOOP", "NOOP"])

    def test_vm_mac_in_multiple_locations_prevents_add_or_noop(self):
        cases = {
            "other bridge uplink": (
                "",
                "2:0:0:0:0:0 Vlan1 vlan1 1120 flags=0<>",
                ["WAIT", "WAIT"],
            ),
            "other bridge static": (
                "",
                "2:0:0:0:0:0 Vlan2 vmenet1 static flags=0<STATIC>",
                ["WAIT", "WAIT"],
            ),
            "other VLAN on same bridge": (
                "2:0:0:0:0:0 Vlan2 vlan0 1120 flags=0<>",
                "",
                ["WAIT", "WAIT"],
            ),
            "live on another vmenet": (
                "",
                "2:0:0:0:0:0 Vlan1 vmenet1 1120 flags=0<>",
                ["BLOCK", "BLOCK"],
            ),
        }
        for name, (fdb100, fdb101, expected) in cases.items():
            with self.subTest(name):
                actions, errors = self.plan_two_bridges(fdb100, fdb101)

                self.assertIn("duplicate VM FDB MAC 02:00:00:00:00:00", errors[0])
                self.assertEqual(actions, expected)

    def test_repeated_fdb_mac_on_same_port_is_not_a_duplicate(self):
        with patch.object(
            MODULE,
            "ifconfig",
            side_effect=[
                "bridge100: flags=8a63<UP,BROADCAST,RUNNING> mtu 1500\n",
                "2:0:ab:c:0:2 Vlan1 vmenet0 644 flags=0<>\n"
                "02:00:ab:0c:00:02 Vlan20 vmenet0 644 flags=0<>\n\n",
            ],
        ):
            snapshot = MODULE.get_interface_snapshot()

        self.assertEqual(snapshot.errors, [])


if __name__ == "__main__":
    unittest.main()
