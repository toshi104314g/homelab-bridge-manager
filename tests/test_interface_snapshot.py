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
\t\t6a:2b:82:7f:3d:a2 Vlan1 vmenet0 644 flags=0<>
vlan2: flags=8843<UP,BROADCAST,RUNNING> mtu 1500
\tvlan: 20 parent interface: en7
en7: flags=8843<UP,BROADCAST,RUNNING> mtu 1500
"""


class InterfaceSnapshotTests(unittest.TestCase):
    def test_parses_fdb_entry_details(self):
        entries = MODULE.parse_fdb_entries(
            "6a:2b:82:7f:3d:a2 Vlan1 vmenet0 644 flags=0<>\n"
            "aa:bb:cc:dd:ee:ff Vlan20 vlan2 static flags=0<STATIC>\n"
            "aa:bb:cc:dd:ee:02 Vlan1 vmenet1 0 flags=0<>\n"
            "aa:bb:cc:dd:ee:03 Vlan1 vmenet2 300 flags=0<STATIC>"
        )

        self.assertEqual(
            entries,
            [
                MODULE.FdbEntry("6a:2b:82:7f:3d:a2", 1, "vmenet0", 644),
                MODULE.FdbEntry("aa:bb:cc:dd:ee:ff", 20, "vlan2", 0, True),
                MODULE.FdbEntry("aa:bb:cc:dd:ee:02", 1, "vmenet1", 0, False),
                MODULE.FdbEntry("aa:bb:cc:dd:ee:03", 1, "vmenet2", 300, True),
            ],
        )
        self.assertTrue(MODULE.is_live_fdb_entry(entries[0]))
        self.assertFalse(MODULE.is_live_fdb_entry(entries[1]))
        self.assertFalse(MODULE.is_live_fdb_entry(entries[2]))
        self.assertFalse(MODULE.is_live_fdb_entry(entries[3]))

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
                "6a:2b:82:7f:3d:a2 Vlan1 vmenet0 644 flags=0<>",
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
            [MODULE.FdbEntry("6a:2b:82:7f:3d:a2", 1, "vmenet0", 644)],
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


if __name__ == "__main__":
    unittest.main()
