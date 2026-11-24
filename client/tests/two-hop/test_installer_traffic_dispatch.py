import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

import installer_traffic_acceptance as fixture


class InstallerTrafficDispatchTest(unittest.TestCase):
    def test_installed_app_openvpn_never_parses_or_starts_a_second_native_tunnel(self):
        health = {"pairId": "test-pair"}
        saved = {"containers": [{"container": "amnezia-openvpn", "twoHopHealth": health}]}
        # Deliberately no WG/AWG/native-profile material: the app exclusively
        # owns the device keys and tunnel in this mode.
        result = subprocess.CompletedProcess([], 0, json.dumps(saved).encode())
        with patch.dict(os.environ, {"AMNEZIA_TWO_HOP_INSTALL_APP": "1"}), \
                patch.object(sys, "argv", ["fixture", "client", "exit", "resolver", "entry"]), \
                patch.object(fixture, "wait_for_profile") as wait, \
                patch.object(fixture, "call", return_value=result) as call, \
                patch.object(fixture, "app_acceptance") as acceptance:
            fixture.main()
            wait.assert_called_once_with("client")
            acceptance.assert_called_once_with("client", "exit", health, "resolver", "entry")
            call.assert_called_once_with(["exec", "client", "cat", "/run/two-hop-fixture/profile.json"])

    def test_non_app_openvpn_remains_explicitly_unsupported(self):
        saved = {"containers": [{"container": "amnezia-openvpn", "twoHopHealth": {}}]}
        result = subprocess.CompletedProcess([], 0, json.dumps(saved).encode())
        with patch.dict(os.environ, {"AMNEZIA_TWO_HOP_INSTALL_APP": "0"}), \
                patch.object(sys, "argv", ["fixture", "client", "exit", "resolver"]), \
                patch.object(fixture, "wait_for_profile"), \
                patch.object(fixture, "call", return_value=result) as call, \
                self.assertRaises(AssertionError):
            fixture.main()
        self.assertEqual(call.call_count, 1)
