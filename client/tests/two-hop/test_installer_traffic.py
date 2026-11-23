import subprocess
import unittest
from unittest.mock import patch

import installer_traffic_acceptance as fixture


class InstallerTrafficWaitTest(unittest.TestCase):
    @staticmethod
    def reply(code=0, output=b""):
        return subprocess.CompletedProcess([], code, output, b"")

    def test_created_then_running_then_profile_is_not_stopped(self):
        with patch.object(fixture, "call", side_effect=[
            self.reply(1), self.reply(output=b"false\n"),
            self.reply(1), self.reply(output=b"true\n"),
            self.reply(),
        ]), patch.object(fixture.time, "sleep"):
            fixture.wait_for_profile("disposable-client")

    def test_disappearing_after_running_fails_promptly(self):
        with patch.object(fixture, "call", side_effect=[
            self.reply(1), self.reply(output=b"true\n"),
            self.reply(1), self.reply(1),
        ]), patch.object(fixture.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, "installer_client_stopped_before_profile"):
                fixture.wait_for_profile("disposable-client")
