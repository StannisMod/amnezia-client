from types import SimpleNamespace
import unittest
from unittest.mock import patch

import installer_diagnostic_acceptance as gate


class DiagnosticFaultGateTest(unittest.TestCase):
    def exercise(self, fail=None):
        commands = []
        def call(args, **_):
            commands.append(args)
            return SimpleNamespace(returncode=int(args[-1].endswith("client-failed")),
                                   stdout=b"one-owned-exit\n")
        def wait(predicate, category, *args):
            if category == fail:
                raise RuntimeError("simulated_observer_failure")
            self.assertTrue(predicate())
        with patch.object(gate.sys, "argv", ["gate", "client", "entry", "exit"]), \
                patch.object(gate, "call", side_effect=call), \
                patch.object(gate, "wait", side_effect=wait), \
                patch.object(gate.time, "sleep"), patch("builtins.print"):
            try:
                gate.main()
            except RuntimeError:
                if fail is None:
                    raise
        return commands

    def test_faults_use_disposable_roles_and_are_undone(self):
        commands = self.exercise()
        self.assertTrue(any("SIGSTOP" in cmd for cmd in commands))
        self.assertTrue(any("SIGCONT" in cmd for cmd in commands))
        self.assertTrue(any(cmd[-1] == gate.DNS_DENY for cmd in commands))
        self.assertTrue(any(cmd[-5:] == ["nft", "delete", "table", "inet", "diagnostic_fixture"]
                            for cmd in commands))
        self.assertTrue(any(cmd[:3] == ["exec", "entry", "systemctl"] and "start" in cmd for cmd in commands))

    def test_failed_observation_still_resumes_real_responder(self):
        commands = self.exercise("diagnostic_transit_not_observed")
        self.assertTrue(any("SIGCONT" in cmd for cmd in commands))
        self.assertFalse(any(cmd[-1] == gate.DNS_DENY for cmd in commands))
