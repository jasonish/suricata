"""Cleanup of a control test must preserve its original failure."""
import subprocess
import unittest
from unittest.mock import Mock, call

from control_replay import stop_replay


class ControlReplayTests(unittest.TestCase):
    def test_finished_child_is_left_alone(self):
        child = Mock()
        child.poll.return_value = 1
        stop_replay(child)
        self.assertEqual(child.method_calls, [call.poll()])

    def test_normal_exit_after_termination(self):
        child = Mock()
        child.poll.return_value = None
        stop_replay(child)
        self.assertEqual(child.method_calls, [call.poll(), call.terminate(), call.wait(20)])

    def test_timeout_on_cleanup_preserves_failed_command(self):
        child = Mock()
        child.poll.return_value = None
        child.wait.side_effect = [subprocess.TimeoutExpired("suricata", 20), -9]
        with self.assertRaisesRegex(TimeoutError, "reload-tenants"):
            try:
                raise TimeoutError("reload-tenants")
            finally:
                stop_replay(child)
        self.assertEqual(child.method_calls, [
            call.poll(), call.terminate(), call.wait(20), call.kill(), call.wait(),
        ])


if __name__ == "__main__":
    unittest.main()
