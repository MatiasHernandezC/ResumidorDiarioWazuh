import unittest
import tempfile
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))

from state import AlertState


class TestAlertState(unittest.TestCase):
    """Test alert state management."""

    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.state_file = Path(self.temp_dir.name) / "test_state.json"
        self.alert_state = AlertState(str(self.state_file))

    def tearDown(self):
        """Clean up."""
        self.temp_dir.cleanup()

    def test_no_alert_initially(self):
        """Test that no alert is active initially."""
        self.assertFalse(self.alert_state.is_alert_active("server1", "memory"))

    def test_set_alert_active(self):
        """Test setting alert as active."""
        self.alert_state.set_alert_active("server1", "memory", True)
        self.assertTrue(self.alert_state.is_alert_active("server1", "memory"))

    def test_set_alert_inactive(self):
        """Test setting alert as inactive."""
        self.alert_state.set_alert_active("server1", "memory", True)
        self.alert_state.set_alert_active("server1", "memory", False)
        self.assertFalse(self.alert_state.is_alert_active("server1", "memory"))

    def test_should_send_alert_when_problem_appears(self):
        """Test that alert should be sent when problem first appears."""
        result = self.alert_state.should_send_alert("server1", "memory", True)
        self.assertTrue(result)

    def test_should_not_send_alert_while_problem_persists(self):
        """Test that alert should not be sent while problem persists."""
        self.alert_state.should_send_alert("server1", "memory", True)
        result = self.alert_state.should_send_alert("server1", "memory", True)
        self.assertFalse(result)

    def test_should_send_recovery_alert(self):
        """Test that recovery alert is sent when problem is resolved."""
        self.alert_state.should_send_alert("server1", "memory", True)
        result = self.alert_state.should_send_alert("server1", "memory", False)
        self.assertTrue(result)

    def test_multiple_servers(self):
        """Test handling multiple servers independently."""
        self.alert_state.set_alert_active("server1", "memory", True)
        self.alert_state.set_alert_active("server2", "memory", False)

        self.assertTrue(self.alert_state.is_alert_active("server1", "memory"))
        self.assertFalse(self.alert_state.is_alert_active("server2", "memory"))

    def test_multiple_check_types(self):
        """Test handling multiple check types per server."""
        self.alert_state.set_alert_active("server1", "memory", True)
        self.alert_state.set_alert_active("server1", "disk", True)

        self.assertTrue(self.alert_state.is_alert_active("server1", "memory"))
        self.assertTrue(self.alert_state.is_alert_active("server1", "disk"))

    def test_persistence(self):
        """Test that state persists across instances."""
        self.alert_state.set_alert_active("server1", "memory", True)

        new_instance = AlertState(str(self.state_file))
        self.assertTrue(new_instance.is_alert_active("server1", "memory"))

    def test_get_summary(self):
        """Test getting summary of active alerts."""
        self.alert_state.set_alert_active("server1", "memory", True)
        self.alert_state.set_alert_active("server1", "disk", True)
        self.alert_state.set_alert_active("server2", "memory", True)

        summary = self.alert_state.get_summary()
        self.assertIn("server1", summary)
        self.assertIn("server2", summary)
        self.assertEqual(len(summary["server1"]), 2)
        self.assertEqual(len(summary["server2"]), 1)


if __name__ == "__main__":
    unittest.main()
