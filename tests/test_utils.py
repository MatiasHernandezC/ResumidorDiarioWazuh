import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from utils import (
    calculate_percentage,
    parse_memory,
    parse_disk,
    parse_load_average,
    parse_uptime,
)


class TestCalculatePercentage(unittest.TestCase):
    """Test percentage calculation."""

    def test_basic_percentage(self):
        """Test basic percentage calculation."""
        self.assertEqual(calculate_percentage(50, 100), 50.0)

    def test_zero_total(self):
        """Test with zero total."""
        self.assertEqual(calculate_percentage(10, 0), 0.0)

    def test_full_percentage(self):
        """Test 100% scenario."""
        self.assertEqual(calculate_percentage(100, 100), 100.0)


class TestParseMemory(unittest.TestCase):
    """Test memory parsing."""

    def test_parse_memory_valid(self):
        """Test parsing valid memory output."""
        output = """total        used        free      shared  buff/cache   available
Mem:               7872        2048        1024         256        4800        5120"""

        total, used = parse_memory(output)
        self.assertEqual(total, 7872)
        self.assertEqual(used, 2048)

    def test_parse_memory_invalid(self):
        """Test parsing invalid memory output."""
        with self.assertRaises(ValueError):
            parse_memory("invalid output")


class TestParseDisk(unittest.TestCase):
    """Test disk parsing."""

    def test_parse_disk_valid(self):
        """Test parsing valid disk output."""
        output = """Filesystem         1024-blocks    Used Available Capacity Mounted on
/dev/sda1             102400      51200     51200      50% /"""

        total, used = parse_disk(output)
        self.assertEqual(total, 102400)
        self.assertEqual(used, 51200)

    def test_parse_disk_invalid(self):
        """Test parsing invalid disk output."""
        with self.assertRaises(ValueError):
            parse_disk("invalid output")


class TestParseLoadAverage(unittest.TestCase):
    """Test load average parsing."""

    def test_parse_load_average_proc(self):
        """Test parsing /proc/loadavg format."""
        output = "2.45 1.89 1.20 3/256 12345"
        load = parse_load_average(output)
        self.assertEqual(load, 2.45)

    def test_parse_load_average_uptime(self):
        """Test parsing uptime format."""
        output = "14:30 up 2:45, 3 users, load average: 2.45, 1.89, 1.20"
        load = parse_load_average(output)
        self.assertEqual(load, 2.45)


class TestParseUptime(unittest.TestCase):
    """Test uptime parsing."""

    def test_parse_uptime_days(self):
        """Test parsing uptime with days."""
        output = "up 2 days, 3 hours, 45 minutes"
        minutes = parse_uptime(output)
        expected = 2 * 24 * 60 + 3 * 60 + 45
        self.assertEqual(minutes, expected)

    def test_parse_uptime_hours(self):
        """Test parsing uptime with only hours."""
        output = "up 3 hours, 45 minutes"
        minutes = parse_uptime(output)
        expected = 3 * 60 + 45
        self.assertEqual(minutes, expected)

    def test_parse_uptime_minutes(self):
        """Test parsing uptime with only minutes."""
        output = "up 45 minutes"
        minutes = parse_uptime(output)
        self.assertEqual(minutes, 45)


if __name__ == "__main__":
    unittest.main()
