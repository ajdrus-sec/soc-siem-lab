import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from monitor import SAMPLE, investigate, read


class Replay(unittest.TestCase):
    def setUp(self):
        self.events, self.dupes = read(SAMPLE)
        self.trace = [e for e in self.events if e["user"] == "noor"]

    def test_sample(self):
        self.assertEqual((len(self.events), self.dupes), (13, 1))
        self.assertEqual([c["rule"] for c in investigate(self.events)],
                         ["AUTH+EDR", "AUTH", "EDR"])

    def test_late_arrival(self):
        self.assertEqual([e["id"] for e in self.trace], ["E02","E04","E08","E09","E10"])
        self.assertEqual(self.trace[2]["time"].hour, 7)

    def test_ticket_does_not_suppress(self):
        self.assertIn("E06", investigate(self.events)[1]["evidence"])

    def test_different_session(self):
        self.trace[-1]["session"] = "S99"
        self.assertEqual([c["rule"] for c in investigate(self.trace)], ["AUTH","EDR"])

    def test_other_user(self):
        self.trace[1]["user"] = "other"
        self.assertEqual(investigate(self.trace[:-1]), [])

    def test_other_device(self):
        self.trace[1]["device"] = "other"
        self.assertEqual(investigate(self.trace[:-1]), [])

    def test_auth_boundary(self):
        self.trace[0]["time"] = self.trace[3]["time"] - timedelta(minutes=5)
        self.assertEqual(len(investigate(self.trace[:-1])), 1)
        self.trace[0]["time"] -= timedelta(seconds=1)
        self.assertEqual(investigate(self.trace[:-1]), [])

    def test_endpoint_boundary(self):
        self.trace[4]["time"] = self.trace[3]["time"] + timedelta(minutes=10)
        self.assertEqual(len(investigate(self.trace)), 1)
        self.trace[4]["time"] += timedelta(seconds=1)
        self.assertEqual(len(investigate(self.trace)), 2)

    def test_success_clears_history(self):
        success = dict(self.trace[3], time=self.trace[1]["time"], id="X")
        self.trace.insert(2, success)
        self.assertEqual(investigate(self.trace[:-1]), [])

    def reject(self, old, new):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "bad.csv"
            path.write_text(SAMPLE.read_text().replace(old, new, 1))
            with self.assertRaises(ValueError):
                read(path)

    def test_conflicting_id(self):
        self.reject("E02,", "E01,")

    def test_missing_offset(self):
        self.reject("07:01:00Z", "07:01:00")

    def test_missing_session(self):
        self.reject(",S72,", ",,")


if __name__ == "__main__":
    unittest.main()
