import unittest
from detect import detect

def ev(sec, code):
    return {"time": f"2026-01-01T09:00:{sec:02d}", "event_id": code, "user": "a", "ip": "10.0.0.1"}

class DetectTest(unittest.TestCase):
    def test_below_threshold(self):
        self.assertEqual(detect([ev(i, 4625) for i in range(4)]), [])

    def test_success_after_brute_force(self):
        alerts = detect([ev(i, 4625) for i in range(5)] + [ev(9, 4624)])
        self.assertEqual([a[0] for a in alerts], ["MEDIUM", "HIGH"])

if __name__ == "__main__":
    unittest.main()
