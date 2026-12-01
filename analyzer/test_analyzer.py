import unittest
from strength_checker import check_strength

class TestPasswordMetrics(unittest.TestCase):
    
    def test_weak_password(self):
        """Verifies that common passwords fail corporate rule parameters."""
        result = check_strength("admin123")
        self.assertFalse(result["policy_compliant"])
        self.assertIn("Password should be at least 12 characters long.", result["failed_rules"])
        self.assertIn("Missing at least one uppercase letter (A-Z).", result["failed_rules"])

    def test_strong_passphrase(self):
        """Verifies that strong multi-character passphrases pass successfully."""
        result = check_strength("Secure-Passphrase-2026!")
        self.assertTrue(result["policy_compliant"])
        self.assertEqual(len(result["failed_rules"]), 0)
        self.assertGreaterEqual(result["industry_score_0_to_4"], 3)

if __name__ == "__main__":
    unittest.main()
