import unittest

from engines.risk_correlator import calculate_risk_score, risk_level


class RiskScoreTests(unittest.TestCase):
    def test_quiet_configuration_risk_is_capped_at_medium(self):
        findings = [{"severity": "high"} for _ in range(8)]
        score = calculate_risk_score(findings, has_recent_exec=False)

        self.assertEqual(score, 45)
        self.assertEqual(risk_level(score), "MEDIUM")

    def test_recent_exec_event_is_critical_even_without_policy_findings(self):
        score = calculate_risk_score([], has_recent_exec=True)

        self.assertEqual(score, 75)
        self.assertEqual(risk_level(score), "CRITICAL")

    def test_score_never_exceeds_one_hundred(self):
        findings = [{"severity": "high"} for _ in range(20)]

        self.assertEqual(calculate_risk_score(findings, has_recent_exec=True), 100)


if __name__ == "__main__":
    unittest.main()
