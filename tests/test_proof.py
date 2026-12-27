import unittest

from mcp_proof.core.proof import Evidence, Verdict, classify_evidence

PROVEN, LIKELY, INFO = Verdict.PROVEN, Verdict.LIKELY, Verdict.INFO


class ClassifyEvidence(unittest.TestCase):
    def test_every_combination(self):
        expected = {
            # (in probe, on replay, without the attack)
            (True, True, False): PROVEN,
            (False, True, False): PROVEN,
            (True, False, False): LIKELY,
            (False, False, False): INFO,
            # A harmless call had the effect too. It is real, but the attack is
            # not shown to be the cause. Calling this Info once hid a server that
            # leaked the secret on every call.
            (True, True, True): LIKELY,
            (False, True, True): LIKELY,
            (True, False, True): LIKELY,
            (False, False, True): LIKELY,
        }
        for observed, verdict in expected.items():
            with self.subTest(observed):
                self.assertIs(classify_evidence(Evidence(*observed)), verdict)

    def test_detail_text_does_not_influence_the_verdict(self):
        evidence = Evidence(False, False, False, detail="looks very dangerous")
        self.assertIs(classify_evidence(evidence), INFO)


if __name__ == "__main__":
    unittest.main()
