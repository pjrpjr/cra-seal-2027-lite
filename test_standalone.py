import tempfile, unittest
from pathlib import Path
from adapters.eu_cra_sbom_seal import build_sample_cra_package, seal_cra_attestation, verify_cra_bundle

class TestCRAStandalone(unittest.TestCase):
    def test_pass_and_art14_breach_block(self):
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            ok_res = seal_cra_attestation(build_sample_cra_package(), manufacturer_key_dir=tp/"m", assessor_key_dir=tp/"a", deterministic_tsq=True)
            self.assertTrue(ok_res["cra_pass"])
            v_ok, reason = verify_cra_bundle(ok_res["certificate"])
            self.assertTrue(v_ok, reason)
            fail_res = seal_cra_attestation(build_sample_cra_package(fail_mode="art14_24h_breach"), manufacturer_key_dir=tp/"m", assessor_key_dir=tp/"a", deterministic_tsq=True)
            self.assertFalse(fail_res["cra_pass"])
            self.assertIsNone(fail_res["certificate"])

if __name__ == "__main__":
    unittest.main()
