import hashlib
import json
import os
import tempfile
import unittest

from x360.pipeline import Pipeline, StageNotBuilt


class PipelineTest(unittest.TestCase):
    def test_verify_hashes_extracted_xex_not_disc(self):
        with tempfile.TemporaryDirectory() as tmp:
            dump = os.path.join(tmp, "game.iso")
            with open(dump, "wb") as f:
                f.write(b"whole disc image bytes")
            work = os.path.join(tmp, "work")
            os.makedirs(os.path.join(work, "extracted"))
            xex = b"XEX2 executable bytes"
            with open(os.path.join(work, "extracted", "default.xex"),
                      "wb") as f:
                f.write(xex)
            profile = os.path.join(tmp, "profile.json")
            with open(profile, "w") as f:
                json.dump({"title": "T", "furthest_stage": "lift",
                           "xex_sha256": hashlib.sha256(xex).hexdigest()}, f)
            pipe = Pipeline(dump, profile, work)
            pipe.state["facts"]["dump"] = {"kind": "xgd-image"}
            pipe.stage_verify()  # must not raise
            self.assertEqual(pipe.state["facts"]["sha256"],
                             hashlib.sha256(xex).hexdigest())

    def test_resume_state_reset_for_different_dump(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = os.path.join(tmp, "work")
            dump_a = os.path.join(tmp, "a.iso")
            dump_b = os.path.join(tmp, "b.iso")
            for path, data in ((dump_a, b"a"), (dump_b, b"bb")):
                with open(path, "wb") as f:
                    f.write(data)
            pipe = Pipeline(dump_a, None, work)
            pipe.state["done"] = ["inspect", "extract"]
            pipe._save_state()
            again = Pipeline(dump_a, None, work)
            self.assertEqual(again.state["done"], ["inspect", "extract"])
            other = Pipeline(dump_b, None, work)
            self.assertEqual(other.state["done"], [])


if __name__ == "__main__":
    unittest.main()
