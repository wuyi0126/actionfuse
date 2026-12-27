"""Tests for the PLG `actionfuse-scan` GitHub Action entrypoint."""

import os
import tempfile
import unittest

from action_entrypoint import run_action

EXAMPLES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples")


class TestGitHubActionEntrypoint(unittest.TestCase):
    def test_action_writes_github_output_and_summary_and_fails_on_critical(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_file = os.path.join(tmp, "github_output.txt")
            sum_file = os.path.join(tmp, "step_summary.md")
            env = {
                "INPUT_PATH": EXAMPLES_DIR,
                "INPUT_FAIL_ON_CRITICAL": "true",
                "INPUT_COMMENT_PR": "false",
                "GITHUB_OUTPUT": out_file,
                "GITHUB_STEP_SUMMARY": sum_file,
            }
            code = run_action(env)
            self.assertEqual(code, 2)

            with open(out_file, "r", encoding="utf-8") as fh:
                outputs = fh.read()
            self.assertIn("risk_score=100", outputs)
            self.assertIn("critical_count=", outputs)

            with open(sum_file, "r", encoding="utf-8") as fh:
                summary = fh.read()
            self.assertIn("ActionFuse Runaway CI Bill Audit", summary)
            self.assertIn("Auto-Patched Safe YAML", summary)
            self.assertIn("deploy-prod.yml", summary)

    def test_action_passes_on_hardened_workflow(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_file = os.path.join(tmp, "github_output.txt")
            env = {
                "INPUT_PATH": os.path.join(EXAMPLES_DIR, "safe_prod_deploy.yml"),
                "INPUT_FAIL_ON_CRITICAL": "true",
                "INPUT_COMMENT_PR": "false",
                "GITHUB_OUTPUT": out_file,
            }
            code = run_action(env)
            self.assertEqual(code, 0)
            with open(out_file, "r", encoding="utf-8") as fh:
                outputs = fh.read()
            self.assertIn("risk_score=0", outputs)
            self.assertIn("critical_count=0", outputs)


if __name__ == "__main__":
    unittest.main()
