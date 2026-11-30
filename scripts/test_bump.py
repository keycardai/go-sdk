import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import bump


class BumpTests(unittest.TestCase):
    def run_main(self, exit_code, stderr, output):
        responses = {
            ("git", "config", "--local", "user.email", "action@github.com"): (0, "", ""),
            ("git", "config", "--local", "user.name", "GitHub Action"): (0, "", ""),
            ("git", "status", "--porcelain"): (0, "", ""),
            ("git", "pull", "origin", "main"): (0, "", ""),
            ("cz", "changelog", "--dry-run"): (0, "## Unreleased\n\n- ci: update CI", ""),
            ("cz", "bump", "--changelog", "--yes"): (exit_code, "", stderr),
        }
        with patch.object(bump, "run_command", side_effect=lambda cmd: responses[tuple(cmd)]):
            with redirect_stdout(output):
                bump.main()

    def test_no_commits_to_bump_is_a_noop(self):
        output = io.StringIO()
        self.run_main(21, "[NO_COMMITS_TO_BUMP]", output)
        self.assertIn("No release-worthy commits. Skipping bump.", output.getvalue())

    def test_other_bump_failures_are_fatal(self):
        for exit_code, stderr in ((3, "[NO_COMMITS_FOUND]"), (7, "[BUMP_TAG_FAILED]")):
            with self.subTest(exit_code=exit_code):
                output = io.StringIO()
                with self.assertRaises(SystemExit) as error:
                    self.run_main(exit_code, stderr, output)
                self.assertEqual(error.exception.code, 1)
                self.assertIn(f"Failed to bump version: {stderr}", output.getvalue())
