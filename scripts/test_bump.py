import io
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import bump

ROOT = Path(__file__).resolve().parents[1]
GIT_ENV = {
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_SYSTEM": os.devnull,
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.com",
}

SPIFFE_BUMP = ("cz", "--config", "spiffe/.cz.toml", "bump", "--yes", "--increment", "PATCH")
SPIFFE_MINOR_BUMP = (*SPIFFE_BUMP[:-1], "MINOR")
PUSH = ("git", "push", "origin", "main", "--follow-tags")


class BumpTests(unittest.TestCase):
    def setUp(self):
        # bump.py resolves sub-module configs relative to the repo root.
        cwd = os.getcwd()
        os.chdir(ROOT)
        self.addCleanup(os.chdir, cwd)

    def run_main(self, exit_code, stderr, output, spiffe_log="", ahead="0"):
        responses = {
            ("git", "config", "--local", "user.email", "action@github.com"): (0, "", ""),
            ("git", "config", "--local", "user.name", "GitHub Action"): (0, "", ""),
            ("git", "status", "--porcelain"): (0, "", ""),
            ("git", "pull", "origin", "main"): (0, "", ""),
            ("cz", "changelog", "--dry-run"): (0, "## Unreleased\n\n- ci: update CI", ""),
            ("cz", "bump", "--changelog", "--yes"): (exit_code, "", stderr),
            ("git", "describe", "--tags", "--abbrev=0", "--match", "spiffe/v*"): (
                0,
                "spiffe/v0.1.0",
                "",
            ),
            ("git", "log", "--format=%s%n%b%x00", "spiffe/v0.1.0..HEAD", "--", "spiffe/"): (
                0,
                spiffe_log,
                "",
            ),
            SPIFFE_BUMP: (0, "bump: spiffe 0.1.0 → 0.1.1", ""),
            SPIFFE_MINOR_BUMP: (0, "", ""),
            ("git", "rev-list", "--count", "origin/main..HEAD"): (0, ahead, ""),
            PUSH: (0, "", ""),
            ("git", "push", "origin", "--tags"): (0, "", ""),
        }
        calls = []

        def run_command(cmd):
            calls.append(tuple(cmd))
            return responses[tuple(cmd)]

        with patch.object(bump, "run_command", side_effect=run_command):
            with redirect_stdout(output):
                bump.main()
        return calls

    def test_no_commits_to_bump_skips_the_root(self):
        output = io.StringIO()
        calls = self.run_main(21, "[NO_COMMITS_TO_BUMP]", output)
        self.assertIn("No release-worthy commits. Skipping root bump.", output.getvalue())
        self.assertIn("No releasable changes in spiffe. Skipping its bump.", output.getvalue())
        self.assertIn("Nothing to push.", output.getvalue())
        self.assertNotIn(SPIFFE_BUMP, calls)
        self.assertNotIn(PUSH, calls)

    def test_no_commits_to_bump_still_tags_a_pending_spiffe_release(self):
        output = io.StringIO()
        calls = self.run_main(
            21,
            "[NO_COMMITS_TO_BUMP]",
            output,
            spiffe_log="fix(spiffe): refresh the SVID before expiry\n\x00",
            ahead="1",
        )
        self.assertIn("No release-worthy commits. Skipping root bump.", output.getvalue())
        self.assertIn(SPIFFE_BUMP, calls)
        self.assertIn(PUSH, calls)
        self.assertIn("Successfully completed version bump", output.getvalue())

    def test_breaking_spiffe_changes_bump_the_minor_version(self):
        for message in (
            "build!: require Go 1.26\n\x00",
            "ci(spiffe)!: remove support for the previous runner\n\x00",
            "chore: update the defaults\nBREAKING CHANGE: old configs no longer work\n\x00",
            "chore: update the defaults\nBREAKING-CHANGE: old configs no longer work\n\x00",
            "chore: update the defaults\nBREAKING CHANGE(spiffe): old configs no longer work\n\x00",
        ):
            with self.subTest(message=message):
                output = io.StringIO()
                calls = self.run_main(21, "[NO_COMMITS_TO_BUMP]", output, spiffe_log=message)
                self.assertIn(SPIFFE_MINOR_BUMP, calls)

    def test_non_breaking_build_and_chore_do_not_release_spiffe(self):
        for message in ("build: update CI images\n\x00", "chore: tidy the config\n\x00"):
            with self.subTest(message=message):
                output = io.StringIO()
                self.run_main(21, "[NO_COMMITS_TO_BUMP]", output, spiffe_log=message)
                self.assertIn("No releasable changes in spiffe. Skipping its bump.", output.getvalue())

    def test_other_bump_failures_are_fatal(self):
        for exit_code, stderr in ((3, "[NO_COMMITS_FOUND]"), (7, "[BUMP_TAG_FAILED]")):
            with self.subTest(exit_code=exit_code):
                output = io.StringIO()
                with self.assertRaises(SystemExit) as error:
                    self.run_main(exit_code, stderr, output)
                self.assertEqual(error.exception.code, 1)
                self.assertIn(f"Failed to bump version: {stderr}", output.getvalue())


@unittest.skipUnless(shutil.which("cz"), "commitizen is not installed")
class SpiffeOnlyReleaseTests(unittest.TestCase):
    """Runs bump.main() against a real git history and a bare origin."""

    def git(self, *args, cwd):
        result = subprocess.run(["git", *args], cwd=cwd, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def commit(self, path, subject, cwd):
        (cwd / path).parent.mkdir(parents=True, exist_ok=True)
        with open(cwd / path, "a") as f:
            f.write(subject + "\n")
        self.git("add", ".", cwd=cwd)
        self.git("commit", "-q", "-m", subject, cwd=cwd)

    def test_pending_spiffe_release_is_tagged_when_the_root_has_nothing_to_bump(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, GIT_ENV):
            origin = Path(directory) / "origin.git"
            work = Path(directory) / "work"
            self.git("init", "-q", "--bare", "-b", "main", str(origin), cwd=directory)
            self.git("clone", "-q", str(origin), str(work), cwd=directory)
            self.git("checkout", "-q", "-b", "main", cwd=work)

            for config in (".cz.toml", "spiffe/.cz.toml", "scripts/changelog.md.j2"):
                (work / config).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / config, work / config)
            root_config = (work / ".cz.toml").read_text()
            spiffe_version = bump.submodule_version(str(work / "spiffe"))

            # spiffe has a releasing commit after its last tag; the root tag
            # already covers it, and only a ci commit follows.
            self.commit("README.md", "feat: initial", cwd=work)
            self.git("tag", f"spiffe/v{spiffe_version}", cwd=work)
            self.commit("spiffe/source.go", "fix(spiffe): refresh the SVID before expiry", cwd=work)
            root_version = bump.submodule_version(str(work))
            self.git("tag", f"v{root_version}", cwd=work)
            self.commit(".github/ci.yml", "ci: update CI", cwd=work)
            self.git("push", "-q", "origin", "main", "--tags", cwd=work)

            output = io.StringIO()
            cwd = os.getcwd()
            os.chdir(work)
            try:
                with redirect_stdout(output):
                    bump.main()
            finally:
                os.chdir(cwd)

            self.assertIn("No release-worthy commits. Skipping root bump.", output.getvalue())
            major, minor, patch_ = spiffe_version.split(".")
            expected_tag = f"spiffe/v{major}.{minor}.{int(patch_) + 1}"
            remote_tags = self.git("ls-remote", "--tags", str(origin), cwd=work)
            self.assertIn(f"refs/tags/{expected_tag}", remote_tags)
            self.assertEqual(remote_tags.count("refs/tags/v"), 1)
            self.assertEqual((work / ".cz.toml").read_text(), root_config)
            self.assertEqual(
                self.git("log", "-1", "--format=%s", "origin/main", cwd=work),
                f"bump: spiffe {spiffe_version} → {expected_tag.split('/v')[1]}",
            )


if __name__ == "__main__":
    unittest.main()
