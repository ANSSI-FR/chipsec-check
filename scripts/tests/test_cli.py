"""Tests for the command-line interface."""
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from argparse import Namespace

from uefi_policy import cli

DATA = os.path.join(os.path.dirname(__file__), "data")


def run_cli(func, *args, **kw):
    """Invoke a CLI entry point with stdout/stderr captured.

    Returns (returncode, stdout, stderr) so tests can assert on the CLI's
    messages instead of leaking them into the unittest output.
    """
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = func(*args, **kw)
    return rc, out.getvalue(), err.getvalue()


class CheckReviewOverwriteTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self._tmp)
        self.input_path = os.path.join(self._tmp, "dump.json")
        self.policy_path = os.path.join(self._tmp, "policy.json")
        self.review_path = os.path.join(self._tmp, "review.json")
        shutil.copy(os.path.join(DATA, "fwupd_sample.json"), self.input_path)
        with open(self.policy_path, "w", encoding="utf-8") as fh:
            fh.write('{"version": 1, "policy": {}}\n')

    def args(self, review=None, **kw):
        base = dict(
            input=self.input_path,
            format="auto",
            policy=[self.policy_path],
            review=review,
        )
        base.update(kw)
        return Namespace(**base)

    def test_refuses_to_overwrite_existing_review(self):
        sentinel = "# previous review, do not clobber\n"
        with open(self.review_path, "w", encoding="utf-8") as fh:
            fh.write(sentinel)

        rc, out, err = run_cli(cli.cmd_check, self.args(review=self.review_path))

        self.assertEqual(rc, 1)
        self.assertIn("already exists", err)
        with open(self.review_path, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), sentinel)

    def test_no_review_file_when_flag_absent(self):
        # Without --review, check must NOT create an implicit review file.
        rc, out, err = run_cli(cli.cmd_check, self.args(review=None))
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(self.input_path + ".review.json"))

    def test_writes_review_when_file_is_new(self):
        rc, out, err = run_cli(cli.cmd_check, self.args(review=self.review_path))
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(self.review_path))
        # Status messages are on stderr; stdout carries the report only.
        self.assertIn("review file", err)
        self.assertNotIn("review file", out)


class PolicyUpdateDispatchTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self._tmp)
        self.policy_path = os.path.join(self._tmp, "policy.json")
        self.review_path = os.path.join(self._tmp, "review.json")
        with open(self.policy_path, "w", encoding="utf-8") as fh:
            fh.write('{"version": 1, "policy": {}}\n')
        review = {
            "version": 1,
            "review": {
                "hp-x/Foo": {"accept": ["Enable"], "reject": [],
                             "current": "Enable", "unknown": []},
            },
        }
        with open(self.review_path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(review) + "\n")

    def test_policy_update_dispatch(self):
        rc, out, err = run_cli(cli.main, ["policy", "update", "--review",
                                          self.review_path, "--policy",
                                          self.policy_path])
        self.assertEqual(rc, 0)
        self.assertIn("updated 1 entries", err)
        with open(self.policy_path, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(data["policy"]["hp-x/Foo"]["accept"], ["Enable"])


class PolicyReviewTest(unittest.TestCase):
    def test_empty_review_is_noop(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "review.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"version": 1, "review": {}}) + "\n")
            rc, out, err = run_cli(cli.cmd_review, Namespace(review=path))
            self.assertEqual(rc, 0)
            self.assertIn("no options to review", err)

    def test_review_progress_read(self):
        from uefi_policy.policy import review_progress
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "review.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"version": 1,
                                     "progress": "hp-x/Two",
                                     "review": {}}) + "\n")
            self.assertEqual(review_progress(path), "hp-x/Two")

    def test_is_reviewable_skips_wildcard_and_empty(self):
        from uefi_policy.policy import load_review
        from uefi_policy.review import ReviewEdit
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "review.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"version": 1, "review": {
                    "hp-x/Wild": {"accept": [], "reject": [], "wildcard": True},
                    "hp-x/Empty": {"accept": [], "reject": [], "unknown": []},
                    "hp-x/Real": {"accept": [], "reject": [], "unknown": ["A"]},
                }}) + "\n")
            edits = [ReviewEdit.from_review(o) for o in load_review(path)]
            kept = [e for e in edits if e.is_reviewable]
            self.assertEqual([e.path for e in kept], ["hp-x/Real"])


class PolicyShowTest(unittest.TestCase):
    @staticmethod
    def _policy(**kw):
        from uefi_policy.policy import Policy, PolicyEntry
        p = Policy()
        for key, entry in kw.items():
            p.entries[key] = PolicyEntry(**entry)
        return p

    def _sample(self):
        return self._policy(
            **{
                "hp-x/Audio": {"reject": ["Muted"]},
                "hp-x/Secure Boot": {"accept": ["Enable"], "reject": ["Disable"]},
                "hp-x/Bluetooth": {"wildcard": True},
                "hp-x/TPM": {"wildcard": True},
            }
        )

    def test_last_groups_wildcards_at_end(self):
        from uefi_policy.reports import format_policy
        text = format_policy(self._sample(), "last")
        audio = text.index("hp-x/Audio:")
        secure = text.index("hp-x/Secure Boot:")
        bt = text.index("hp-x/Bluetooth:")
        tpm = text.index("hp-x/TPM:")
        self.assertLess(audio, secure)  # normal entries sorted by key
        self.assertLess(audio, bt)      # wildcards grouped after normal
        self.assertLess(bt, tpm)        # wildcards sorted among themselves
        self.assertIn("accept: Enable", text)
        self.assertIn("reject: Disable", text)
        self.assertIn("wildcard: true", text)

    def test_inline_keeps_all_sorted_together(self):
        from uefi_policy.reports import format_policy
        text = format_policy(self._sample(), "inline")
        keys = ["hp-x/Audio:", "hp-x/Bluetooth:", "hp-x/Secure Boot:", "hp-x/TPM:"]
        positions = [text.index(k) for k in keys]
        self.assertEqual(positions, sorted(positions))

    def test_no_omits_wildcards(self):
        from uefi_policy.reports import format_policy
        text = format_policy(self._sample(), "no")
        self.assertNotIn("Bluetooth", text)
        self.assertNotIn("TPM", text)
        self.assertIn("hp-x/Secure Boot:", text)

    def test_show_dispatch(self):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False) as fh:
            json.dump({"version": 1, "policy": {
                "hp-x/Secure Boot": {"accept": ["Enable"], "reject": ["Disable"]},
            }}, fh)
            path = fh.name
        self.addCleanup(os.unlink, path)
        rc, out, err = run_cli(
            cli.cmd_show,
            Namespace(policy=[path], show_wildcards="no", json=None))
        self.assertEqual(rc, 0)
        self.assertIn("hp-x/Secure Boot:", out)

    def test_show_json_writes_ordered_policy_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy_path = os.path.join(tmp, "policy.json")
            with open(policy_path, "w", encoding="utf-8") as fh:
                json.dump({"version": 1, "policy": {
                    "hp-x/Audio": {"reject": ["Muted"]},
                    "hp-x/Secure Boot": {"accept": ["Enable"], "reject": ["Disable"]},
                    "hp-x/Bluetooth": {"wildcard": True},
                    "hp-x/TPM": {"wildcard": True},
                }}, fh)
            out_path = os.path.join(tmp, "out.json")
            rc, out, err = run_cli(
                cli.cmd_show,
                Namespace(policy=[policy_path], show_wildcards="last",
                          json=out_path),
            )
            self.assertEqual(rc, 0)
            self.assertIn("policy JSON written", err)
            self.assertTrue(os.path.exists(out_path))
            with open(out_path, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(data["version"], 1)
            keys = list(data["policy"].keys())
            self.assertEqual(keys, ["hp-x/Audio", "hp-x/Secure Boot",
                                    "hp-x/Bluetooth", "hp-x/TPM"])
            # Values carried over from the policy.
            self.assertEqual(data["policy"]["hp-x/Secure Boot"]["accept"],
                             ["Enable"])
            self.assertTrue(data["policy"]["hp-x/Bluetooth"]["wildcard"])

    def test_show_json_no_omits_wildcards(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy_path = os.path.join(tmp, "policy.json")
            with open(policy_path, "w", encoding="utf-8") as fh:
                json.dump({"version": 1, "policy": {
                    "hp-x/Secure Boot": {"accept": ["Enable"]},
                    "hp-x/TPM": {"wildcard": True},
                }}, fh)
            out_path = os.path.join(tmp, "out.json")
            rc, out, err = run_cli(
                cli.cmd_show,
                Namespace(policy=[policy_path], show_wildcards="no",
                          json=out_path),
            )
            self.assertEqual(rc, 0)
            with open(out_path, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(list(data["policy"].keys()), ["hp-x/Secure Boot"])


class WildcardAllPreservesDecisionsTest(unittest.TestCase):
    """check --review then policy update --wildcard-all (unedited) must not
    lose existing accept/reject decisions -- only undecided options become
    wildcards."""

    DUMP = {
        "BiosSettings": [
            {
                "Name": "Audio",
                "Filename": "/sys/class/firmware-attributes/hp-x/attributes/Audio",
                "BiosSettingCurrentValue": "On",
                "BiosSettingType": 1,
                "BiosSettingPossibleValues": ["On", "Muted", "Off"],
            },
            {
                "Name": "Network",
                "Filename": "/sys/class/firmware-attributes/hp-x/attributes/Network",
                "BiosSettingCurrentValue": "On",
                "BiosSettingType": 1,
                "BiosSettingPossibleValues": ["On", "Off"],
            },
        ]
    }

    def setUp(self):
        self._tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self._tmp)
        self.dump_path = os.path.join(self._tmp, "dump.json")
        self.policy_path = os.path.join(self._tmp, "policy.json")
        self.review_path = os.path.join(self._tmp, "review.json")
        with open(self.dump_path, "w", encoding="utf-8") as fh:
            json.dump(self.DUMP, fh)
        # Audio already has accept/reject; "Off" is unknown so it needs review.
        with open(self.policy_path, "w", encoding="utf-8") as fh:
            json.dump({
                "version": 1,
                "policy": {
                    "hp-x/Audio": {"accept": ["On"], "reject": ["Muted"]},
                },
            }, fh)

    def test_wildcard_all_preserves_accept_reject(self):
        # Step 1: check produces a review carrying the existing accept/reject.
        rc, out, err = run_cli(
            cli.cmd_check,
            Namespace(input=self.dump_path, format="auto",
                      policy=[self.policy_path],
                      review=self.review_path))
        self.assertEqual(rc, 0)
        with open(self.review_path, encoding="utf-8") as fh:
            review = json.load(fh)
        self.assertEqual(review["review"]["hp-x/Audio"]["accept"], ["On"])
        self.assertEqual(review["review"]["hp-x/Audio"]["reject"], ["Muted"])

        # Step 2: update --wildcard-all without editing the review.
        rc, out, err = run_cli(
            cli.cmd_update,
            Namespace(review=self.review_path,
                      policy=self.policy_path,
                      wildcard_all=True, backup=False))
        self.assertEqual(rc, 0)
        self.assertIn("updated 2 entries", err)

        # Audio's existing accept/reject are preserved (not turned into a
        # wildcard), even though its unknown "Off" value triggered review.
        with open(self.policy_path, encoding="utf-8") as fh:
            policy = json.load(fh)
        self.assertEqual(policy["policy"]["hp-x/Audio"]["accept"], ["On"])
        self.assertEqual(policy["policy"]["hp-x/Audio"]["reject"], ["Muted"])
        self.assertNotIn("wildcard", policy["policy"]["hp-x/Audio"])
        # The undecided option not in the policy became a wildcard.
        self.assertTrue(policy["policy"]["hp-x/Network"]["wildcard"])


if __name__ == "__main__":
    unittest.main()
