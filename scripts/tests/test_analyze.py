"""Tests for evaluation (analyze) and review gathering."""

import unittest

from uefi_policy.analyze import evaluate, gather_review
from uefi_policy.model import Option, Result, Status
from uefi_policy.policy import Policy, PolicyEntry
from uefi_policy.reports import build_report


def mk_option(path, cur, possible=None, otype="enumeration"):
    return Option(path=path, name=path.rsplit("/", 1)[-1], type=otype,
                  possible_values=possible, current_value=cur)


class AnalyzeTest(unittest.TestCase):
    def test_unknown_option(self):
        policy = Policy()
        r = evaluate([mk_option("hp-x/Foo", "Enable", ["Disable", "Enable"])], policy)[0]
        self.assertIn(Status.UNKNOWN_OPTION, r.statuses)

    def test_wildcard_ok(self):
        policy = Policy(entries={"hp-x/Foo": PolicyEntry(wildcard=True)})
        r = evaluate([mk_option("hp-x/Foo", "Anything", ["Disable", "Enable"])], policy)[0]
        self.assertEqual(r.statuses, [Status.OK])

    def test_accepted_ok(self):
        policy = Policy(entries={"hp-x/Foo": PolicyEntry(accept=["Enable", "Disable"])})
        r = evaluate([mk_option("hp-x/Foo", "Enable", ["Disable", "Enable"])], policy)[0]
        self.assertEqual(r.statuses, [Status.OK])

    def test_rejected_violation(self):
        policy = Policy(entries={"hp-x/Foo": PolicyEntry(reject=["Disable"])})
        r = evaluate([mk_option("hp-x/Foo", "Disable", ["Disable", "Enable"])], policy)[0]
        self.assertIn(Status.VIOLATION, r.statuses)

    def test_report_lists_violations_at_end(self):
        policy = Policy(entries={
            "hp-x/Bad": PolicyEntry(reject=["Disable"]),
            "hp-x/Good": PolicyEntry(accept=["Enable"]),
        })
        results = evaluate([
            mk_option("hp-x/Bad", "Disable", ["Disable", "Enable"]),
            mk_option("hp-x/Good", "Enable", ["Disable", "Enable"]),
        ], policy)
        report = build_report(results)
        # Violations section comes after the Summary counts.
        self.assertLess(report.index("Summary:"), report.index("Violations:"))
        self.assertIn("Bad: Disable", report)
        self.assertNotIn("hp-x/Good", report.split("Violations:")[1])

    def test_no_violations_omits_section(self):
        policy = Policy(entries={"hp-x/Good": PolicyEntry(accept=["Enable"])})
        results = evaluate([mk_option("hp-x/Good", "Enable", ["Enable"])], policy)
        self.assertNotIn("Violations:", build_report(results))

    def test_report_violations_acceptable_values(self):
        # Violations spell out the policy-accepted values, except the
        # self-evident enable/disable-style booleans (case-insensitive).
        policy = Policy(entries={
            "hp-x/Bad": PolicyEntry(reject=["Disable"]),            # no accept
            "hp-x/Toggle": PolicyEntry(accept=["Enabled"],
                                       reject=["Disabled"]),       # obvious
            "hp-x/Mode": PolicyEntry(
                accept=["Require Acknowledgment"],
                reject=["Time out after 15 seconds"]),
        })
        results = evaluate([
            mk_option("hp-x/Bad", "Disable", ["Disable", "Enable"]),
            mk_option("hp-x/Toggle", "Disabled", ["Enabled", "Disabled"]),
            mk_option("hp-x/Mode", "Time out after 15 seconds",
                      ["Require Acknowledgment", "Time out after 15 seconds"]),
        ], policy)
        report = build_report(results, policy)
        viol = report.split("Violations:")[1]
        self.assertIn(
            "  Mode: Time out after 15 seconds   "
            "[acceptable: Require Acknowledgment]\n", viol)
        # empty accept and obvious-only accept get no annotation
        self.assertIn("  Bad: Disable\n", viol)
        self.assertIn("  Toggle: Disabled\n", viol)

    def test_report_acceptable_values_case_insensitive(self):
        # The obvious set covers case variants (yeS/EnAbLe) and surrounds
        # whitespace.
        policy = Policy(entries={
            "hp-x/T": PolicyEntry(accept=["FeDeRatEd", "YeS"], reject=["No"]),
        })
        r = evaluate([mk_option("hp-x/T", "No", ["Yes", "No"])], policy)[0]
        report = build_report([r], policy)
        self.assertIn("T: No   [acceptable: FeDeRatEd]", report.split(
            "Violations:")[1])
        self.assertNotIn("YeS", report)

    def test_report_acceptable_omitted_without_policy(self):
        # build_report stays callable without a policy; no acceptable
        # annotation is produced then.
        policy = Policy(entries={
            "hp-x/Bad": PolicyEntry(reject=["Disable"]),
        })
        results = evaluate([mk_option("hp-x/Bad", "Disable", ["Disable"])],
                           policy)
        report = build_report(results)
        self.assertIn("Bad: Disable", report)
        self.assertNotIn("[acceptable", report)


    def test_table_drops_vendor_prefix(self):
        policy = Policy(entries={"hp-x/Bad": PolicyEntry(reject=["Disable"])})
        results = evaluate([mk_option("hp-x/Bad", "Disable", ["Disable", "Enable"])],
                           policy)
        report = build_report(results)
        # Table row uses the vendor-free key, not the full path.
        body = report.split("Summary:")[0]
        self.assertIn("\nBad", body)
        self.assertNotIn("hp-x/Bad", body)

    def test_unknown_value_review(self):
        # Only "Enable" accepted; "Disable" unreviewed -> UNKNOWN_VALUE + current OK.
        policy = Policy(entries={"hp-x/Foo": PolicyEntry(accept=["Enable"])})
        r = evaluate([mk_option("hp-x/Foo", "Enable", ["Disable", "Enable"])], policy)[0]
        self.assertIn(Status.OK, r.statuses)
        self.assertIn(Status.UNKNOWN_VALUE, r.statuses)
        review = gather_review([r], policy)
        self.assertEqual(review[0].path, "hp-x/Foo")
        self.assertEqual(review[0].unknown, ["Disable"])
        self.assertEqual(review[0].accept, ["Enable"])

    def test_current_unknown_and_other_unknown(self):
        policy = Policy(entries={"hp-x/Foo": PolicyEntry(accept=["Enable"])})
        r = evaluate([mk_option("hp-x/Foo", "Baz", ["Bar", "Enable"])], policy)[0]
        self.assertIn(Status.UNKNOWN_VALUE, r.statuses)
        review = gather_review([r], policy)
        self.assertEqual(set(review[0].unknown), {"Baz", "Bar"})

    def test_ignored_no_type(self):
        policy = Policy()
        opt = Option(path="hp-x/Meta", name="Meta")  # no type -> metadata only
        r = evaluate([opt], policy)[0]
        self.assertIn(Status.IGNORED, r.statuses)

    def test_denied_adds_DENIED_status(self):
        # An unreadable /sys value must surface as DENIED, not vanish.
        policy = Policy(entries={"hp-x/Foo": PolicyEntry(reject=["Disable"])})
        opt = mk_option("hp-x/Foo", "Disable", ["Disable", "Enable"])
        opt.denied = ["current_value"]
        r = evaluate([opt], policy)[0]
        self.assertIn(Status.DENIED, r.statuses)

    def test_denied_primary_outranks_unknown(self):
        # DENIED surfaces even when the remaining data yields UNKNOWN_VALUE.
        policy = Policy(entries={"hp-x/Foo": PolicyEntry(accept=["Enable"])})
        opt = mk_option("hp-x/Foo", None, ["Disable", "Enable"])
        opt.denied = ["current_value"]
        r = evaluate([opt], policy)[0]
        self.assertIn(Status.DENIED, r.statuses)
        self.assertEqual(r.primary_status, Status.DENIED)

    def test_report_summary_counts_denied(self):
        policy = Policy(entries={"hp-x/Foo": PolicyEntry(reject=["Disable"])})
        # Realistic: the current value is unreadable -> absent, and DENIED.
        opt = mk_option("hp-x/Foo", None, ["Disable", "Enable"])
        opt.denied = ["current_value"]
        r = evaluate([opt], policy)[0]
        report = build_report([r])
        self.assertIn("DENIED", report)
        self.assertIn("DENIED           1", report)

    def test_report_escapes_non_printable_values(self):
        # Newline and other control/non-ASCII bytes must be escaped, not emitted
        # raw (keeps the table aligned and the terminal safe).
        policy = Policy(entries={"hp-x/Bad": PolicyEntry(reject=["a\tb"])})
        opt = mk_option("hp-x/Bad", "a\tb\x00c", ["a\tb\x00c"])
        r = evaluate([opt], policy)[0]
        report = build_report([r])
        self.assertNotIn("\t\x00", report)              # raw control chars absent
        self.assertIn("a\\tb\\x00c", report)            # escaped form present
        # Violations section is escaped too.
        self.assertIn("Bad: a\\tb\\x00c", report.split("Violations:")[1])

    def test_unset_string_not_ignored_empty_policy(self):
        # A typed string option with no current value is a real option: with an
        # empty policy it should be UNKNOWN_OPTION, not IGNORED.
        opt = Option(path="hp-x/Asset Tracking Number", name="x", type="string", current_value=None)
        r = evaluate([opt], Policy())[0]
        self.assertIn(Status.UNKNOWN_OPTION, r.statuses)
        self.assertNotIn(Status.IGNORED, r.statuses)

    def test_unset_string_covered_by_policy(self):
        # Covered but no value to compare: it surfaces for review even with no
        # enumerable value (unknown stays empty; nothing to move).
        opt = Option(path="hp-x/Asset Tracking Number", name="x", type="string", current_value=None)
        policy = Policy(entries={"hp-x/Asset Tracking Number": PolicyEntry(accept=["abc"])})
        r = evaluate([opt], policy)[0]
        self.assertIn(Status.UNKNOWN_VALUE, r.statuses)
        review = gather_review([r], policy)
        self.assertEqual(review[0].path, "hp-x/Asset Tracking Number")
        self.assertEqual(review[0].accept, ["abc"])
        self.assertEqual(review[0].unknown, [])

    def test_unset_string_wildcard_ok(self):
        opt = Option(path="hp-x/Asset Tracking Number", name="x", type="string", current_value=None)
        policy = Policy(entries={"hp-x/Asset Tracking Number": PolicyEntry(wildcard=True)})
        r = evaluate([opt], policy)[0]
        self.assertEqual([s for s in r.statuses], [Status.OK])


if __name__ == "__main__":
    unittest.main()
