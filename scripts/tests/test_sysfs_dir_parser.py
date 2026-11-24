"""Tests for the sysfs firmware-attributes directory parser."""

import os
import tempfile
import unittest
from unittest import mock

from uefi_policy.parsers import create

DATA = os.path.join(os.path.dirname(__file__), "data", "sysfs_dir")


def parse_sample():
    return create("sysfs-dir").parse(DATA)


class SysfsDirParserTest(unittest.TestCase):
    def test_parses_expected_options(self):
        options = parse_sample()
        paths = {o.path for o in options}
        self.assertIn("hp-bioscfg/Secure Boot", paths)
        self.assertIn("hp-bioscfg/Product Name", paths)
        self.assertIn("hp-bioscfg/Processor 1 Cache Size (L1/L2/L3)", paths)

    def test_enumeration(self):
        options = parse_sample()
        boot = next(o for o in options if o.path == "hp-bioscfg/Secure Boot")
        self.assertEqual(boot.type, "enumeration")
        self.assertEqual(boot.possible_values, ["Disable", "Enable"])
        self.assertEqual(boot.current_value, "Enable")
        self.assertEqual(boot.raw_path, "hp-bioscfg/attributes/Secure Boot")
        self.assertEqual(boot.name, "Secure Boot")

    def test_string_without_possible_values(self):
        options = parse_sample()
        product = next(o for o in options if o.path == "hp-bioscfg/Product Name")
        self.assertEqual(product.type, "string")
        self.assertIsNone(product.possible_values)
        self.assertEqual(product.current_value, "HP EliteBook 640")
        self.assertIn("encodings", product.metadata)  # non-model field kept verbatim

    def test_fat32_escape_canonicalized(self):
        options = parse_sample()
        gpt = next(o for o in options if "Restore GPT" in o.path)
        self.assertEqual(gpt.path, "hp-bioscfg/Save/Restore GPT of System Hard Drive")
        self.assertEqual(gpt.raw_path,
                         "hp-bioscfg/attributes/Save!Restore GPT of System Hard Drive")
        cache = next(o for o in options if "Cache Size" in o.path)
        self.assertEqual(cache.path, "hp-bioscfg/Processor 1 Cache Size (L1/L2/L3)")

    def test_non_attributes_class_and_scalar_skipped(self):
        options = parse_sample()
        paths = {o.path for o in options}
        # authentication class and the module-level pending_reboot scalar are not options.
        self.assertNotIn("hp-bioscfg/authentication/SPM", paths)
        for o in options:
            self.assertNotIn("role", o.metadata)
            self.assertNotIn("pending_reboot", o.metadata)

    def test_all_options_checkable(self):
        options = parse_sample()
        self.assertTrue(all(o.is_policy_checkable for o in options))

    def test_rejects_non_directory(self):
        with tempfile.NamedTemporaryFile() as fh:
            with self.assertRaises(ValueError):
                create("sysfs-dir").parse(fh.name)

    def test_binary_option_field_recorded_as_denied(self):
        # An option-bearing field that cannot be decoded (e.g. current_value is
        # binary) must degrade to a per-option DENIED, never abort the parse.
        with tempfile.TemporaryDirectory() as d:
            attrs = os.path.join(d, "hp-test", "attributes", "Secure Boot")
            os.makedirs(attrs)
            with open(os.path.join(attrs, "current_value"), "wb") as fh:
                fh.write(b"\xfe\x00\x09\x39")
            with open(os.path.join(attrs, "possible_values"), "w") as fh:
                fh.write("Disable;Enable\n")
            options = create("sysfs-dir").parse(d)
        self.assertEqual(len(options), 1)
        opt = options[0]
        self.assertIn("current_value", opt.denied)
        # The remaining option-bearing fields were still read as str.
        self.assertIsNone(opt.current_value)
        self.assertEqual(opt.possible_values, ["Disable", "Enable"])

    def test_binary_incidental_file_stored_as_bytes(self):
        # An incidental (non-option) attribute file with binary content must be
        # preserved as raw bytes in metadata instead of failing the whole parse.
        with tempfile.TemporaryDirectory() as d:
            attrs = os.path.join(d, "hp-test", "attributes", "Sure_Start")
            os.makedirs(attrs)
            with open(os.path.join(attrs, "audit_log_entry_count"), "w") as fh:
                fh.write("21,16,254\n")
            with open(os.path.join(attrs, "audit_log_entries"), "wb") as fh:
                fh.write(b"\xfe\x00\x09\x39\x11\x29")
            options = create("sysfs-dir").parse(d)
        self.assertEqual(len(options), 1)
        opt = options[0]
        self.assertIsNone(opt.type)  # metadata-only (item 1)
        self.assertEqual(opt.metadata["audit_log_entry_count"], "21,16,254")
        self.assertEqual(opt.metadata["audit_log_entries"], b"\xfe\x00\x09\x39\x11\x29")

    def test_unreadable_attribute_recorded_as_denied(self):
        # Force _read_file to raise OSError for the current_value file so the
        # parser must record the denial rather than silently dropping it.
        boot_attr = os.path.join(DATA, "hp-bioscfg", "attributes", "Secure Boot")
        cur = os.path.join(boot_attr, "current_value")

        def fake_read(path, *a, **kw):
            if os.path.abspath(path) == os.path.abspath(cur):
                raise PermissionError(cur)
            with open(path, encoding="utf-8") as fh:
                return fh.read().rstrip("\r\n")

        with mock.patch("uefi_policy.parsers.sysfs_dir._read_file", side_effect=fake_read):
            options = create("sysfs-dir").parse(DATA)
        boot = next(o for o in options if o.path == "hp-bioscfg/Secure Boot")
        self.assertEqual(boot.denied, ["current_value"])
        # Other fields for the same option were still read.
        self.assertEqual(boot.possible_values, ["Disable", "Enable"])

    def test_metadata_only_option_is_type_none(self):
        # An option directory with NO option-bearing field (no current_value, no
        # possible_values/elements) is metadata: type=None and its incidental
        # files land in metadata (never compared against the policy).
        with tempfile.TemporaryDirectory() as d:
            attrs = os.path.join(d, "hp-test", "attributes", "Sure_Start")
            os.makedirs(attrs)
            with open(os.path.join(attrs, "audit_log_entry_count"), "w") as fh:
                fh.write("1\n")
            with open(os.path.join(attrs, "audit_log_entries"), "w") as fh:
                fh.write("nothing\n")
            options = create("sysfs-dir").parse(d)
        self.assertEqual(len(options), 1)
        opt = options[0]
        self.assertIsNone(opt.type)
        self.assertFalse(opt.is_policy_checkable)
        self.assertEqual(opt.metadata["audit_log_entry_count"], "1")

    def test_unset_enum_still_checkable(self):
        # Step 7: an enumeration with possible_values but no current_value is a
        # REAL option (still checkable), not metadata.
        with tempfile.TemporaryDirectory() as d:
            attrs = os.path.join(d, "hp-test", "attributes", "Secure Boot")
            os.makedirs(attrs)
            with open(os.path.join(attrs, "elements"), "w") as fh:
                fh.write("Disable;Enable\n")
            options = create("sysfs-dir").parse(d)
        self.assertEqual(len(options), 1)
        opt = options[0]
        self.assertEqual(opt.type, "enumeration")
        self.assertTrue(opt.is_policy_checkable)
        self.assertIsNone(opt.current_value)


if __name__ == "__main__":
    unittest.main()
