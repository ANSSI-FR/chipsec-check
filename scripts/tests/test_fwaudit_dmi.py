"""Unit tests for fwaudit's dmi identification and path derivation."""

import os
import shutil
import tempfile
import unittest

from fw_audit import dmi
from fw_audit.dmi import DMI_FIELDS, DmiError, DmiInfo, read_dmi, slug

#: Default fake identity for the sysfs tree.
BASE = {
    "sys_vendor": "LENOVO",
    "product_name": "20UGS45F00",
    "product_version": "ThinkPad X13 Gen 1",
    "bios_version": "R1CET85W(1.54)",
    "product_uuid": "8aaaa84c-3295-11b2-a85c-9edb9747a380",
}


class SysfsTest(unittest.TestCase):
    """Shared temporary sysfs tree under $FWAUDIT_DMI_SYSFS."""

    @classmethod
    def setUpClass(cls):
        cls.sysfs = tempfile.mkdtemp(prefix="fwaudit-dmi-")
        cls.addClassCleanup(shutil.rmtree, cls.sysfs)
        cls._old = os.environ.get(dmi.FWAUDIT_DMI_SYSFS)
        os.environ[dmi.FWAUDIT_DMI_SYSFS] = cls.sysfs
        cls.addClassCleanup(_restore_env, cls._old)

    def setUp(self):
        for name, value in BASE.items():
            with open(os.path.join(self.sysfs, name), "w") as fh:
                fh.write(value)

    def clear(self, *names):
        for name in names:
            os.unlink(os.path.join(self.sysfs, name))


def _restore_env(old):
    if old is None:
        os.environ.pop(dmi.FWAUDIT_DMI_SYSFS, None)
    else:
        os.environ[dmi.FWAUDIT_DMI_SYSFS] = old


class SlugTest(unittest.TestCase):
    def test_spaces_become_underscores(self):
        self.assertEqual(slug("ThinkPad X13 Gen 1"), "ThinkPad_X13_Gen_1")

    def test_path_separators_sanitized(self):
        self.assertEqual(slug("a/b\\c  d"), "a_b_c_d")

    def test_leading_trailing_blanks(self):
        self.assertEqual(slug("  x  "), "x")

    def test_empty(self):
        self.assertEqual(slug(""), "")
        self.assertEqual(slug(None), "")


class DmiInfoTest(unittest.TestCase):
    UUID = "8aaaa84c-3295-11b2-a85c-9edb9747a380"

    def test_segments(self):
        info = DmiInfo(manufacturer="LENOVO", product_name="20UGS45F00",
                       system_version="ThinkPad X13 Gen 1",
                       bios_version="R1CET85W(1.54)", system_uuid=self.UUID)
        self.assertEqual(info.vendor_dir, "LENOVO")
        self.assertEqual(info.model_dir, "20UGS45F00_ThinkPad_X13_Gen_1")

    def test_model_without_version(self):
        info = DmiInfo("M", "P", "", "1.0", "u")
        self.assertEqual(info.model_dir, "P")  # no trailing "_"

    def test_to_dict(self):
        info = DmiInfo("M", "P", "V", "B", self.UUID)
        self.assertEqual(info.to_dict()["system_uuid"], self.UUID)


class ReadDmiTest(SysfsTest):
    def test_reads_all_fields(self):
        info = read_dmi()
        self.assertEqual(info.manufacturer, "LENOVO")
        self.assertEqual(info.product_name, "20UGS45F00")
        self.assertEqual(info.system_version, "ThinkPad X13 Gen 1")
        self.assertEqual(info.bios_version, "R1CET85W(1.54)")
        self.assertEqual(info.system_uuid, BASE["product_uuid"])

    def test_uuid_normalized_to_lowercase(self):
        with open(os.path.join(self.sysfs, "product_uuid"), "w") as fh:
            fh.write("8AAAA84C-3295-11B2-A85C-9EDB9747A380")
        self.assertEqual(read_dmi().system_uuid,
                         "8aaaa84c-3295-11b2-a85c-9edb9747a380")

    def test_missing_optional_fields_ok(self):
        self.clear("bios_version", "product_version")
        info = read_dmi()
        self.assertEqual(info.bios_version, "")
        self.assertEqual(info.system_version, "")

    def test_missing_required_field_raises(self):
        self.clear("product_uuid")
        with self.assertRaises(DmiError):
            read_dmi()

    def test_missing_tree_raises(self):
        with self.assertRaises(DmiError):
            read_dmi(sysfs_root="/nonexistent/dmi/id")

    def test_permission_denied_reports_root_requirement(self):
        os.chmod(os.path.join(self.sysfs, "product_uuid"), 0o000)
        try:
            with self.assertRaises(DmiError) as ctx:
                read_dmi()
            self.assertIn("root", str(ctx.exception))
        finally:
            os.chmod(os.path.join(self.sysfs, "product_uuid"), 0o644)

    def test_fixture_covers_all_identity_files(self):
        # the base fixture must provide every file DMI_FIELDS references,
        # otherwise the per-field tests above silently skip a field
        self.assertEqual(sorted(os.listdir(self.sysfs)), sorted(DMI_FIELDS.values()))


if __name__ == "__main__":
    unittest.main()
