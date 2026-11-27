import importlib.util
from pathlib import Path
import unittest
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

spec = importlib.util.spec_from_file_location(
    "two_hop_catalogs", Path(__file__).resolve().parents[3] / "scripts/local-tests/two-hop-translations.py")
catalogs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(catalogs)


class LocalizationCatalogTest(unittest.TestCase):
    def test_language_scoped_gate_does_not_pass_an_empty_selection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "fr.ts").write_text('<TS language="fr_FR"><context><name>Page</name>'
                                       '<message><source>Hello</source><translation>Bonjour</translation>'
                                       '</message></context></TS>')
            extracted = root / "extracted.xml"
            extracted.write_text('<TS><context><name>Page</name><message><source>Hello</source>'
                                 '<translation type="unfinished"/></message></context></TS>')
            command = [sys.executable, spec.origin, str(extracted), "--catalog-dir", str(root),
                       "--require-translated", "--only-language"]
            result = subprocess.run(command + ["fr_FR"], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("untranslated=0", result.stdout)
            result = subprocess.run(command + ["nonexistent"], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("no_translation_catalogs", result.stderr)

    def test_import_is_scoped_and_rejects_incomplete_source_sets(self):
        original = '<TS><context><name>Other</name><message><source>New %1</source>' \
                   '<translation>Leave %1</translation></message></context><context><name>Page</name>' \
                   '<message><source>New %1</source><translation type="unfinished" /></message></context></TS>'
        extracted = ET.fromstring('<TS><context><name>Page</name><message><source>New %1</source>'
                                 '<translation type="unfinished"/></message></context></TS>')
        result = catalogs.import_translations(original, extracted, {"New %1": "Новый %1"})
        self.assertIn("<translation>Leave %1</translation>", result)
        self.assertEqual(catalogs.audit(result, extracted), (0, 0))
        with self.assertRaisesRegex(AssertionError, "source_set"):
            catalogs.import_translations(original, extracted, {})

    def test_merge_preserves_existing_translations_and_is_idempotent(self):
        original = '<TS language="ru_RU"><context><name>Page</name><message><source>Old</source>' \
                   '<translation>Старый</translation></message></context></TS>'
        extracted = ET.fromstring('<TS><context><name>Page</name><message><source>New %1</source>'
                                 '<translation type="unfinished"/></message></context></TS>')
        merged = catalogs.merge(original, extracted)
        self.assertIn('<translation>Старый</translation>', merged)
        self.assertEqual(catalogs.merge(merged, extracted), merged)
        self.assertEqual(catalogs.audit(merged, extracted), (0, 1))
        self.assertEqual(catalogs.audit(original, extracted), (1, 0))

    def test_finished_translation_cannot_drop_or_duplicate_placeholders(self):
        extracted = ET.fromstring('<TS><context><name>Page</name><message><source>Step %1</source>'
                                 '<translation type="unfinished"/></message></context></TS>')
        for translation in ('Шаг', 'Шаг %1 %1'):
            with self.assertRaisesRegex(AssertionError, "placeholders"):
                catalogs.audit('<TS><context><name>Page</name><message><source>Step %1</source>'
                               '<translation>' + translation + '</translation></message></context></TS>', extracted)
