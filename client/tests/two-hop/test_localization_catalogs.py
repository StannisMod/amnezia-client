import importlib.util
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET

spec = importlib.util.spec_from_file_location(
    "two_hop_catalogs", Path(__file__).resolve().parents[3] / "scripts/local-tests/two-hop-translations.py")
catalogs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(catalogs)


class LocalizationCatalogTest(unittest.TestCase):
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
