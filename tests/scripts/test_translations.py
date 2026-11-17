"""Offline catalog coverage, formatting and generated-QM checks (stdlib only).

Run with the pinned Python interpreter. Pass --lupdate and --lrelease to also
check current production sources and exact compiled catalog freshness.
Temporary output stays under --temp-dir (default: the checkout's out directory).
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
LANGUAGES = ('ru', 'en', 'de', 'fr', 'hi', 'zh', 'es')
PLACEHOLDER = re.compile(r'%(?:L?[1-9][0-9]*|L?n)')
TAG = re.compile(r'</?[A-Za-z][^>]*>')
TERMINAL_TRANSLATION = re.compile(r'\btranslated\s*\(')
TERMINAL_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|[()]')
OPTIONS = SimpleNamespace(lupdate=None, lrelease=None, baseline_dir=None,
                          temp_dir=ROOT / 'out/translation-tests')


def messages(path):
    root = ET.parse(path).getroot()
    result = {}
    for context in root.findall('context'):
        for message in context.findall('message'):
            key = (context.findtext('name'), message.findtext('source'),
                   message.findtext('comment') or '')
            if key in result:
                raise AssertionError('Duplicate catalog entry: ' + repr(key))
            result[key] = message
    return root, result


def terminal_sources(text):
    # Check every literal alternative through the wrapper independently of Qt's
    # NOOP extraction inventory; conditions may contain nested calls.
    for call in TERMINAL_TRANSLATION.finditer(text):
        depth = 1
        for token in TERMINAL_TOKEN.finditer(text, call.end()):
            value = token.group()
            if value == '(':
                depth += 1
            elif value == ')':
                depth -= 1
                if depth == 0:
                    break
            else:
                yield json.loads(value)


class TranslationCatalogs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalogs = {language: messages(ROOT / 'app/i18n' / ('devour_' + language + '.ts'))
                        for language in LANGUAGES}

    def test_all_languages_have_every_message_and_finished_translation(self):
        reference = set(self.catalogs['en'][1])
        for language, (root, catalog) in self.catalogs.items():
            with self.subTest(language=language):
                self.assertEqual(root.get('sourcelanguage'), 'en')
                self.assertEqual(root.get('language').split('_')[0], language)
                self.assertEqual(set(catalog), reference)
                for key, message in catalog.items():
                    translation = message.find('translation')
                    self.assertIsNotNone(translation, key)
                    self.assertNotIn(translation.get('type'), ('unfinished', 'vanished', 'obsolete'), key)
                    forms = translation.findall('numerusform') or [translation]
                    for form in forms:
                        text = ''.join(form.itertext())
                        self.assertTrue(text.strip(), key)
                        self.assertNotIn('\ufffd', text, key)
                        self.assertEqual(Counter(PLACEHOLDER.findall(text)),
                                         Counter(PLACEHOLDER.findall(key[1])), key)
                        self.assertEqual(Counter(TAG.findall(text)), Counter(TAG.findall(key[1])), key)

    def test_english_is_source_language(self):
        for key, message in self.catalogs['en'][1].items():
            self.assertEqual(message.findtext('translation'), key[1], key)

    def test_terminal_translation_calls_are_covered(self):
        for path in (ROOT / 'tui').rglob('*.cpp'):
            for source in terminal_sources(path.read_text(encoding='utf-8')):
                for language, (_, catalog) in self.catalogs.items():
                    self.assertTrue(('Tui', source, '') in catalog,
                                    str(path.relative_to(ROOT)) + ': ' + language + ': ' + source)

    def test_terminal_catalog_has_no_demo_captions(self):
        for language, (_, catalog) in self.catalogs.items():
            terminal = [key for key in catalog if key[0] == 'Tui']
            self.assertTrue(terminal, language + ': product Tui context is absent')
            for key in terminal:
                self.assertIsNone(re.search(r'demo|fixture|fake|phase F', key[1], re.IGNORECASE), key)

    def test_terminal_language_service_consumes_runtime_preference_only(self):
        source = (ROOT / 'src/presentation/TranslationService.cpp').read_text(encoding='utf-8')
        self.assertNotIn('QSettings', source)
        self.assertNotIn('ClientStoragePaths', source)
        self.assertIn('Q_INIT_RESOURCE(devour_translations)', source)
        self.assertNotIn('Q_INIT_RESOURCE(tui_translations)', source)

    def test_existing_gui_catalog_bytes_are_preserved(self):
        if not OPTIONS.baseline_dir:
            self.skipTest('Pass --baseline-dir for task-baseline GUI catalog preservation')
        terminal = re.compile(rb'    <context>\n        <name>Tui</name>\n.*?    </context>\n', re.DOTALL)
        for language in LANGUAGES:
            name = 'app/i18n/devour_' + language + '.ts'
            before = (OPTIONS.baseline_dir / name).read_bytes()
            after = (ROOT / name).read_bytes()
            self.assertEqual(terminal.sub(b'', after), before, language)

    def test_dynamic_country_names_are_covered(self):
        names = json.loads((ROOT / 'app/countries.json').read_text(encoding='utf-8')).values()
        for language, (_, catalog) in self.catalogs.items():
            for name in names:
                self.assertIn(('Country', name, ''), catalog, language + ': ' + name)

    def test_current_production_source_coverage(self):
        if not OPTIONS.lupdate:
            self.skipTest('Pass --lupdate for extraction from current app/qml/src/cli/tui')
        with tempfile.TemporaryDirectory(dir=OPTIONS.temp_dir) as directory:
            output = Path(directory) / 'current.ts'
            roots = [name for name in ('app', 'qml', 'src', 'cli', 'tui')
                     if (ROOT / name).is_dir()]
            subprocess.run([OPTIONS.lupdate, *roots, '-extensions', 'cpp,h,qml,js',
                            '-locations', 'none', '-no-obsolete', '-ts', str(output)],
                           cwd=ROOT, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            current = set(messages(output)[1])
            for language, (_, catalog) in self.catalogs.items():
                self.assertEqual(current - set(catalog), set(), language)

    def test_compiled_catalogs_are_current(self):
        if not OPTIONS.lrelease:
            self.skipTest('Pass --lrelease to compare bundled QM files')
        with tempfile.TemporaryDirectory(dir=OPTIONS.temp_dir) as directory:
            for language in LANGUAGES:
                with self.subTest(language=language):
                    name = 'devour_' + language
                    output = Path(directory) / (name + '.qm')
                    subprocess.run([OPTIONS.lrelease, str(ROOT / 'app/i18n' / (name + '.ts')),
                                    '-qm', str(output)], check=True, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE)
                    self.assertEqual(output.read_bytes(), (ROOT / 'app/i18n' / (name + '.qm')).read_bytes())


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--lupdate')
    parser.add_argument('--lrelease')
    parser.add_argument('--baseline-dir', type=Path)
    parser.add_argument('--temp-dir', type=Path, default=ROOT / 'out/translation-tests')
    OPTIONS, remaining = parser.parse_known_args()
    OPTIONS.temp_dir.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[__file__] + remaining)
