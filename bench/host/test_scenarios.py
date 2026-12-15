import unittest
import xml.etree.ElementTree as xml
from pathlib import Path


class Scenarios(unittest.TestCase):
    def test_well_formed(self):
        for file in (Path(__file__).resolve().parents[1] / "scenarios").glob("*.xml"):
            with self.subTest(file=file.name):
                self.assertEqual(xml.parse(file).getroot().tag, "scenario")
