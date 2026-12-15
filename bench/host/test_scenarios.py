import unittest
import xml.etree.ElementTree as xml
from pathlib import Path


class Scenarios(unittest.TestCase):
    def test_well_formed(self):
        names = {p.name for p in (Path(__file__).resolve().parents[1] / "scenarios").glob("*.xml")}
        self.assertTrue({"rate.xml","rate_delay.xml","inbound.xml", "noack.xml", "outbound.xml"} <= names)
        for file in (Path(__file__).resolve().parents[1] / "scenarios").glob("*.xml"):
            with self.subTest(file=file.name):
                self.assertEqual(xml.parse(file).getroot().tag, "scenario")
