import unittest
from morse import analyze, waveform, RATE


class SignalTest(unittest.TestCase):
    def test_delayed_and_attenuated(self):
        samples = [0] * (RATE // 3) + [n // 2 for n in waveform()]
        self.assertEqual(analyze(samples)[0], "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG")

    def test_silence(self):
        with self.assertRaises(ValueError):
            analyze([0] * RATE)

    def test_wrong_pitch(self):
        with self.assertRaises(ValueError):
            analyze(waveform(600))

    def test_missing_first_dash(self):
        samples = waveform()
        samples[: RATE // 4] = [0] * (RATE // 4)
        with self.assertRaises(ValueError):
            analyze(samples)
