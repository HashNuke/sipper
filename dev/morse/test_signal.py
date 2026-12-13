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

    def test_timing_error_even_when_text_is_correct(self):
        samples = waveform()
        # Insert 60 ms of silence in the first letter gap (still decodes as T).
        samples[RATE // 3:RATE // 3] = [0] * (RATE * 60 // 1000)
        with self.assertRaisesRegex(ValueError, "THE QUICK.*60 ms"):
            analyze(samples)

    def test_missing_first_dash(self):
        samples = waveform()
        samples[: RATE // 4] = [0] * (RATE // 4)
        with self.assertRaises(ValueError):
            analyze(samples)
