"""Measure the 800 Hz Morse test signal after a real PCMU call."""
from itertools import groupby
from math import cos, sin, tau

RATE = 8000
UNIT_MS = 80
UNIT = RATE * UNIT_MS // 1000
WINDOW = RATE // 100
FREQ = 800


TEXT = "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG"
MORSE = dict(zip("ABCDEFGHIJKLMNOPQRSTUVWXYZ", (
    ".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- "
    "-. --- .--. --.- .-. ... - ..- ...- .-- -..- -.-- --.."
).split(), strict=True))


def waveform(frequency=FREQ):
    dot = [round(11000 * sin(tau * frequency * i / RATE)) for i in range(UNIT)]
    samples = []
    for char in TEXT:
        if char == " ":
            samples.extend([0] * (4 * UNIT))
            continue
        for symbol in MORSE[char]:
            samples.extend(dot * (1 if symbol == "." else 3))
            samples.extend([0] * UNIT)
        samples.extend([0] * (2 * UNIT))
    return samples


def analyze(samples):
    # Quadrature detection ignores the phase and the unknown call setup delay.
    basis = [complex(cos(tau * FREQ * i / RATE), sin(tau * FREQ * i / RATE))
             for i in range(WINDOW)]
    levels = [2 * abs(sum(v * b for v, b in zip(samples[j:j+WINDOW], basis))) / WINDOW
              for j in range(0, len(samples), WINDOW)]
    if not levels or max(levels) < 1000:
        raise ValueError("No 800 Hz signal")
    threshold = max(levels) * 0.45
    runs = [(on, len(list(g)) * 10) for on, g in groupby(v > threshold for v in levels)]
    while runs and not runs[0][0]:
        runs.pop(0)
    if runs and not runs[-1][0]:
        runs.pop()
    alphabet = {code: char for char, code in MORSE.items()}
    text, code = "", ""
    errors = []
    for on, ms in runs:
        units = min((1, 3) if on else (1, 3, 7), key=lambda k: abs(ms - k * UNIT_MS))
        errors.append(abs(ms - units * UNIT_MS))
        if on:
            code += "-" if units == 3 else "."
        elif units >= 3:
            text += alphabet.get(code, "?")
            code = ""
            if units == 7:
                text += " "
    text += alphabet.get(code, "?")
    worst = max(errors, default=0)
    if text != TEXT or worst > 40:
        raise ValueError(f"Received {text!r}, maximum timing error {worst} ms")
    return text, worst
