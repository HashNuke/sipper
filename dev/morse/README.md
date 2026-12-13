# Morse audio round trip through Asterisk

From the Sipper root, run `scripts/asterisk start` and then `scripts/asterisk audio`. Allow about 35 seconds for the call plus time for uv to fetch Python 3.12 and the pinned PJSUA2 wheel on first use. This check is separate from both the default suite and the live signaling suite.

The Python PJSUA2 endpoint registers the leased account on loopback. A standalone Elixir application uses Sipper to call extension 602. Asterisk bridges to the Python contact with direct media disabled. The application sends a synthetic PCMU stream to Asterisk in 20 ms frames, then ends the dialog. No microphone or speaker is used.

The receiver records decoded PCM in a temporary WAV file. It measures the 800 Hz tone in 10 ms windows, decodes Morse using an 80 ms dot, and requires the exact text **THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG**. Each mark and gap must be within 40 ms of its nominal duration. Initial and trailing silence are ignored. This checks pitch, timing and content across a lossy codec. It allows changes in amplitude and phase. Temporary audio is deleted on exit.

Run `python3 -m unittest discover -s dev/morse` for offline detector checks.
