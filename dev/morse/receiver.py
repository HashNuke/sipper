"""Receive a call with PJSUA2 and measure its audio on a null sound device."""
import array
import os
import subprocess
import tempfile
import time
import wave
from pathlib import Path

import pjsua2 as pj

from morse import analyze, RATE, waveform


class Incoming(pj.Call):
    recorder = None
    finished = False

    def onCallMediaState(self, event):
        if self.recorder is None and self.hasMedia():
            self.recorder = pj.AudioMediaRecorder()
            self.recorder.createRecorder(str(self.path))
            self.getAudioMedia(-1).startTransmit(self.recorder)

    def onCallState(self, event):
        if self.getInfo().state == pj.PJSIP_INV_STATE_DISCONNECTED:
            self.recorder = None
            self.finished = True


class Receiver(pj.Account):
    call = None

    def onIncomingCall(self, event):
        self.call = Incoming(self, event.callId)
        self.call.path = self.path
        answer = pj.CallOpParam()
        answer.statusCode = 200
        self.call.answer(answer)


def pump(endpoint, condition, timeout):
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() >= deadline:
            raise TimeoutError("Timed out waiting for the local SIP call")
        endpoint.libHandleEvents(20)


def run(directory):
    user = os.environ["SIPPER_ASTERISK_USER"]
    address = "127.0.0.1:15060"
    endpoint = pj.Endpoint()
    endpoint.libCreate()
    cfg = pj.EpConfig()
    cfg.uaConfig.threadCnt = 0
    cfg.uaConfig.mainThreadOnly = True
    cfg.logConfig.level = 0
    cfg.medConfig.clockRate = cfg.medConfig.sndClockRate = RATE
    cfg.medConfig.noVad = True
    # Keep playout latency stable across the phrase despite scheduler jitter.
    cfg.medConfig.jbInit = cfg.medConfig.jbMinPre = cfg.medConfig.jbMaxPre = 120
    cfg.medConfig.jbMax = 300
    endpoint.libInit(cfg)
    transport = pj.TransportConfig()
    transport.boundAddress = transport.publicAddress = "127.0.0.1"
    transport.port = 0
    endpoint.transportCreate(pj.PJSIP_TRANSPORT_UDP, transport)
    endpoint.libStart()
    endpoint.audDevManager().setNullDev()
    config = pj.AccountConfig()
    config.idUri = f"sip:{user}@{address}"
    config.regConfig.registrarUri = f"sip:{address}"
    config.regConfig.timeoutSec = 60
    config.sipConfig.authCreds.append(pj.AuthCredInfo(
        "digest", "*", user, 0, os.environ["SIPPER_ASTERISK_PASSWORD"]))
    media = config.mediaConfig.transportConfig
    media.boundAddress = media.publicAddress = "127.0.0.1"
    media.port = 21000 + int(user.removeprefix("sipper")) * 2
    account = Receiver()
    account.path = directory / "received.wav"
    account.create(config)
    try:
        pump(endpoint, lambda: account.getInfo().regIsActive, 8)
        managed = os.environ.get("SIPPER_AUDIO_MODE") == "managed-audio"
        script = "managed.exs" if managed else "send.exs"
        with subprocess.Popen(["mix", "run", script, str(directory)],
                              cwd="managed" if managed else ".") as caller:
            try:
                pump(endpoint, lambda: caller.poll() is not None, 90)
                if caller.returncode:
                    raise RuntimeError("Sipper caller failed")
                pump(endpoint, lambda: account.call and account.call.finished, 5)
            finally:
                if caller.poll() is None:
                    caller.kill()
        with wave.open(str(account.path)) as recording:
            if (recording.getframerate(), recording.getnchannels(), recording.getsampwidth()) != (RATE, 1, 2):
                raise ValueError("Unexpected WAV format")
            samples = array.array("h", recording.readframes(recording.getnframes()))
        text, error = analyze(samples)
        print(f"Decoded {text} at 800 Hz, maximum mark/gap timing error {error} ms")
    finally:
        account.setRegistration(False)
        pump(endpoint, lambda: not account.getInfo().regIsActive, 4)
        account.call = None
        account.shutdown()
        del account
        endpoint.libDestroy()


if __name__ == "__main__":
    import audioop  # Python 3.12, standard G.711 encoding
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        pcm = array.array("h", [0] * RATE + waveform() + [0] * (RATE // 2))
        (directory / "tone.ulaw").write_bytes(audioop.lin2ulaw(pcm, 2))
        run(directory)
