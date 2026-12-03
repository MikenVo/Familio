"""Core Audio and media key handling in the interactive Windows session."""

import ctypes

import comtypes
from pycaw.pycaw import AudioUtilities, IAudioEndpointVolume


def _set_mute(muted: bool) -> bool:
    speakers = AudioUtilities.GetSpeakers()
    endpoint = speakers.Activate(
        IAudioEndpointVolume._iid_, comtypes.CLSCTX_ALL, None,
    ).QueryInterface(IAudioEndpointVolume)
    was_muted = bool(endpoint.GetMute())
    endpoint.SetMute(int(muted), None)
    return was_muted


class WinAudio:
    def mute_and_stop(self, send_media_stop: bool) -> bool:
        if send_media_stop:
            ctypes.windll.user32.keybd_event(0xB2, 0, 0, 0)
            ctypes.windll.user32.keybd_event(0xB2, 0, 2, 0)
        comtypes.CoInitialize()
        try:
            return _set_mute(True)
        finally:
            comtypes.CoUninitialize()

    def restore(self, was_muted: bool) -> None:
        comtypes.CoInitialize()
        try:
            _set_mute(was_muted)
        finally:
            comtypes.CoUninitialize()
