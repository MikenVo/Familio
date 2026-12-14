"""Core Audio and media key handling in the interactive Windows session."""

from __future__ import annotations

import ctypes
import logging

import comtypes
from pycaw.pycaw import AudioUtilities, IAudioEndpointVolume

LOG = logging.getLogger(__name__)
_RPC_E_CHANGED_MODE = -2147417850


def _resolve_volume_endpoint():
    """Resolve IAudioEndpointVolume across pycaw 20240210 and newer wrapper APIs."""
    speakers = AudioUtilities.GetSpeakers()
    if speakers is None:
        raise RuntimeError("Không tìm thấy thiết bị âm thanh đầu ra.")

    # Newer pycaw AudioDevice wrapper exposes .EndpointVolume directly
    endpoint = getattr(speakers, "EndpointVolume", None)
    if endpoint is not None and hasattr(endpoint, "GetMute") and hasattr(endpoint, "SetMute"):
        return endpoint

    # pycaw==20240210 returns IMMDevice with .Activate(...)
    activate = getattr(speakers, "Activate", None)
    if callable(activate):
        interface = activate(IAudioEndpointVolume._iid_, comtypes.CLSCTX_ALL, None)
        return interface.QueryInterface(IAudioEndpointVolume)

    # Fallback if wrapper stores underlying IMMDevice in _dev
    raw_dev = getattr(speakers, "_dev", None)
    if raw_dev is not None and hasattr(raw_dev, "Activate"):
        interface = raw_dev.Activate(IAudioEndpointVolume._iid_, comtypes.CLSCTX_ALL, None)
        return interface.QueryInterface(IAudioEndpointVolume)

    raise RuntimeError("API thiết bị âm thanh pycaw không được hỗ trợ.")


def _set_mute(muted: bool) -> bool:
    endpoint = _resolve_volume_endpoint()
    was_muted = bool(endpoint.GetMute())
    endpoint.SetMute(int(bool(muted)), None)
    return was_muted


def _with_com(action):
    initialized = False
    try:
        comtypes.CoInitialize()
        initialized = True
    except OSError as exc:
        if getattr(exc, "winerror", None) != _RPC_E_CHANGED_MODE:
            raise
    try:
        return action()
    finally:
        if initialized:
            try:
                comtypes.CoUninitialize()
            except Exception:
                pass


class WinAudio:
    def mute_and_stop(self, send_media_stop: bool) -> bool:
        if send_media_stop:
            try:
                ctypes.windll.user32.keybd_event(0xB2, 0, 0, 0)
                ctypes.windll.user32.keybd_event(0xB2, 0, 2, 0)
            except Exception:
                LOG.debug("Không thể gửi phím VK_MEDIA_STOP", exc_info=True)
        return _with_com(lambda: _set_mute(True))

    def restore(self, was_muted: bool) -> None:
        _with_com(lambda: _set_mute(bool(was_muted)))
