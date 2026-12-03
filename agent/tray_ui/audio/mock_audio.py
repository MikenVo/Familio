import logging


class MockAudio:
    def __init__(self):
        self.muted = False

    def mute_and_stop(self, send_media_stop: bool) -> bool:
        previous = self.muted
        self.muted = True
        logging.info("Mock audio_mute stop=%s was_muted=%s", send_media_stop, previous)
        return previous

    def restore(self, was_muted: bool) -> None:
        self.muted = was_muted
        logging.info("Mock audio_restore is_muted=%s", was_muted)
