"""Windows-only adapter for the local Familio Agent pipe."""

import ntsecuritycon
import win32con
import win32file
import win32pipe
import win32security

PIPE_PATH = r"\\.\pipe\FamilioAgent"
TRUSTED_OWNERS = {"S-1-5-18", "S-1-5-32-544"}


class PipeClient:
    def __init__(self):
        # SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION
        identification = 0x00100000 | 0x00010000
        access = ntsecuritycon.FILE_GENERIC_READ | ntsecuritycon.FILE_WRITE_DATA
        self.handle = win32file.CreateFile(
            PIPE_PATH, access, 0, None, win32con.OPEN_EXISTING, identification, None,
        )
        try:
            descriptor = win32security.GetSecurityInfo(
                self.handle, win32security.SE_FILE_OBJECT, win32security.OWNER_SECURITY_INFORMATION,
            )
            owner = win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner())
            if owner not in TRUSTED_OWNERS:
                raise PermissionError("Chủ sở hữu Named Pipe không phải SYSTEM hoặc Administrators")
        except Exception:
            self.close()
            raise

    def receive(self) -> bytes | None:
        _, available, _ = win32pipe.PeekNamedPipe(self.handle, 1)
        if available == 0:
            return None
        _, data = win32file.ReadFile(self.handle, min(available, 8192))
        return data

    def send(self, data: bytes) -> None:
        _, written = win32file.WriteFile(self.handle, data)
        if written != len(data):
            raise ConnectionError("Ghi Named Pipe chưa đủ dữ liệu")

    def close(self) -> None:
        self.handle.Close()
