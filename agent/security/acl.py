import ctypes
import subprocess
from pathlib import Path

from agent.config import DATA_DIR, IPC_TOKEN_PATH, ensure_data_dirs

# SID chuẩn của Windows (không phụ thuộc ngôn ngữ OS)
SID_SYSTEM = "*S-1-5-18"
SID_ADMINS = "*S-1-5-32-544"
SID_USERS = "*S-1-5-32-545"


def is_admin_or_system() -> bool:
    """Kiểm tra tiến trình hiện tại có quyền Administrator hoặc LocalSystem không."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run_icacls(args: list[str]) -> str:
    cmd = ["icacls", *args]
    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if result.returncode != 0:
        err = (result.stderr or result.stdout).strip()
        raise RuntimeError(f"icacls thất bại ({' '.join(cmd)}): {err}")
    return result.stdout.strip()


def apply_data_dir_acl(target_dir: Path = DATA_DIR) -> None:
    """
    Khóa quyền thư mục dữ liệu ProgramData:
    Chỉ SYSTEM và Administrators có toàn quyền (Full Control).
    """
    if not is_admin_or_system():
        raise PermissionError("Cần chạy với quyền Administrator hoặc LocalSystem để đặt ACL.")

    ensure_data_dirs()
    path_str = str(target_dir)

    # Bước 1: Đưa toàn bộ tệp/thư mục con về trạng thái kế thừa sạch (xóa quyền thừa nếu tạo tay)
    _run_icacls([path_str, "/reset", "/T", "/C"])

    # Bước 2: Ngắt kế thừa từ C:\ProgramData, chỉ giữ lại SYSTEM và Administrators
    _run_icacls([
        path_str,
        "/inheritance:r",
        "/grant:r",
        f"{SID_SYSTEM}:(OI)(CI)F",
        f"{SID_ADMINS}:(OI)(CI)F",
    ])


def apply_ipc_token_acl(token_file: Path = IPC_TOKEN_PATH) -> None:
    """
    Dành cho Hợp đồng 2: riêng tệp ipc_token.txt cho phép nhóm Users chỉ đọc (R)
    để Tray UI đọc được token nhưng không thể sửa hay xóa.
    """
    if not is_admin_or_system():
        raise PermissionError("Cần chạy với quyền Administrator hoặc LocalSystem để đặt ACL.")
    if not token_file.exists():
        raise FileNotFoundError(f"Không tìm thấy tệp token: {token_file}")

    _run_icacls([
        str(token_file),
        "/inheritance:r",
        "/grant:r",
        f"{SID_SYSTEM}:F",
        f"{SID_ADMINS}:F",
        f"{SID_USERS}:R",
    ])


if __name__ == "__main__":
    apply_data_dir_acl()
    print(f"Đã thiết lập ACL thành công cho: {DATA_DIR}")