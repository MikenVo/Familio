import os
from pathlib import Path

DATA_DIR = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Familio"
DB_PATH = DATA_DIR / "ogk_agent.db"
LOG_DIR = DATA_DIR / "logs"
IPC_TOKEN_PATH = DATA_DIR / "ipc_token.txt"

def ensure_data_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)