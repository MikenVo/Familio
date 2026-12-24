import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = (
    Path(os.environ["FAMILIO_DATA_DIR"])
    if os.environ.get("FAMILIO_DATA_DIR")
    else (REPO_ROOT / ".runtime" / "agent")
)
DB_PATH = DATA_DIR / "ogk_agent.db"
LOG_DIR = DATA_DIR / "logs"
IPC_TOKEN_PATH = DATA_DIR / "ipc_token.txt"


def ensure_data_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
