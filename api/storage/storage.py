import os
from pathlib import Path

FIRMWARE_STORAGE_PATH = Path(os.environ.get("FIRMWARE_STORAGE_PATH", "firmwares")).resolve()


def get_firmware_path(binary_path: str) -> Path:
    firmware_path = (FIRMWARE_STORAGE_PATH / binary_path).resolve()
    if not firmware_path.is_relative_to(FIRMWARE_STORAGE_PATH):
        raise ValueError("Invalid firmware path")
    if not firmware_path.is_file():
        raise FileNotFoundError("Firmware binary not found")

    return firmware_path
