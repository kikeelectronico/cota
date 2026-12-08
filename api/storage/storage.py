import os
import shutil
from pathlib import Path

FIRMWARE_STORAGE_PATH = Path(os.environ.get("FIRMWARE_STORAGE_PATH", "firmwares")).resolve()


def get_firmware_storage_path(firmware_id: str) -> Path:
    firmware_path = (FIRMWARE_STORAGE_PATH / firmware_id).resolve()
    if not firmware_path.is_relative_to(FIRMWARE_STORAGE_PATH):
        raise ValueError("Invalid firmware path")

    return firmware_path


def get_firmware_path(firmware_id: str) -> Path:
    firmware_path = get_firmware_storage_path(firmware_id)
    if not firmware_path.is_file():
        raise FileNotFoundError("Firmware binary not found")

    return firmware_path


def save_firmware_binary(firmware_id: str, binary_file):
    firmware_path = get_firmware_storage_path(firmware_id)
    FIRMWARE_STORAGE_PATH.mkdir(parents=True, exist_ok=True)
    with firmware_path.open("wb") as firmware:
        shutil.copyfileobj(binary_file, firmware)


def delete_firmware_binary(firmware_id: str):
    firmware_path = get_firmware_storage_path(firmware_id)
    if firmware_path.exists():
        firmware_path.unlink()
