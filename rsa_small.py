#!/usr/bin/env python3
"""RSA-OAEP для маленьких файлов. Нужна библиотека: pip install cryptography

  python rsa_small.py                                  меню
  python rsa_small.py keygen                           -> папка rsa_keys
  python rsa_small.py encrypt [файл] [публичный ключ]  -> файл.enc
  python rsa_small.py decrypt [файл] [приватный ключ]  -> файл без .enc

Результаты появляются на рабочем столе, существующие не перезаписываются.
Если файл или ключ не указаны, откроется окно выбора.
"""
import sys
from getpass import getpass
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import padding, rsa

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                    algorithm=hashes.SHA256(), label=None)


def save(path, data):
    with open(path, "xb") as f:  # существующие файлы не перезаписываем
        f.write(data)


def desktop():
    if sys.platform == "win32":  # учитывает перенос стола в OneDrive
        import os, winreg
        key_name = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_name) as k:
            return Path(os.path.expandvars(winreg.QueryValueEx(k, "Desktop")[0]))
    return Path.home() / "Desktop"


def free(path):
    """Если имя занято, добавляет номер: note (2).txt"""
    new, n = path, 2
    while new.exists():
        new = path.with_name(f"{path.stem} ({n}){path.suffix}")
        n += 1
    return new


def output(name, data):
    path = free(desktop() / name)
    save(path, data)
    print(f"Сохранено: {path}")


def choose(path, title):
    if not path:
        print(f"Выбери в открывшемся окне -> {title}")
        from tkinter import Tk, filedialog
        root = Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(title=title)
        root.destroy()
        if not path:
            sys.exit("Файл не выбран.")
        print(f"  выбрано: {path}")
    return Path(path)


def keygen():
    bits = input("Разрядность 2048 / 3072 / 4096 [3072]: ").strip() or "3072"
    if bits not in ("2048", "3072", "4096"):
        sys.exit("Нужно 2048, 3072 или 4096.")
    password = getpass("Пароль для ключа: ")
    if not password or password != getpass("Ещё раз: "):
        sys.exit("Пароль пустой или не совпал.")
    key = rsa.generate_private_key(public_exponent=65537, key_size=int(bits))
    folder = free(desktop() / "rsa_keys")
    folder.mkdir()
    priv, pub = folder / "private.pem", folder / "public.pem"
    save(priv, key.private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
        ser.BestAvailableEncryption(password.encode())))
    save(pub, key.public_key().public_bytes(
        ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    print(f"Ключи в папке: {folder}")


def encrypt(name=None, key_path=None):
    name = str(choose(name, "ШАГ 1 из 2: ФАЙЛ, который нужно зашифровать"))
    pub = choose(key_path, "ШАГ 2 из 2: ПУБЛИЧНЫЙ КЛЮЧ (public.pem)")
    key = ser.load_pem_public_key(pub.read_bytes())
    data = Path(name).read_bytes()
    limit = key.key_size // 8 - 2 * 32 - 2
    if len(data) > limit:
        sys.exit(f"Файл {len(data)} байт, максимум {limit}. Нужна гибридная схема.")
    output(Path(name).name + ".enc", key.encrypt(data, OAEP))


def decrypt(name=None, key_path=None):
    name = str(choose(name, "ШАГ 1 из 2: ФАЙЛ, который нужно расшифровать (.enc, .bin)"))
    pem = choose(key_path, "ШАГ 2 из 2: ПРИВАТНЫЙ КЛЮЧ (private.pem)").read_bytes()
    try:
        key = ser.load_pem_private_key(pem, None)  # ключ без пароля
    except TypeError:
        key = ser.load_pem_private_key(pem, getpass("Пароль: ").encode())
    src = Path(name)
    result = src.stem if src.suffix.lower() == ".enc" else src.name + ".dec"
    output(result, key.decrypt(src.read_bytes(), OAEP))


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        menu = {"1": "keygen", "2": "encrypt", "3": "decrypt"}
        choice = input("1 - создать ключи, 2 - зашифровать, 3 - расшифровать: ").strip()
        args = [menu[choice]] if choice in menu else []
    try:
        if args == ["keygen"]:
            keygen()
        elif 1 <= len(args) <= 3 and args[0] in ("encrypt", "decrypt"):
            (encrypt if args[0] == "encrypt" else decrypt)(*args[1:])
        else:
            sys.exit(__doc__)
        print("Готово.")
    except FileExistsError as e:
        sys.exit(f"Файл уже существует: {e.filename}")
    except FileNotFoundError as e:
        sys.exit(f"Нет файла: {e.filename}")
    except ValueError:
        sys.exit("Не вышло: неверный пароль, чужой ключ или повреждённый файл.")
