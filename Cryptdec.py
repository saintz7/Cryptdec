"""Окно для rsa_small.py. Оба файла должны лежать в одной папке."""
from pathlib import Path
from tkinter import Tk, StringVar, filedialog, messagebox, ttk

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa

import rsa_small as core


def make_keys(bits, password):
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    folder = core.free(core.desktop() / "rsa_keys")
    folder.mkdir()
    core.save(folder / "private.pem", key.private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
        ser.BestAvailableEncryption(password.encode())))
    core.save(folder / "public.pem", key.public_key().public_bytes(
        ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    return folder


def encrypt(src, key_path):
    key = ser.load_pem_public_key(Path(key_path).read_bytes())
    data = Path(src).read_bytes()
    limit = key.key_size // 8 - 66
    if len(data) > limit:
        raise OverflowError(f"Файл {len(data)} байт, максимум для этого ключа {limit}.")
    out = core.free(core.desktop() / (Path(src).name + ".enc"))
    core.save(out, key.encrypt(data, core.OAEP))
    return out


def decrypt(src, key_path, password):
    pem = Path(key_path).read_bytes()
    try:
        key = ser.load_pem_private_key(pem, None)
    except TypeError:
        key = ser.load_pem_private_key(pem, password.encode())
    src = Path(src)
    name = src.stem if src.suffix.lower() == ".enc" else src.name + ".dec"
    data = key.decrypt(src.read_bytes(), core.OAEP)
    out = core.free(core.desktop() / name)
    core.save(out, data)
    return out


def run(action):
    try:
        messagebox.showinfo("Готово", f"Сохранено:\n{action()}")
    except OverflowError as e:
        messagebox.showerror("Слишком большой файл", str(e))
    except OSError as e:
        messagebox.showerror("Ошибка файла", str(e))
    except (ValueError, TypeError):
        messagebox.showerror("Не вышло", "Неверный пароль, не тот ключ или повреждённый файл.")


def path_row(tab, row, label, var):
    ttk.Label(tab, text=label).grid(row=row, column=0, sticky="w", pady=4)
    ttk.Entry(tab, textvariable=var, width=45).grid(row=row, column=1, padx=6)
    ttk.Button(tab, text="Выбрать…",
               command=lambda: var.set(filedialog.askopenfilename() or var.get())
               ).grid(row=row, column=2)


def password_row(tab, row, label, var):
    ttk.Label(tab, text=label).grid(row=row, column=0, sticky="w", pady=4)
    ttk.Entry(tab, textvariable=var, show="•", width=45).grid(row=row, column=1, padx=6)


def build(root):
    root.title("Cryptdec")
    root.iconbitmap(Path(__file__).with_name("icon.ico"))
    root.resizable(False, False)
    book = ttk.Notebook(root)
    book.pack(padx=8, pady=8)
    enc, dec, gen = (ttk.Frame(book, padding=12) for _ in range(3))
    for tab, title in ((enc, "Зашифровать"), (dec, "Расшифровать"), (gen, "Создать ключи")):
        book.add(tab, text=title)

    src, pub = StringVar(), StringVar()
    path_row(enc, 0, "Файл", src)
    path_row(enc, 1, "Публичный ключ", pub)

    def do_encrypt():
        if not (src.get() and pub.get()):
            return messagebox.showwarning("Cryptdec", "Выбери файл и ключ.")
        run(lambda: encrypt(src.get(), pub.get()))
    ttk.Button(enc, text="Зашифровать", command=do_encrypt).grid(row=3, column=1, pady=8)

    csrc, priv, pw = StringVar(), StringVar(), StringVar()
    path_row(dec, 0, "Файл", csrc)
    path_row(dec, 1, "Приватный ключ", priv)
    password_row(dec, 2, "Пароль (если присутсвует)", pw)

    def do_decrypt():
        if not (csrc.get() and priv.get()):
            return messagebox.showwarning("Cryptdec", "Выбери файл и ключ.")
        run(lambda: decrypt(csrc.get(), priv.get(), pw.get()))
    ttk.Button(dec, text="Расшифровать", command=do_decrypt).grid(row=3, column=1, pady=8)

    bits, p1, p2 = StringVar(value="3072"), StringVar(), StringVar()
    ttk.Label(gen, text="Разрядность").grid(row=0, column=0, sticky="w", pady=4)
    ttk.Combobox(gen, textvariable=bits, values=("2048", "3072", "4096"),
                 state="readonly", width=8).grid(row=0, column=1, sticky="w", padx=6)
    password_row(gen, 1, "Пароль", p1)
    password_row(gen, 2, "Ещё раз", p2)

    def do_keys():
        if not p1.get() or p1.get() != p2.get():
            return messagebox.showwarning("Cryptdec", "Пароль пустой или не совпал.")
        run(lambda: make_keys(int(bits.get()), p1.get()))
    ttk.Button(gen, text="Создать", command=do_keys).grid(row=3, column=1, pady=8)


if __name__ == "__main__":
    root = Tk()
    build(root)
    root.mainloop()
