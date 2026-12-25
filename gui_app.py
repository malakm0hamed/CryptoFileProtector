# Authors: Rovana Sameh Samy (DecryptTab & integrity verification UI) + team
import os
from tkinter import filedialog, messagebox

import customtkinter as ctk

from key_manager import (
    DEFAULT_KEYS_DIR,
    generate_rsa_keys,
    generate_symmetric_keys,
    key_paths,
    rsa_keys_exist,
)
from main_controller import ProtectionError, protect_file, recover_and_verify_file

DEFAULT_PUB_KEY, DEFAULT_PRIV_KEY = key_paths(DEFAULT_KEYS_DIR)
GREEN = "#2e9e4f"
RED = "#d93a3a"
ORANGE = "#d9822b"
GRAY = "#3a3f47"


def set_entry(entry, value):
    entry.delete(0, "end")
    entry.insert(0, value)


def set_textbox(box, text):
    box.configure(state="normal")
    box.delete("1.0", "end")
    box.insert("1.0", text)
    box.configure(state="disabled")


def short_hex(hex_text: str, head: int = 48) -> str:
    size = len(hex_text) // 2
    body = hex_text if len(hex_text) <= head else hex_text[:head] + "..."
    return f"{body}  ({size} bytes)"


class EncryptTab(ctk.CTkFrame):
    def __init__(self, master, app):
        super().__init__(master, fg_color="transparent")
        self.app = app
        self.output_is_custom = False
        self.columnconfigure(1, weight=1)
        self.rowconfigure(7, weight=1)

        ctk.CTkLabel(
            self, text="Encrypt & Protect a File", font=ctk.CTkFont(size=20, weight="bold")
        ).grid(row=0, column=0, columnspan=2, padx=20, pady=(16, 12), sticky="w")

        ctk.CTkButton(self, text="Browse File", width=170, command=self.browse_file).grid(
            row=1, column=0, padx=(20, 10), pady=6, sticky="w")
        self.input_entry = ctk.CTkEntry(self, placeholder_text="No file selected (.txt / .docx / .pptx)")
        self.input_entry.grid(row=1, column=1, padx=(0, 20), pady=6, sticky="ew")

        ctk.CTkButton(self, text="Select Public Key", width=170, command=self.browse_public_key).grid(
            row=2, column=0, padx=(20, 10), pady=6, sticky="w")
        self.key_entry = ctk.CTkEntry(self)
        self.key_entry.grid(row=2, column=1, padx=(0, 20), pady=6, sticky="ew")
        self.key_entry.insert(0, DEFAULT_PUB_KEY)

        ctk.CTkButton(self, text="Save .sec As", width=170, command=self.choose_output).grid(
            row=3, column=0, padx=(20, 10), pady=6, sticky="w")
        self.output_entry = ctk.CTkEntry(self, placeholder_text="Auto-generated .sec path")
        self.output_entry.grid(row=3, column=1, padx=(0, 20), pady=6, sticky="ew")

        ctk.CTkButton(
            self, text="Encrypt & Protect File", height=40,
            font=ctk.CTkFont(size=15, weight="bold"), command=self.run_protection,
        ).grid(row=4, column=0, columnspan=2, padx=20, pady=(14, 6), sticky="ew")

        ctk.CTkButton(
            self, text="Generate New RSA Keys", height=28, fg_color="transparent",
            border_width=1, command=self.app.generate_keys,
        ).grid(row=5, column=0, columnspan=2, padx=20, pady=(0, 6), sticky="ew")

        self.status_label = ctk.CTkLabel(self, text="", wraplength=700, justify="left", anchor="w")
        self.status_label.grid(row=6, column=0, columnspan=2, padx=20, pady=4, sticky="ew")

        self.stages_box = ctk.CTkTextbox(self, height=170, font=ctk.CTkFont(family="Courier", size=12))
        self.stages_box.grid(row=7, column=0, columnspan=2, padx=20, pady=(4, 10), sticky="nsew")
        set_textbox(self.stages_box, "Integrity-protection stages will appear here after encryption.")

    def show_status(self, message, color):
        self.status_label.configure(text=message, text_color=color)

    def browse_file(self):
        path = filedialog.askopenfilename(
            title="Select File to Encrypt",
            filetypes=[("Supported files", "*.txt *.docx *.pptx")],
        )
        if not path:
            return
        set_entry(self.input_entry, path)
        if not self.output_is_custom:
            set_entry(self.output_entry, path + ".sec")

    def browse_public_key(self):
        path = filedialog.askopenfilename(
            title="Select Public Key", filetypes=[("PEM files", "*.pem"), ("All files", "*.*")])
        if path:
            set_entry(self.key_entry, path)

    def choose_output(self):
        input_path = self.input_entry.get().strip()
        initial_name = os.path.basename(input_path) + ".sec" if input_path else ""
        path = filedialog.asksaveasfilename(
            title="Save Protected File As", defaultextension=".sec", initialfile=initial_name,
            filetypes=[("Secure package", "*.sec"), ("All files", "*.*")])
        if path:
            set_entry(self.output_entry, path)
            self.output_is_custom = True

    def run_protection(self):
        input_path = self.input_entry.get().strip()
        pub_key_path = self.key_entry.get().strip()
        output_path = self.output_entry.get().strip()

        if not input_path:
            return self.show_status("Error: Please select a file to encrypt first.", RED)
        if not os.path.isfile(input_path):
            return self.show_status(f"Error: File not found: {input_path}", RED)
        if not pub_key_path or not os.path.isfile(pub_key_path):
            return self.show_status(f"Error: Public key not found: {pub_key_path or '(empty)'}", RED)
        if not output_path:
            output_path = input_path + ".sec"
        if not output_path.lower().endswith(".sec"):
            output_path += ".sec"
        set_entry(self.output_entry, output_path)
        if not os.path.isdir(os.path.dirname(output_path) or "."):
            return self.show_status("Error: Output folder does not exist.", RED)

        try:
            result = protect_file(input_path, output_path, pub_key_path, generate_symmetric_keys())
        except Exception as error:
            return self.show_status(f"Error: {error}", RED)

        s = result["stages"]
        self.show_status(
            "Success: file encrypted and protected.\n"
            f"Source: {input_path}\nOutput: {output_path}\n"
            "Everything needed for recovery (including the DES key) is inside the .sec file, "
            "protected by RSA. Only the private key is required to decrypt it.",
            GREEN,
        )
        set_textbox(self.stages_box, (
            "INTEGRITY PATH  (SHA-256 -> DES -> AES -> RSA)\n"
            f"1. SHA-256 of file : {s['sha256']}\n"
            f"2. DES-CBC         : {short_hex(s['des_cipher'])}\n"
            f"3. AES-256-CBC     : {short_hex(s['aes_cipher'])}\n"
            f"4. RSA-2048 (OAEP) : {short_hex(s['rsa_cipher'])}\n\n"
            "CONFIDENTIALITY PATH\n"
            f"File encrypted with AES-256-CBC: {len(result['ciphertext'])} bytes\n"
            f"AES key protected with RSA     : {short_hex(s['enc_aes_key'])}"
        ))


class DecryptTab(ctk.CTkFrame):
    def __init__(self, master, app):
        super().__init__(master, fg_color="transparent")
        self.app = app
        self.columnconfigure(1, weight=1)
        self.rowconfigure(8, weight=1)

        ctk.CTkLabel(
            self, text="Decrypt & Verify Integrity", font=ctk.CTkFont(size=20, weight="bold")
        ).grid(row=0, column=0, columnspan=2, padx=20, pady=(16, 12), sticky="w")

        ctk.CTkButton(self, text="Browse .sec File", width=170, command=self.browse_sec_file).grid(
            row=1, column=0, padx=(20, 10), pady=6, sticky="w")
        self.sec_entry = ctk.CTkEntry(self, placeholder_text="Select a .sec file")
        self.sec_entry.grid(row=1, column=1, padx=(0, 20), pady=6, sticky="ew")

        ctk.CTkButton(self, text="Select Private Key", width=170, command=self.browse_private_key).grid(
            row=2, column=0, padx=(20, 10), pady=6, sticky="w")
        self.priv_key_entry = ctk.CTkEntry(self)
        self.priv_key_entry.grid(row=2, column=1, padx=(0, 20), pady=6, sticky="ew")
        self.priv_key_entry.insert(0, DEFAULT_PRIV_KEY)

        ctk.CTkButton(self, text="Save Recovered As", width=170, command=self.choose_recovered_output).grid(
            row=3, column=0, padx=(20, 10), pady=6, sticky="w")
        self.output_entry = ctk.CTkEntry(
            self, placeholder_text="Optional - default: recovered_<original name> next to the .sec file")
        self.output_entry.grid(row=3, column=1, padx=(0, 20), pady=6, sticky="ew")

        ctk.CTkButton(
            self, text="Decrypt & Verify File", height=40,
            font=ctk.CTkFont(size=15, weight="bold"), command=self.run_decrypt_and_verify,
        ).grid(row=4, column=0, columnspan=2, padx=20, pady=(14, 8), sticky="ew")

        self.badge_label = ctk.CTkLabel(
            self, text="Integrity Status: Pending", font=ctk.CTkFont(size=14, weight="bold"),
            fg_color=GRAY, text_color="#ffffff", corner_radius=8, padx=14, pady=6)
        self.badge_label.grid(row=5, column=0, columnspan=2, padx=20, pady=(4, 6), sticky="w")

        self.details_label = ctk.CTkLabel(self, text="", wraplength=700, justify="left", anchor="w")
        self.details_label.grid(row=6, column=0, columnspan=2, padx=20, pady=(2, 4), sticky="ew")

        self.stages_box = ctk.CTkTextbox(self, height=170, font=ctk.CTkFont(family="Courier", size=12))
        self.stages_box.grid(row=8, column=0, columnspan=2, padx=20, pady=(4, 10), sticky="nsew")
        set_textbox(self.stages_box, "Reverse-chain stages will appear here after decryption.")

    def set_badge(self, text, color):
        self.badge_label.configure(text=f"Integrity Status: {text}", fg_color=color, text_color="#ffffff")

    def show_details(self, message, color):
        self.details_label.configure(text=message, text_color=color)

    def browse_sec_file(self):
        path = filedialog.askopenfilename(
            title="Select Protected .sec File",
            filetypes=[("Secure package", "*.sec"), ("All files", "*.*")])
        if path:
            set_entry(self.sec_entry, path)

    def browse_private_key(self):
        path = filedialog.askopenfilename(
            title="Select Private Key", filetypes=[("PEM files", "*.pem"), ("All files", "*.*")])
        if path:
            set_entry(self.priv_key_entry, path)

    def choose_recovered_output(self):
        path = filedialog.asksaveasfilename(
            title="Save Recovered File As",
            filetypes=[("Supported files", "*.txt *.docx *.pptx"), ("All files", "*.*")])
        if path:
            set_entry(self.output_entry, path)

    def run_decrypt_and_verify(self):
        sec_path = self.sec_entry.get().strip()
        priv_key_path = self.priv_key_entry.get().strip()
        output_path = self.output_entry.get().strip() or None

        if not sec_path or not os.path.isfile(sec_path):
            self.set_badge("Error", ORANGE)
            return self.show_details("Error: please select an existing .sec file.", RED)
        if not priv_key_path or not os.path.isfile(priv_key_path):
            self.set_badge("Error", ORANGE)
            return self.show_details(f"Error: private key not found: {priv_key_path or '(empty)'}", RED)

        try:
            res = recover_and_verify_file(
                sec_path=sec_path, priv_key_path=priv_key_path, output_recovered_path=output_path)
        except ProtectionError as error:
            # Decryption itself failed: NOT the same thing as a hash mismatch
            self.set_badge("Error (could not decrypt)", ORANGE)
            self.show_details(f"{error.stage} failed.\n{error.reason}", RED)
            set_textbox(self.stages_box, "No result: decryption did not complete.")
            return
        except Exception as error:
            self.set_badge("Error", ORANGE)
            self.show_details(f"Unexpected error: {type(error).__name__} - {error}", RED)
            return

        if res["is_match"]:
            self.set_badge("Match (Verified - file is authentic)", GREEN)
        else:
            self.set_badge("Not Match (file was modified)", RED)
        self.show_details(
            f"Recovered file: {res['recovered_path']}", GREEN if res["is_match"] else RED)

        s = res["stages"]
        set_textbox(self.stages_box, (
            "REVERSE INTEGRITY CHAIN  (RSA -> AES -> DES)\n"
            f"1. RSA decrypt -> AES output : {short_hex(s['aes_cipher'])}\n"
            f"2. AES decrypt -> DES output : {short_hex(s['des_cipher'])}\n"
            f"3. DES decrypt -> original SHA-256\n\n"
            f"Original SHA-256 : {res['original_hash_hex']}\n"
            f"Recovered SHA-256: {res['recovered_hash_hex']}\n"
            f"Comparison       : {res['status']}"
        ))


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Crypto File Protector")
        self.geometry("820x700")
        self.minsize(760, 620)

        self.tabview = ctk.CTkTabview(self)
        self.tabview.pack(fill="both", expand=True, padx=20, pady=20)
        self.encrypt_tab = EncryptTab(self.tabview.add("Encrypt & Protect"), self)
        self.encrypt_tab.pack(fill="both", expand=True)
        self.decrypt_tab = DecryptTab(self.tabview.add("Decrypt & Verify"), self)
        self.decrypt_tab.pack(fill="both", expand=True)

        if not rsa_keys_exist():
            generate_rsa_keys()
            self.encrypt_tab.show_status(
                f"No RSA keys were found, so a new pair was created in:\n{DEFAULT_KEYS_DIR}", GREEN)

    def generate_keys(self):
        overwrite = False
        if rsa_keys_exist():
            overwrite = messagebox.askyesno(
                "Replace RSA keys?",
                "RSA keys already exist.\n\nGenerating new keys will make every file protected "
                "with the old public key IMPOSSIBLE to decrypt.\n\nReplace them?")
            if not overwrite:
                return
        pub, priv = generate_rsa_keys(overwrite=overwrite)
        set_entry(self.encrypt_tab.key_entry, pub)
        set_entry(self.decrypt_tab.priv_key_entry, priv)
        self.encrypt_tab.show_status(f"New RSA key pair generated in:\n{DEFAULT_KEYS_DIR}", GREEN)


def main():
    ctk.set_appearance_mode("System")
    ctk.set_default_color_theme("blue")
    App().mainloop()


if __name__ == "__main__":
    main()
