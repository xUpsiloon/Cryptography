import base64
import os
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import customtkinter as ctk
from CTkMessagebox import CTkMessagebox


def encrypt(password, path):
  if not password:
    CTkMessagebox(
        title="Technical error", message="Need a password", icon="cancel"
    )
    return
  salt = os.urandom(16)

  kdf = PBKDF2HMAC(
      algorithm=hashes.SHA256(),
      length=32,
      salt=salt,
      iterations=4800000,
  )

  key = base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))
  cipher_suite = Fernet(key)

  with open(path, "rb") as f:
    contenu = f.read()

  cipher_text = cipher_suite.encrypt(contenu)

  with open(path + ".lock", "wb") as f:
    f.write(salt + b"ceci est un separateur" + cipher_text)
    os.remove(path)

  afficher_succes()
  return cipher_text


def decrypt(password, path):
  try:
    with open(path, "rb") as f:
      salt, text = f.read().split(b"ceci est un separateur", 1)
  except FileNotFoundError:
    print(f"Erreur : {path} introuvable.")
    raise SystemExit(1)

  kdf_decode = PBKDF2HMAC(
      algorithm=hashes.SHA256(),
      length=32,
      salt=salt,
      iterations=4800000,
  )
  key_decode = base64.urlsafe_b64encode(kdf_decode.derive(password.encode()))
  cipher_suite_decode = Fernet(key_decode)

  try:
    plain_text = cipher_suite_decode.decrypt(text)
    new_path = path[:-5] if path.endswith(".lock") else path + ".decrypted"

    with open(new_path, "wb") as f:
      f.write(plain_text)
      os.remove(path)
    afficher_succes()
  except InvalidToken:
    CTkMessagebox(
        title="Erreur",
        message="Mot de passe incorrect ou fichier .lock corrompu/invalide.",
        icon="cancel",
    )
  except Exception as e:
    CTkMessagebox(
        title="Technical error", message=f"Détail : {str(e)}", icon="cancel"
    )


# Fonctions de sélection séparées pour éviter les conflits de variables globales
def choisir_fichier_encrypt():
  global path_enc
  chemin = ctk.filedialog.askopenfilename(
      title="Choisir un fichier", filetypes=[("Tous les fichiers", "*.*")]
  )
  if chemin:
    path_enc = chemin
    pathLabel_enc.configure(text="Path of the file : " + path_enc)


def choisir_fichier_decrypt():
  global path_dec
  chemin = ctk.filedialog.askopenfilename(
      title="Choisir un fichier lock",
      filetypes=[
          ("Fichiers lock", "*.lock"),
          ("Tous les fichiers", "*.*"),
      ],
  )
  if chemin:
    path_dec = chemin
    pathLabel_dec.configure(text="Path of the file : " + path_dec)


def afficher_succes():
  CTkMessagebox(
      title="Succès",
      message="Opération effectuée avec succès !",
      icon="check",
      option_1="OK",
  )


try:
  ctk.set_appearance_mode("dark")

  app = ctk.CTk()
  app.geometry("400x500")

  onglets = ctk.CTkTabview(app)
  onglets.pack(fill="both", expand=True)

  onglets.add("Encrypt")
  onglets.add("Decrypt")

  app.title("Simple cryptography system")

  # --- Onglet Encrypt ---
  label_enc = ctk.CTkLabel(
      onglets.tab("Encrypt"), text="Encryption", font=("Arial", 20, "bold")
  )
  label_enc.pack(pady=10)
  path_enc = None

  chose_a_file_enc = ctk.CTkButton(
      onglets.tab("Encrypt"),
      text="Chose a file",
      corner_radius=20,
      fg_color="#1E90FF",
      hover_color="#4682B4",
      command=choisir_fichier_encrypt,
  )
  chose_a_file_enc.pack(pady=10)

  pathLabel_enc = ctk.CTkLabel(
      onglets.tab("Encrypt"),
      text="Path of the file : ",
      font=("Arial", 16, "bold"),
      text_color="#FFFFFF",
      wraplength=300,
  )
  pathLabel_enc.pack(pady=10)

  password_entry_enc = ctk.CTkEntry(
      onglets.tab("Encrypt"), placeholder_text="Password", width=220
  )
  password_entry_enc.pack(pady=10)

  encrypt_button = ctk.CTkButton(
      onglets.tab("Encrypt"),
      text="Encrypt",
      corner_radius=20,
      fg_color="#1E90FF",
      hover_color="#4682B4",
      command=lambda: encrypt(password_entry_enc.get(), path_enc),
  )
  encrypt_button.pack(pady=10)

  # --- Onglet Decrypt ---
  label_dec = ctk.CTkLabel(
      onglets.tab("Decrypt"), text="Decryption", font=("Arial", 20, "bold")
  )
  label_dec.pack(pady=10)
  path_dec = None

  chose_a_file_dec = ctk.CTkButton(
      onglets.tab("Decrypt"),
      text="Chose a file",
      corner_radius=20,
      fg_color="#1E90FF",
      hover_color="#4682B4",
      command=choisir_fichier_decrypt,
  )
  chose_a_file_dec.pack(pady=10)

  pathLabel_dec = ctk.CTkLabel(
      onglets.tab("Decrypt"),
      text="Path of the file : ",
      font=("Arial", 16, "bold"),
      text_color="#FFFFFF",
      wraplength=300,
  )
  pathLabel_dec.pack(pady=10)

  password_entry_dec = ctk.CTkEntry(
      onglets.tab("Decrypt"), placeholder_text="Password", width=220
  )
  password_entry_dec.pack(pady=10)

  decrypt_button = ctk.CTkButton(
      onglets.tab("Decrypt"),
      text="Decrypt",
      corner_radius=20,
      fg_color="#1E90FF",
      hover_color="#4682B4",
      command=lambda: decrypt(password_entry_dec.get(), path_dec),
  )
  decrypt_button.pack(pady=10)

  app.mainloop()
except Exception as e:
  CTkMessagebox(title="Technical error", message=f"Détail : {str(e)}", icon="cancel")