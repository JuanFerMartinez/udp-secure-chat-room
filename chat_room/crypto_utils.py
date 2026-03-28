# Copyright (c) 2025 Juan Fernando Martínez Ruiz
#
# Permission is granted to use, copy, modify, and distribute this software
# for educational and personal purposes, provided that proper credit is given
# to the original author.
#
# Author: Juan Fernando Martínez Ruiz
# LinkedIn: https://www.linkedin.com/in/juanfermartinez/

from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# Dependencia principal del proyecto para RSA-OAEP, RSA-PSS y AES-GCM.
RSA_KEY_SIZE = 2048
AES_KEY_SIZE = 32


def ensure_directory(path):
    # Crea carpetas necesarias para claves y logs sin pedir rutas por consola.
    Path(path).mkdir(parents=True, exist_ok=True)


def generate_rsa_private_key():
    # Genera un par RSA simple y suficiente para el handshake del proyecto.
    return rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)


def save_private_key(private_key, path):
    # Guarda la privada en PEM para poder reutilizarla entre ejecuciones.
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    Path(path).write_bytes(pem)


def save_public_key(public_key, path):
    # La publica se comparte en PEM durante el handshake o por archivo local.
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    Path(path).write_bytes(pem)


def load_private_key(path):
    # Carga una clave privada PEM existente del proyecto.
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def load_public_key(path):
    # Carga una clave publica PEM desde disco.
    return serialization.load_pem_public_key(Path(path).read_bytes())


def public_key_to_pem(public_key):
    # El cliente envia su clave publica como texto dentro del paquete join.
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


def public_key_from_pem(pem_text):
    # El servidor reconstruye la clave publica del cliente desde el join.
    return serialization.load_pem_public_key(pem_text.encode("utf-8"))


def ensure_rsa_key_pair(private_key_path, public_key_path):
    # Reutiliza claves si ya existen; si no, las genera y las deja persistidas.
    private_path = Path(private_key_path)
    public_path = Path(public_key_path)

    if private_path.exists() and public_path.exists():
        private_key = load_private_key(private_path)
        public_key = load_public_key(public_path)
        return private_key, public_key

    ensure_directory(private_path.parent)
    private_key = generate_rsa_private_key()
    public_key = private_key.public_key()
    save_private_key(private_key, private_path)
    save_public_key(public_key, public_path)
    return private_key, public_key


def generate_aes_key():
    # Cada cliente abre una sesion AES propia; luego chat y keep-alive viajan con ella.
    return AESGCM.generate_key(bit_length=AES_KEY_SIZE * 8)


def encrypt_session_key(public_key, aes_key):
    # RSA-OAEP protege la clave AES durante el handshake inicial.
    return public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def decrypt_session_key(private_key, encrypted_key):
    # Solo quien tenga la privada correspondiente puede recuperar la AES.
    return private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def sign_message(private_key, message):
    # RSA-PSS autentica los mensajes del handshake sin cambiar el protocolo.
    return private_key.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def verify_signature(public_key, message, signature):
    # Devuelve True o False para que cliente y servidor validen identidad.
    try:
        public_key.verify(
            signature,
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False


def aes_encrypt(aes_key, nonce, plaintext):
    # AES-GCM cifra y autentica el payload; si cambia algo, luego fallara el descifrado.
    return AESGCM(aes_key).encrypt(nonce, plaintext, None)


def aes_decrypt(aes_key, nonce, ciphertext):
    # Se usa para chat, ping, pong, warning y mensajes de sistema.
    return AESGCM(aes_key).decrypt(nonce, ciphertext, None)
