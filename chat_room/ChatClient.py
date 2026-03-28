# Copyright (c) 2025 Juan Fernando Martínez Ruiz
#
# Permission is granted to use, copy, modify, and distribute this software
# for educational and personal purposes, provided that proper credit is given
# to the original author.
#
# Author: Juan Fernando Martínez Ruiz
# LinkedIn: https://www.linkedin.com/in/juanfermartinez/

import os
import socket
import threading
from pathlib import Path

from crypto_utils import (
    aes_decrypt,
    aes_encrypt,
    encrypt_session_key,
    ensure_directory,
    ensure_rsa_key_pair,
    generate_aes_key,
    load_public_key,
    public_key_to_pem,
    sign_message,
    verify_signature,
)
from protocol_utils import decode_bytes, encode_bytes, json_bytes, parse_json


SERVER_HOST = "127.0.0.1"
SERVER_PORT = 65432
BUFFER_SIZE = 65535

BASE_DIR = Path(__file__).resolve().parent
KEYS_DIR = BASE_DIR / "keys"
SERVER_PUBLIC_KEY_PATH = KEYS_DIR / "server_public_key.pem"


def build_join_signature_payload(username, client_public_key, encrypted_session_key):
    # Debe coincidir exactamente con el servidor para que la firma del join sea valida.
    return json_bytes(
        {
            "encrypted_session_key": encrypted_session_key,
            "type": "join",
            "username": username,
            "client_public_key": client_public_key,
        }
    )


def build_join_ack_signature_payload(status, message, username):
    # Debe coincidir exactamente con el servidor para verificar el join_ack firmado.
    return json_bytes(
        {
            "message": message,
            "status": status,
            "type": "join_ack",
            "username": username,
        }
    )


class ChatClient:
    def __init__(self, username):
        self.username = username
        self.server_address = (SERVER_HOST, SERVER_PORT)
        # Cliente UDP simple: usa las constantes del codigo y no pide host ni puerto.
        self.client_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.client_socket.settimeout(1.0)
        self.running = True
        self.listener_thread = None
        self.server_public_key = None
        self.client_private_key = None
        self.client_public_key = None
        self.session_key = None

    def start(self):
        # Primero se cargan claves locales y luego se hace el handshake con el servidor.
        if not self.load_keys():
            return

        if not self.perform_handshake():
            self.stop(show_message=False)
            return

        # Hilo aparte para escuchar mientras el usuario sigue escribiendo mensajes.
        self.listener_thread = threading.Thread(target=self.receive_loop, daemon=True)
        self.listener_thread.start()

        print(f"Connected to chat server at {SERVER_HOST}:{SERVER_PORT}")
        print("Type messages and press Enter. Type 'exit' to leave.")

        try:
            # Desde aqui en adelante, el cliente solo manda payloads dentro del sobre AES.
            while self.running:
                try:
                    message = input()
                except EOFError:
                    message = "exit"
                except KeyboardInterrupt:
                    print()
                    message = "exit"

                if not self.running:
                    break

                if message.strip().lower() == "exit":
                    self.send_secure_payload({"type": "leave"})
                    break

                self.send_secure_payload({"type": "chat", "message": message})
        finally:
            self.stop()

    def load_keys(self):
        # Supuesto importante: el cliente ya tiene localmente la publica del servidor.
        if not SERVER_PUBLIC_KEY_PATH.exists():
            print(f"Server public key not found at {SERVER_PUBLIC_KEY_PATH}")
            return False

        ensure_directory(KEYS_DIR)
        key_prefix = self.sanitize_username(self.username)
        private_key_path = KEYS_DIR / f"{key_prefix}_private_key.pem"
        public_key_path = KEYS_DIR / f"{key_prefix}_public_key.pem"

        self.server_public_key = load_public_key(SERVER_PUBLIC_KEY_PATH)
        self.client_private_key, self.client_public_key = ensure_rsa_key_pair(
            private_key_path,
            public_key_path,
        )
        # Cada cliente crea su AES de sesion antes de iniciar el handshake.
        self.session_key = generate_aes_key()
        return True

    def perform_handshake(self):
        # Fase 1: el cliente prepara su publica y cifra la AES con la publica del servidor.
        client_public_key_pem = public_key_to_pem(self.client_public_key)
        encrypted_session_key = encode_bytes(
            encrypt_session_key(self.server_public_key, self.session_key)
        )
        # Fase 2: firma el join con su privada para autenticarse ante el servidor.
        signature_payload = build_join_signature_payload(
            self.username,
            client_public_key_pem,
            encrypted_session_key,
        )
        packet = {
            "type": "join",
            "username": self.username,
            "client_public_key": client_public_key_pem,
            "encrypted_session_key": encrypted_session_key,
            "signature": encode_bytes(sign_message(self.client_private_key, signature_payload)),
        }
        self.send_packet(packet)

        try:
            # Fase 3: espera el join_ack firmado por el servidor.
            data, _ = self.client_socket.recvfrom(BUFFER_SIZE)
            response = parse_json(data)
        except Exception:
            print("Could not complete handshake with the server.")
            return False

        if response.get("type") != "join_ack":
            print("Unexpected handshake response from the server.")
            return False

        try:
            # Si esta verificacion falla, el cliente no confia en el servidor.
            signature = decode_bytes(response["signature"])
            signed_payload = build_join_ack_signature_payload(
                response.get("status"),
                response.get("message"),
                response.get("username"),
            )
            if not verify_signature(self.server_public_key, signed_payload, signature):
                raise ValueError("invalid server signature")
        except Exception:
            print("Server authentication failed.")
            return False

        if response.get("status") != "ok":
            print(response.get("message", "Join rejected by server."))
            return False

        print(response.get("message", "Connected."))
        return True

    def receive_loop(self):
        # Escucha continuamente lo que manda el servidor mientras el cliente siga vivo.
        while self.running:
            try:
                data, _ = self.client_socket.recvfrom(BUFFER_SIZE)
            except socket.timeout:
                continue
            except OSError:
                break

            try:
                packet = parse_json(data)
                if packet.get("type") != "secure":
                    continue
                payload = self.decrypt_payload(packet)
            except Exception:
                continue

            self.handle_payload(payload)

    def handle_payload(self, payload):
        # El cliente procesa chat, keep-alive, warnings y mensajes de sistema.
        payload_type = payload.get("type")

        if payload_type == "ping":
            # Keep-alive: responde enseguida para que el servidor mida RTT y actividad.
            self.send_secure_payload({"type": "pong", "ping_id": payload.get("ping_id")})
            return

        if payload_type == "chat":
            # El RTT mostrado es el ultimo RTT valido calculado por el servidor para ese emisor.
            sender = payload.get("sender", "unknown")
            message = payload.get("message", "")
            rtt_ms = payload.get("rtt_ms")
            rtt_text = f"{rtt_ms} ms" if rtt_ms is not None else "N/A"
            print(f"[{sender} | RTT: {rtt_text}] {message}")
            return

        if payload_type == "warning":
            print(f"[WARNING] {payload.get('message', '')}")
            return

        if payload_type == "system":
            print(f"[SERVER] {payload.get('message', '')}")

    def encrypt_payload(self, payload):
        # Mismo formato AES-GCM que usa el servidor para mantener el protocolo consistente.
        nonce = os.urandom(12)
        ciphertext = aes_encrypt(self.session_key, nonce, json_bytes(payload))
        return {
            "type": "secure",
            "nonce": encode_bytes(nonce),
            "ciphertext": encode_bytes(ciphertext),
        }

    def decrypt_payload(self, packet):
        # Si la clave no coincide o el paquete fue alterado, AES-GCM falla aqui.
        nonce = decode_bytes(packet["nonce"])
        ciphertext = decode_bytes(packet["ciphertext"])
        plaintext = aes_decrypt(self.session_key, nonce, ciphertext)
        return parse_json(plaintext)

    def send_secure_payload(self, payload):
        self.send_packet(self.encrypt_payload(payload))

    def send_packet(self, packet):
        # ChatClient se apoya en protocol_utils para JSON y en crypto_utils para cifrado.
        self.client_socket.sendto(json_bytes(packet), self.server_address)

    def stop(self, show_message=True):
        # Cierra el socket local sin cambiar el flujo principal del chat.
        if not self.running and not show_message:
            try:
                self.client_socket.close()
            except OSError:
                pass
            return

        self.running = False
        try:
            self.client_socket.close()
        except OSError:
            pass
        if show_message:
            print("Client disconnected.")

    @staticmethod
    def sanitize_username(username):
        # Se usa para derivar nombres de archivo PEM validos desde el username.
        safe = "".join(char if char.isalnum() else "_" for char in username.strip())
        return safe or "client"


if __name__ == "__main__":
    username = input("Username: ").strip()
    if not username:
        print("Username cannot be empty.")
    else:
        ChatClient(username).start()
