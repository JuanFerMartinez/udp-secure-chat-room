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
import time
import uuid
from collections import deque
from datetime import datetime
from pathlib import Path

from crypto_utils import (
    aes_decrypt,
    aes_encrypt,
    decrypt_session_key,
    ensure_directory,
    ensure_rsa_key_pair,
    public_key_from_pem,
    sign_message,
    verify_signature,
)
from protocol_utils import decode_bytes, encode_bytes, json_bytes, parse_json


SERVER_HOST = "192.168.1.128"
SERVER_PORT = 65432
BUFFER_SIZE = 65535
PING_INTERVAL_SECONDS = 5
CLIENT_TIMEOUT_SECONDS = 15
RATE_LIMIT_COUNT = 5
RATE_LIMIT_WINDOW_SECONDS = 10

BASE_DIR = Path(__file__).resolve().parent
KEYS_DIR = BASE_DIR / "keys"
LOGS_DIR = BASE_DIR / "chat_logs"
SERVER_PRIVATE_KEY_PATH = KEYS_DIR / "server_private_key.pem"
SERVER_PUBLIC_KEY_PATH = KEYS_DIR / "server_public_key.pem"


def build_join_signature_payload(username, client_public_key, encrypted_session_key):
    # El cliente firma exactamente estos campos del join para autenticarse ante el servidor.
    return json_bytes(
        {
            "encrypted_session_key": encrypted_session_key,
            "type": "join",
            "username": username,
            "client_public_key": client_public_key,
        }
    )


def build_join_ack_signature_payload(status, message, username):
    # El servidor firma el ack para que el cliente pueda verificar su identidad.
    return json_bytes(
        {
            "message": message,
            "status": status,
            "type": "join_ack",
            "username": username,
        }
    )


class ChatServer:
    def __init__(self):
        # El servidor prepara carpetas locales y genera su par RSA si hace falta.
        ensure_directory(KEYS_DIR)
        ensure_directory(LOGS_DIR)

        self.server_private_key, self.server_public_key = ensure_rsa_key_pair(
            SERVER_PRIVATE_KEY_PATH,
            SERVER_PUBLIC_KEY_PATH,
        )
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.server_socket.bind((SERVER_HOST, SERVER_PORT))
        self.server_socket.settimeout(1.0)
        self.running = True
        # Tabla principal de usuarios activos: direccion UDP -> estado del cliente.
        self.clients = {}
        self.clients_lock = threading.Lock()
        # Estos contadores alimentan el resumen diario en texto plano.
        self.total_messages = 0
        self.peak_users = 0
        self.load_daily_summary()

    def start(self):
        # El servidor solo se ejecuta; no pide host, puerto ni otros datos.
        print(f"UDP chat server running on {SERVER_HOST}:{SERVER_PORT}")
        print(f"Server public key: {SERVER_PUBLIC_KEY_PATH}")

        # UDP no tiene conexion persistente, asi que el keep-alive vive en su propio hilo.
        keep_alive_thread = threading.Thread(target=self.keep_alive_loop, daemon=True)
        keep_alive_thread.start()

        try:
            while self.running:
                try:
                    data, address = self.server_socket.recvfrom(BUFFER_SIZE)
                except socket.timeout:
                    continue
                except OSError:
                    break

                self.handle_packet(data, address)
        except KeyboardInterrupt:
            print("\nServer stopped by user.")
        finally:
            self.shutdown()

    def handle_packet(self, data, address):
        # Todo paquete llega como JSON: primero join sin AES, luego secure ya cifrado.
        try:
            packet = parse_json(data)
        except Exception:
            return

        packet_type = packet.get("type")
        if packet_type == "join":
            self.handle_join(packet, address)
            return

        if packet_type != "secure":
            return

        # Para trafico cifrado, el cliente se reconoce por su direccion UDP registrada.
        client = self.get_client(address)
        if not client:
            return

        payload = self.decrypt_client_payload(client, packet)
        if not payload:
            return

        client["last_seen"] = time.time()

        payload_type = payload.get("type")
        if payload_type == "chat":
            self.handle_chat_message(client, payload)
        elif payload_type == "pong":
            self.handle_pong(client, payload)
        elif payload_type == "leave":
            self.remove_client(address, notify=True)

    def handle_join(self, packet, address):
        # Fase 1 del handshake: username, clave publica del cliente, AES cifrada y firma.
        username = (packet.get("username") or "").strip()
        client_public_key_pem = packet.get("client_public_key")
        encrypted_session_key = packet.get("encrypted_session_key")
        signature = packet.get("signature")

        if not username or not client_public_key_pem or not encrypted_session_key or not signature:
            self.send_join_ack(address, "rejected", "Invalid join request.", username or "unknown")
            return

        with self.clients_lock:
            username_taken = any(
                client["username"].lower() == username.lower() and client["address"] != address
                for client in self.clients.values()
            )
        if username_taken:
            self.send_join_ack(address, "rejected", "Username already in use.", username)
            return

        try:
            # Fase 2: se verifica la firma RSA-PSS y se recupera la AES con RSA-OAEP.
            client_public_key = public_key_from_pem(client_public_key_pem)
            signed_payload = build_join_signature_payload(
                username,
                client_public_key_pem,
                encrypted_session_key,
            )
            is_valid = verify_signature(
                client_public_key,
                signed_payload,
                decode_bytes(signature),
            )
            if not is_valid:
                raise ValueError("invalid signature")
            aes_key = decrypt_session_key(
                self.server_private_key,
                decode_bytes(encrypted_session_key),
            )
        except Exception:
            self.send_join_ack(address, "rejected", "Authentication failed.", username)
            return

        joined_new_user = False
        with self.clients_lock:
            existing_client = self.clients.get(address)
            if existing_client:
                # Si la misma direccion rehace join, se refresca su estado y su AES de sesion.
                existing_client.update(
                    {
                        "username": username,
                        "client_public_key": client_public_key,
                        "aes_key": aes_key,
                        "last_seen": time.time(),
                    }
                )
            else:
                self.clients[address] = {
                    "address": address,
                    "username": username,
                    "client_public_key": client_public_key,
                    "aes_key": aes_key,
                    "last_seen": time.time(),
                    "last_rtt_ms": None,
                    "pending_ping_id": None,
                    "pending_ping_sent_at": None,
                    "rate_limit": deque(),
                }
                joined_new_user = True
                # El pico del dia se conserva como maximo entre lo anterior y lo actual.
                self.peak_users = max(self.peak_users, len(self.clients))

        self.write_daily_summary()
        # Fase 3: el servidor responde con un ack firmado antes de seguir con trafico AES.
        self.send_join_ack(address, "ok", "Connected to the chat.", username)
        if joined_new_user:
            print(f"{username} joined from {address[0]}:{address[1]}")
            self.broadcast_system_message(f"{username} joined the chat.", exclude_address=address)

    def send_join_ack(self, address, status, message, username):
        # Este ack no va cifrado con AES; la autenticacion aqui la da la firma del servidor.
        signature_payload = build_join_ack_signature_payload(status, message, username)
        packet = {
            "type": "join_ack",
            "status": status,
            "message": message,
            "username": username,
            "signature": encode_bytes(sign_message(self.server_private_key, signature_payload)),
        }
        self.send_packet(packet, address)

    def decrypt_client_payload(self, client, packet):
        # Desde el join exitoso en adelante, chat y keep-alive viajan con AES-GCM.
        try:
            nonce = decode_bytes(packet["nonce"])
            ciphertext = decode_bytes(packet["ciphertext"])
            plaintext = aes_decrypt(client["aes_key"], nonce, ciphertext)
            return parse_json(plaintext)
        except Exception:
            return None

    def encrypt_payload(self, aes_key, payload):
        # Mismo sobre secure para chat, ping, pong, warnings y mensajes del sistema.
        nonce = os.urandom(12)
        ciphertext = aes_encrypt(aes_key, nonce, json_bytes(payload))
        return {
            "type": "secure",
            "nonce": encode_bytes(nonce),
            "ciphertext": encode_bytes(ciphertext),
        }

    def handle_chat_message(self, client, payload):
        # Solo los mensajes de chat aceptados cuentan para el resumen diario.
        message = (payload.get("message") or "").strip()
        if not message:
            return

        # Rate limiting simple por cliente: maximo 5 mensajes dentro de 10 segundos.
        timestamps = client["rate_limit"]
        now = time.time()
        while timestamps and now - timestamps[0] > RATE_LIMIT_WINDOW_SECONDS:
            timestamps.popleft()

        if len(timestamps) >= RATE_LIMIT_COUNT:
            # Si se pasa del limite, el mensaje no se retransmite y se manda warning.
            warning = {
                "type": "warning",
                "message": "Rate limit exceeded. Wait a moment before sending more messages.",
            }
            self.send_secure_payload(client, warning)
            return

        timestamps.append(now)
        self.total_messages += 1
        self.write_daily_summary()

        print(f"{client['username']}: {message}")
        event = {
            "type": "chat",
            "sender": client["username"],
            "message": message,
            "rtt_ms": client["last_rtt_ms"],
        }
        self.broadcast_secure_payload(event)

    def handle_pong(self, client, payload):
        # El RTT se calcula midiendo el tiempo entre un ping enviado y su pong correspondiente.
        ping_id = payload.get("ping_id")
        if not ping_id or ping_id != client["pending_ping_id"]:
            return

        sent_at = client.get("pending_ping_sent_at")
        if sent_at is None:
            return

        client["last_rtt_ms"] = int((time.time() - sent_at) * 1000)
        client["pending_ping_id"] = None
        client["pending_ping_sent_at"] = None

    def keep_alive_loop(self):
        # Como UDP es connectionless, aqui se detecta quien sigue activo y quien no.
        while self.running:
            time.sleep(PING_INTERVAL_SECONDS)
            now = time.time()
            inactive_addresses = []

            with self.clients_lock:
                snapshot = list(self.clients.items())

            for address, client in snapshot:
                if now - client["last_seen"] > CLIENT_TIMEOUT_SECONDS:
                    # Si no responde a tiempo, se considera inactivo y se elimina.
                    inactive_addresses.append(address)
                    continue

                ping_id = str(uuid.uuid4())
                client["pending_ping_id"] = ping_id
                client["pending_ping_sent_at"] = now
                self.send_secure_payload(client, {"type": "ping", "ping_id": ping_id})

            for address in inactive_addresses:
                self.remove_client(address, notify=True)

    def broadcast_secure_payload(self, payload, exclude_address=None):
        # Cada cliente recibe el mismo evento, pero cifrado con su propia AES de sesion.
        with self.clients_lock:
            clients = list(self.clients.values())

        for client in clients:
            if exclude_address and client["address"] == exclude_address:
                continue
            self.send_secure_payload(client, payload)

    def broadcast_system_message(self, message, exclude_address=None):
        # Mensajes simples del servidor: entrada, salida o apagado.
        payload = {"type": "system", "message": message}
        self.broadcast_secure_payload(payload, exclude_address=exclude_address)

    def send_secure_payload(self, client, payload):
        # ChatServer depende de crypto_utils para cifrar y de protocol_utils para serializar.
        packet = self.encrypt_payload(client["aes_key"], payload)
        self.send_packet(packet, client["address"])

    def send_packet(self, packet, address):
        # UDP envia un datagrama completo por paquete; no hay stream como en TCP.
        try:
            self.server_socket.sendto(json_bytes(packet), address)
        except OSError:
            pass

    def get_client(self, address):
        with self.clients_lock:
            return self.clients.get(address)

    def remove_client(self, address, notify=False):
        # Saca al cliente de la tabla activa y actualiza el resumen sin resetear historico.
        with self.clients_lock:
            client = self.clients.pop(address, None)

        if not client:
            return

        self.write_daily_summary()
        print(f"{client['username']} disconnected.")
        if notify:
            self.broadcast_system_message(f"{client['username']} left the chat.", exclude_address=address)

    def get_summary_path(self):
        # Se guarda un archivo por fecha: chat_summary_YYYY-MM-DD.txt
        today = datetime.now().strftime("%Y-%m-%d")
        return LOGS_DIR / f"chat_summary_{today}.txt"

    def load_daily_summary(self):
        # Si el servidor reinicia el mismo dia, recupera total_messages y peak_users.
        summary_path = self.get_summary_path()
        if not summary_path.exists():
            return

        try:
            summary_values = {}
            for line in summary_path.read_text(encoding="utf-8").splitlines():
                if ":" not in line:
                    continue
                key, value = line.split(":", 1)
                summary_values[key.strip()] = value.strip()

            self.total_messages = int(summary_values.get("total_messages", self.total_messages))
            self.peak_users = int(summary_values.get("peak_users", self.peak_users))
        except (OSError, ValueError):
            self.total_messages = 0
            self.peak_users = 0

    def write_daily_summary(self):
        # El resumen queda en texto plano, simple y legible para la entrega.
        today = datetime.now().strftime("%Y-%m-%d")
        summary_path = self.get_summary_path()
        summary = (
            f"date: {today}\n"
            f"total_messages: {self.total_messages}\n"
            f"peak_users: {self.peak_users}\n"
            f"last_update: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        )
        summary_path.write_text(summary, encoding="utf-8")

    def shutdown(self):
        # Cierre limpio: avisa, guarda resumen y cierra el socket del servidor.
        if not self.running:
            return

        self.running = False
        with self.clients_lock:
            clients = list(self.clients.values())
            self.clients.clear()

        for client in clients:
            try:
                self.send_secure_payload(client, {"type": "system", "message": "Server is shutting down."})
            except Exception:
                pass

        self.write_daily_summary()
        try:
            self.server_socket.close()
        except OSError:
            pass


if __name__ == "__main__":
    ChatServer().start()
