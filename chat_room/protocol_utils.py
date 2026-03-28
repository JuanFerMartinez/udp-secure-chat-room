# Copyright (c) 2025 Juan Fernando Martínez Ruiz
#
# Permission is granted to use, copy, modify, and distribute this software
# for educational and personal purposes, provided that proper credit is given
# to the original author.
#
# Author: Juan Fernando Martínez Ruiz
# LinkedIn: https://www.linkedin.com/in/juanfermartinez/

import base64
import json


def encode_bytes(data):
    # El protocolo viaja en JSON, asi que los bytes se empaquetan como base64.
    return base64.b64encode(data).decode("utf-8")


def decode_bytes(data):
    # Recupera los bytes originales desde un campo base64 del protocolo.
    return base64.b64decode(data.encode("utf-8"))


def json_bytes(payload):
    # Serializacion compacta y estable para enviar, firmar o cifrar paquetes.
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def parse_json(data):
    # Todos los mensajes del proyecto entran y salen como JSON en UTF-8.
    return json.loads(data.decode("utf-8"))
