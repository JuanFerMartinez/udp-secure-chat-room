# Secure UDP Chat

A simple university project that implements a multi-client chat over UDP with hybrid encryption, keep-alive, rate limiting, RTT display, and a daily activity summary.

The project is intentionally small and defendable in class:
- no GUI
- no database
- no menus or flags
- fixed host and port in code
- server asks for nothing
- client only asks for the username

## Features

- UDP multi-client chat
- active client tracking with keep-alive (`PING` / `PONG`)
- hybrid encryption
  - RSA-OAEP for the AES session key
  - RSA-PSS for handshake signatures
  - AES-GCM for chat and control payloads
- simple per-client rate limiting
- sender name and RTT shown in received messages
- daily text summary with:
  - total messages
  - peak users
- automatic RSA key generation for the server
- per-client RSA key pair stored locally

## Project Structure

```text
chat_room/
|-- ChatServer.py
|-- ChatClient.py
|-- crypto_utils.py
|-- protocol_utils.py
|-- keys/
|   |-- server_private_key.pem
|   |-- server_public_key.pem
|   `-- <client>_private_key.pem / <client>_public_key.pem
`-- chat_logs/
    `-- chat_summary_YYYY-MM-DD.txt
```

## Requirements

- Python 3
- `cryptography`

Install dependency if needed:

```powershell
python -m pip install cryptography
```

## Configuration

Both main files define host and port directly in code.

In `chat_room/ChatServer.py`:

```python
SERVER_HOST = "127.0.0.1"
SERVER_PORT = 65432
```

In `chat_room/ChatClient.py`:

```python
SERVER_HOST = "127.0.0.1"
SERVER_PORT = 65432
```

### Local test on one PC

Use:

```python
SERVER_HOST = "127.0.0.1"
```

### Test on two PCs in the same LAN

Use the real IP of the server machine in both files, for example:

```python
SERVER_HOST = "192.168.1.15"
```

## How It Works

### 1. Handshake

When a client starts:
- it asks only for `Username:`
- it loads or generates its RSA key pair
- it loads the server public key from `chat_room/keys/server_public_key.pem`
- it generates an AES session key
- it encrypts that AES key with the server public RSA key
- it signs the join packet with its private RSA key

When the server receives the join:
- it verifies the client's signature using the client's public key
- it decrypts the AES session key with its private RSA key
- it stores that AES key for that client
- it replies with a signed `join_ack`

After that, chat and keep-alive packets travel encrypted with AES-GCM.

### 2. Keep-alive and RTT

The server sends a `PING` periodically to each active client.
The client answers immediately with `PONG`.
The server uses that to:
- measure RTT in milliseconds
- detect inactive clients
- remove clients that stop responding

### 3. Rate limiting

The server applies a simple per-client limit:
- maximum `5` messages every `10` seconds

If a client exceeds the limit:
- the message is not retransmitted
- the client receives a simple warning

### 4. Daily summary

The server stores a daily text file in `chat_room/chat_logs/`:

```text
date: YYYY-MM-DD
total_messages: N
peak_users: N
last_update: YYYY-MM-DD HH:MM:SS
```

If the server restarts on the same day, it reloads the existing summary and keeps accumulating from that state.

## How to Run

Open terminals inside `chat_room/`.

### Server

```powershell
python ChatServer.py
```

### Client

```powershell
python ChatClient.py
```

The client will ask only for:

```text
Username:
```

## Local Test on One PC

Use three terminals.

### Terminal 1

```powershell
cd chat_room
python ChatServer.py
```

### Terminal 2

```powershell
cd chat_room
python ChatClient.py
```

Then type:

```text
Username: Alice
```

### Terminal 3

```powershell
cd chat_room
python ChatClient.py
```

Then type:

```text
Username: Bob
```

Now send messages from both clients.
You should see messages like:

```text
[Alice | RTT: 12 ms] Hello
[Bob | RTT: 15 ms] Hi
```

## LAN Test on Two PCs

### On the server PC

1. Find its local IP with:

```powershell
ipconfig
```

2. Put that IP in `SERVER_HOST` inside both `ChatServer.py` and `ChatClient.py`.
3. Start the server:

```powershell
cd chat_room
python ChatServer.py
```

### On each client PC

1. Make sure `chat_room/keys/server_public_key.pem` exists locally.
2. Start the client:

```powershell
cd chat_room
python ChatClient.py
```

3. Enter a username.

## Testing Checklist

### Basic chat

- start the server
- start two clients
- send messages between them
- verify sender and RTT are displayed

### Rate limiting

From one client, send more than 5 messages in less than 10 seconds.
Expected result:
- extra messages are ignored by the server
- the sender sees a warning

### Keep-alive

Close a client abruptly or disconnect it from the network.
After a short time, the server should remove it as inactive.

### Daily summary

Check the file for the current date:

```powershell
Get-Content .\chat_logs\chat_summary_$(Get-Date -Format yyyy-MM-dd).txt
```

## Notes

- The server uses UDP, not TCP.
- The server does not ask for configuration through the console.
- The client only asks for the username.
- `crypto_utils.py` contains RSA/AES helpers.
- `protocol_utils.py` contains JSON/base64 helpers used by both server and client.

## License

Copyright (c) 2025 Juan Fernando Martínez Ruiz

Permission is granted to use, copy, modify, and distribute this software for educational and personal purposes, provided that proper credit is given to the original author.
