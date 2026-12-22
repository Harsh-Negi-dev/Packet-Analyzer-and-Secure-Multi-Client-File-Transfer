## Requirements

- Python 3
- No third-party Python packages are required

## How to Run

Open two terminals in the project folder.

1. If you need to create or change account passwords, run:

   ```powershell
   python setup_users.py
   ```

   This prompts for passwords for the configured usernames and replaces `users.json`. Skip this step if you already have valid accounts.

2. Start the server in the first terminal:

   ```powershell
   python server.py
   ```

3. Start a client in the second terminal:

   ```powershell
   python client.py
   ```

   To connect another client, run `python client.py` in another terminal.

4. At the client prompt, log in with an account configured in `users.json`:

   ```text
   LOGIN <username>
   ```

   The client prompts for the password.

## Client commands

- `LIST` — list users currently connected.
- `MSG <username> <text>` — send a message to a connected user.
- `BROADCAST <text>` — send a message to connected users.
- `UPLOAD <file_path>` — upload a local file to the server.
- `DOWNLOAD <filename>` — download a server file to `client_downloads`.
- `SEND <username> <filename>` — send a file from the server to a connected user.
- `LOGOUT` — disconnect.