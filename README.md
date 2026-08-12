# WAC Shell Wrapper

A Python-based interactive shell and command execution wrapper for the **Microsoft Windows Admin Center (WAC)** REST API.

It authenticates via RSA-OAEP encrypted form authentication, maintains state, and provides an interactive command execution environment on remote managed nodes with local `readline` shell history, file upload/download capabilities, and quote-safe payload transport.

---

## Features

- **Interactive Shell**: Full REPL environment with directory tracking, local command history (`~/.wac_history`), and arrow-key line editing.
- **Single Command Mode**: Execute one-off commands non-interactively.
- **Quote-Safe Transport**: Commands are Base64-encoded prior to transmission into PowerShell, preventing quote escaping issues.
- **Chunked File Upload**: Local files are Base64-encoded, broken into a defined `chunk_size` (default: 10,000 characters), and uploaded chunk-by-chunk through individual HTTP requests with live progress output.
- **Chunked File Download**: Supports single-shot or chunked downloads where remote files are split into a defined `chunk_size` and retrieved across sequential HTTP requests.
- **RSA-OAEP Authentication**: Automated retrieval of CSRF tokens, RSA public key fetching, and OAEP password encryption against WAC auth endpoints.

---

## Usage

### Interactive Shell Mode

Launch an interactive prompt connected to a specific node:

```bash
python3 wac_shell_wrapper.py -t <target_host> -P <port> -n <node_name> -u <username> -p <password>
```

**Example:**

```bash
python3 wac_shell_wrapper.py -t DC.mylab.local -P 6600 -n DC -u anderson.w -p 'Password123!'
```

---

### Single Command Mode

Execute a single command on the target node and exit:

```bash
python3 wac_shell_wrapper.py -t <target_host> -P <port> -n <node_name> -u <username> -p <password> -c "<command>"
```

**Examples:**

```bash
python3 wac_shell_wrapper.py -t DC.mylab.local -P 6600 -n DC -u anderson.w -p 'Password123!' -c "whoami"
python3 wac_shell_wrapper.py -t DC.mylab.local -P 6600 -n DC -u anderson.w -p 'Password123!' -c "ipconfig /all"
python3 wac_shell_wrapper.py -t DC.mylab.local -P 6600 -n DC -u anderson.w -p 'Password123!' -c "net user"
```

---

## Command Line Arguments

| Parameter | Short | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `--target` | `-t` | **Yes** | — | Target WAC Hostname or IP address |
| `--port` | `-P` | No | `6600` | WAC REST API port |
| `--node` | `-n` | **Yes** | — | Target node/computer name (e.g. `DC`) |
| `--username` | `-u` | **Yes** | — | Authentication username |
| `--password` | `-p` | **Yes** | — | Authentication password |
| `--domain` | `-d` | No | `""` | Optional domain name |
| `--cmd` | `-c` | No | `None` | Single command to execute non-interactively |

---

## Built-in Shell Commands

When running in interactive shell mode, the following built-in commands are supported:

| Command | Usage | Description |
| --- | --- | --- |
| `cd` | `cd <path>` | Change remote directory and update prompt path |
| `upload` | `upload <local> [remote] [chunk_size]` | Upload a file from local host to remote node |
| `download` | `download <remote> [local] [chunk_size]` | Download a file from remote node to local host |
| `help` | `help` | Display interactive shell command list |
| `exit` / `quit` | `exit` | Close the interactive session |

---

### File Upload Examples

Upload a local file to the current remote directory (uses default chunk size of `10000` Base64 characters per HTTP request):

```text
danglingtree\anderson.w C:\Users\anderson.w\Desktop> upload tool.exe
[*] Uploading tool.exe -> C:\Users\anderson.w\Desktop\tool.exe
    Progress: 100.0%
[+] Upload complete: C:\Users\anderson.w\Desktop\tool.exe (1476096 bytes)
```

Upload specifying local path, remote path, and custom `chunk_size` (e.g. `100000` characters per HTTP request):

```text
upload "/home/kali/tools/tool.exe" "C:\Users\Public\tool.exe" 100000
```

---

### File Download Examples

Download a remote file to the current local directory:

```text
danglingtree\anderson.w C:\Users\anderson.w\Desktop> download mimikatz.exe mi.exe
[*] Downloading C:\Users\anderson.w\Desktop\mimikatz.exe...
[+] Downloaded C:\Users\anderson.w\Desktop\mimikatz.exe -> /home/kali/mi.exe (1476096 bytes)
```

Chunked download for larger files (breaks remote file into `1000000` byte chunks, fetched through separate HTTP requests):

```text
download C:\Users\anderson.w\Desktop\mimikatz.exe mi.exe 1000000
[*] Downloading C:\Users\anderson.w\Desktop\mimikatz.exe (1476096 bytes) in 1000000-byte chunks...
[+] Downloaded C:\Users\anderson.w\Desktop\mimikatz.exe -> /home/kali/mi.exe (1476096 bytes)
```

---

## Architecture & How It Works

### 1. RSA-OAEP Form Authentication
1. Sends a `GET /` request to extract the initial HTML `csrf` token.
2. Posts to `/api/user/key` to retrieve the server's RSA public key (JWK).
3. Encrypts JSON credentials (`username`, `password`, `csrf`) using RSA-OAEP with SHA-256 MGF1.
4. Posts encrypted payload packet to `/api/user/login`.
5. Retains `XSRF-TOKEN` and `WAC-SESSION` cookies for subsequent operations.

### 2. Payload Transport & Execution
Commands are submitted to the WAC PowerShell REST endpoint:
```
POST /api/services/WinREST/Powershell/nodes/{node}/invokeCommand
```
To avoid quote parsing issues across HTTP and PowerShell, commands are encoded in Base64 and decoded remotely prior to executing via `cmd.exe /c`.

### 3. Async Task Polling
WAC processes command execution asynchronously. The client polls:
```
GET /api/services/WinREST/Powershell/nodes/{node}/invokeCommand/{sessionId}
```
until completion status (`completed: true`) is returned.

### 4. File Chunking & Transfer Protocol
- **Upload**: The local file is converted to a Base64 string and split into defined chunk sizes (`chunk_size`, default: 10,000 characters). Each chunk is sent in a separate HTTP request calling PowerShell `Add-Content` to append the data onto the remote host. After all per-chunk HTTP requests complete, a final REST call decodes the Base64 data back to original binary format.
- **Download**: Smaller files can be fetched in a single HTTP request. For chunked downloads, the file is read remotely in specified byte chunks (`chunk_size`) using `FileStream` seeking. Each byte chunk is Base64-encoded, retrieved over an individual HTTP request, decoded locally, and appended to the local file.

---

## Notes & Troubleshooting

- **Large Output Handling**: Commands producing large volumes of output (e.g. running `dir C:\Windows\System32` directly in PowerShell) may cause WAC serialization timeouts or HTTP 404 errors during polling. Use standard `cmd` commands or filter output (`| Select-Object -First 20`).
- **Session Auth**: WAC requires fresh authentication per REST invocation; each per-chunk HTTP request automatically handles re-authentication under the hood.
- **Chunk Tuning**: The default upload `chunk_size` is set to `10000` Base64 characters per HTTP request. Adjust the chunk size parameter higher for faster speeds on stable networks, or lower if encountering HTTP payload size limitations or network timeouts.

---

## Caution & Disclaimer


This tool performs command execution and file management over the Windows Admin Center REST API. Ensure you have explicit authorization before running this tool against any target system. The authors assume no liability for misuse or unauthorized activities.

---

## License

This project is licensed under the **MIT License**. It is free to use, modify, and redistribute for both personal and commercial purposes.

