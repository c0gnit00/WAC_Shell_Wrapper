#!/usr/bin/env python3
"""
WAC Shell — Windows Admin Center Interactive Shell & Command Execution
- Regular commands: & powershell.exe -EncodedCommand (UTF-16LE) — formatted output
- File transfer:    iex base64 (UTF-8) — no command-line length limit
"""

import json, base64, re, sys, os, shlex, time, argparse
import urllib.parse, urllib3, requests, ntpath, atexit
from typing import Dict, Optional, Tuple

try:
    import readline; HAS_READLINE = True
except ImportError:
    HAS_READLINE = False

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa as rsa_mod

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ─────────────────────────────────────────────────────────────────────
#  Encoders
# ─────────────────────────────────────────────────────────────────────

def build_runner(inner_ps: str) -> str:
    """
    Regular commands: & powershell.exe -EncodedCommand (UTF-16LE).
    Child process formats PS objects as text — WAC captures formatted
    strings in results[]. Same approach as WAC web UI.
    NOT for large payloads — Windows command-line limit is 32K.
    """
    encoded = base64.b64encode(inner_ps.encode("utf-16-le")).decode("utf-8")
    return f"& powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded}"


def build_iex_payload(ps_script: str) -> str:
    """
    File transfer: iex base64 (UTF-8). Script travels as JSON string
    property — no command-line limit. Handles megabyte+ payloads.
    Output is strings or nothing (no PS object formatting needed).
    """
    b64_str = base64.b64encode(ps_script.encode("utf-8")).decode("utf-8")
    return (
        f"$b64='{b64_str}'; "
        f"$d=[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($b64)); "
        f"iex $d"
    )


def clean_output(text: str) -> str:
    """Strip CLIXML, curl progress, ANSI noise."""
    if not text:
        return ""
    while "#< CLIXML" in text:
        idx = text.find("#< CLIXML")
        pre, post = text[:idx], text[idx + len("#< CLIXML"):]
        m = re.search(r'</Objs>', post)
        post = post[m.end():] if m else ""
        text = pre + post
    text = re.sub(r'<Objs[^>]*>.*?</Objs>', '', text, flags=re.DOTALL)
    text = re.sub(r'<Obj[^>]*>.*?</Obj>', '', text, flags=re.DOTALL)
    lines = [l for l in text.split('\n')
             if not ('% Total' in l and '% Received' in l)
             and not ('Dload' in l and 'Upload' in l and 'Spent' in l)
             and '--:--:--' not in l]
    text = '\n'.join(lines)
    text = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', text)
    return text.strip()


# ─────────────────────────────────────────────────────────────────────
#  WAC REST API Client
# ─────────────────────────────────────────────────────────────────────

class WACClient:
    def __init__(self, target_url: str, verify_ssl: bool = False):
        target_url = target_url.rstrip("/")
        parsed = urllib.parse.urlparse(target_url)
        if not parsed.scheme or not parsed.hostname:
            raise ValueError(f"Invalid WAC URL: {target_url}")
        self.protocol = parsed.scheme.lower()
        self.port = parsed.port or (443 if self.protocol == "https" else 80)
        self.target_host = parsed.hostname
        self.base_url = f"{self.protocol}://{self.target_host}:{self.port}"
        self.verify_ssl = verify_ssl
        self.session = requests.Session()
        self.session.verify = verify_ssl
        self.xsrf_token: Optional[str] = None
        self.wac_session: Optional[str] = None
        self.poll_interval: float = 2.0
        self.poll_timeout: int = 120

    @staticmethod
    def _b64url_decode(s: str) -> bytes:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

    def login_rsa(self, username: str, password: str) -> bool:
        try:
            resp_root = self.session.get(f"{self.base_url}/", timeout=15)
            match = re.search(r'name="csrf"[^>]*value="([^"]+)"', resp_root.text)
            if not match:
                return False
            csrf_token = match.group(1)
        except Exception as e:
            print(f"[-] Error fetching login page: {e}")
            return False
        try:
            resp_key = self.session.post(f"{self.base_url}/api/user/key",
                json={"csrf": csrf_token}, timeout=15)
            if resp_key.status_code != 200:
                print(f"[-] Failed to fetch JWK: {resp_key.text[:200]}")
                return False
            jwk = resp_key.json()["jwk"]
            n = int.from_bytes(self._b64url_decode(jwk["n"]), "big")
            e = int.from_bytes(self._b64url_decode(jwk["e"]), "big")
            pub_key = rsa_mod.RSAPublicNumbers(e, n).public_key()
        except Exception as e:
            print(f"[-] Error retrieving/parsing RSA public key: {e}")
            return False
        data_json = json.dumps({"username": username, "password": password, "csrf": csrf_token})
        encrypted_bytes = pub_key.encrypt(data_json.encode("utf-8"),
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                        algorithm=hashes.SHA256(), label=None))
        packet_b64 = base64.b64encode(encrypted_bytes).decode("utf-8")
        try:
            resp_login = self.session.post(f"{self.base_url}/api/user/login",
                json={"packet": packet_b64, "csrf": csrf_token}, timeout=15)
            if resp_login.status_code != 200:
                print(f"[-] Login failed: {resp_login.text[:200]}")
                return False
            xsrf = self.session.cookies.get("XSRF-TOKEN")
            if not xsrf:
                print("[-] Missing XSRF-TOKEN cookie.")
                return False
            self.xsrf_token = xsrf
            self.wac_session = self.session.cookies.get("WAC-SESSION")
            self.session.headers["X-Xsrf-Token"] = xsrf
            return True
        except Exception as e:
            print(f"[-] Error during login: {e}")
            return False

    def invoke_powershell_command(self, node_name: str, script_code: str) -> Dict:
        endpoint = f"{self.base_url}/api/services/WinREST/Powershell/nodes/{node_name}/invokeCommand"
        payload = {"properties": {"script": script_code, "command": "x", "module": "",
            "state": "ready", "useInProcRunspace": False, "invokeMode": "Polling"}}
        try:
            headers = {"x-xsrf-token": self.xsrf_token} if self.xsrf_token else {}
            resp = self.session.post(endpoint, json=payload, headers=headers, timeout=30)
            try:
                result = resp.json()
            except json.JSONDecodeError:
                return {"status_code": resp.status_code, "raw_response": resp.text}
            if not self._is_completed(result.get("completed")):
                result = self._poll_for_completion(endpoint, result)
            return result
        except Exception as e:
            return {"error": str(e)}

    def _poll_for_completion(self, base_endpoint: str, initial_response: Dict) -> Dict:
        result = initial_response
        job_id = result.get("sessionId") or result.get("id")
        if not job_id:
            return result
        poll_url = f"{base_endpoint}/{job_id}"
        deadline = time.time() + self.poll_timeout
        while time.time() < deadline:
            time.sleep(self.poll_interval)
            try:
                headers = {"x-xsrf-token": self.xsrf_token} if self.xsrf_token else {}
                poll_resp = self.session.get(poll_url, headers=headers, timeout=30)
                if poll_resp.status_code == 404:
                    return result
                if poll_resp.status_code != 200:
                    return {"error": f"Poll HTTP {poll_resp.status_code}"}
                result = poll_resp.json()
                if self._is_completed(result.get("completed")):
                    return result
            except Exception as e:
                return {"error": f"Poll failed: {e}"}
        return {"error": "Timed out", "partial": result}

    @staticmethod
    def _is_completed(value) -> bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            return value.lower() == "true"
        return False


# ─────────────────────────────────────────────────────────────────────
#  Response parser — extracts 'message' from error dicts
# ─────────────────────────────────────────────────────────────────────

def parse_wac_output(response_json: dict) -> Tuple[str, str]:
    if not response_json:
        return "", ""
    if "error" in response_json:
        return "", response_json["error"]

    def serialize(x):
        if isinstance(x, str):
            return x
        if isinstance(x, dict):
            if "message" in x:
                return str(x["message"])
            if "value" in x:
                return str(x["value"])
            return json.dumps(x, ensure_ascii=False)
        return json.dumps(x, ensure_ascii=False)

    stdout_lines = [serialize(x) for x in (response_json.get("results") or [])]
    stderr_lines = [serialize(x) for x in (response_json.get("errors") or [])]
    return "\n".join(stdout_lines).strip(), "\n".join(stderr_lines).strip()


# ─────────────────────────────────────────────────────────────────────
#  Interactive Shell
# ─────────────────────────────────────────────────────────────────────

class WACShell:
    def __init__(self, target_url: str, username: str, password: str, node_name: str):
        self.target_url = target_url
        self.username = username
        self.password = password
        self.node_name = node_name
        self.current_user: str = username
        self.current_path: str = "C:\\Windows\\System32"
        self.running: bool = True
        if HAS_READLINE:
            readline.parse_and_bind("tab: complete")
            self._histfile = os.path.expanduser("~/.wac_history")
            try:
                readline.read_history_file(self._histfile)
            except (FileNotFoundError, PermissionError):
                pass
            atexit.register(self._save_history)

    def _save_history(self):
        if HAS_READLINE and hasattr(self, "_histfile"):
            try:
                readline.write_history_file(self._histfile)
            except Exception:
                pass

    def _prompt(self) -> str:
        if HAS_READLINE:
            return (
                f"\001\033[1;31m\002PS {self.current_user}\001\033[0m\002 "
                f"\001\033[1;34m\002{self.current_path}\001\033[0m\002> "
            )
        return f"\033[1;31mPS {self.current_user}\033[0m \033[1;34m{self.current_path}\033[0m> "

    def _run(self, ps_cmd: str) -> str:
        """
        Regular commands: & powershell.exe -EncodedCommand (UTF-16LE).
        Child process formats PS objects as text — same as WAC web UI.
        """
        client = WACClient(target_url=self.target_url)
        if not client.login_rsa(self.username, self.password):
            return "Authentication failed"
        inner_ps = (
            f"$ProgressPreference = 'SilentlyContinue'; "
            f"Set-Location -LiteralPath '{self.current_path}'; {ps_cmd}"
        )
        ps_code = build_runner(inner_ps)
        result = client.invoke_powershell_command(self.node_name, ps_code)
        raw_out, raw_err = parse_wac_output(result)
        output = clean_output(raw_out)
        if raw_err:
            cleaned_err = clean_output(raw_err)
            if cleaned_err:
                output = (output + "\n" + cleaned_err).strip() if output else cleaned_err
        return output

    def _run_ps(self, ps_cmd: str) -> str:
        """
        File transfer: iex base64 (UTF-8). No command-line limit.
        Output is strings (base64) or nothing — no PS object formatting needed.
        """
        client = WACClient(target_url=self.target_url)
        if not client.login_rsa(self.username, self.password):
            return "Authentication failed"
        full_ps = (
            f"$ProgressPreference = 'SilentlyContinue'; "
            f"Set-Location -LiteralPath '{self.current_path}'; {ps_cmd}"
        )
        payload = build_iex_payload(full_ps)
        result = client.invoke_powershell_command(self.node_name, payload)
        raw_out, raw_err = parse_wac_output(result)
        output = clean_output(raw_out)
        if raw_err:
            cleaned_err = clean_output(raw_err)
            if cleaned_err:
                output = (output + "\n" + cleaned_err).strip() if output else cleaned_err
        return output

    def init_environment(self):
        print("[*] Initializing remote session...")
        out = self._run("whoami")
        if out:
            for line in out.splitlines():
                line = line.strip()
                if line and not line.startswith("#") and not line.startswith("<"):
                    self.current_user = line
                    break
        print(f"[+] Connected as [{self.current_user}] at [{self.current_path}]\n")

    def handle_cd(self, new_dir: str):
        if new_dir == "..":
            target = ntpath.dirname(self.current_path) or self.current_path
        elif new_dir in ("\\", "/"):
            target = "C:\\"
        elif ntpath.isabs(new_dir):
            target = ntpath.normpath(new_dir)
        else:
            target = ntpath.normpath(ntpath.join(self.current_path, new_dir))
        ps_cmd = (
            f"if (Test-Path -LiteralPath '{target}' -PathType Container) {{ "
            f"  Set-Location -LiteralPath '{target}'; (Get-Location).Path "
            f"}} else {{ Write-Output 'WAC_CD_NOTFOUND' }}"
        )
        out = self._run(ps_cmd)
        if out and "WAC_CD_NOTFOUND" not in out:
            for line in out.splitlines():
                line = line.strip()
                if line and "WAC_CD_NOTFOUND" not in line \
                   and not line.startswith("#") and not line.startswith("<"):
                    self.current_path = line
                    break
        else:
            print(f"Cannot find path: {new_dir}")

    # ── file transfer ──────────────────────────────────────────────

    def do_upload(self, local_path: str, remote_path: str, chunk_size: int = 10000):
        if chunk_size <= 0:
            print("[!] chunk_size must be a positive integer")
            return
        if not os.path.isabs(local_path):
            local_path = os.path.join(os.getcwd(), local_path)
        local_path = os.path.normpath(local_path)
        if not ntpath.isabs(remote_path):
            remote_path = ntpath.join(self.current_path, remote_path)
        remote_path = ntpath.normpath(remote_path)
        if not os.path.isfile(local_path):
            print(f"[!] Local file not found: {local_path}")
            return
        with open(local_path, "rb") as f:
            data = f.read()
        b64_data = base64.b64encode(data).decode("utf-8")
        total = len(b64_data)
        remote_dir = ntpath.dirname(remote_path)
        if remote_dir:
            self._run_ps(f'New-Item -ItemType Directory -Force -Path "{remote_dir}" | Out-Null')
        self._run_ps(f'Set-Content -Path "{remote_path}" -Value "" -NoNewline')
        print(f"[*] Uploading {os.path.basename(local_path)} -> {remote_path}")
        for i in range(0, total, chunk_size):
            chunk = b64_data[i:i + chunk_size]
            result = self._run_ps(f'Add-Content -Path "{remote_path}" -Value "{chunk}" -NoNewline')
            if result:
                print(f"\n[!] Upload failed at {(i / total * 100):.1f}%: {result}")
                return
            pct = min(100.0, ((i + len(chunk)) / total) * 100)
            print(f"\r    Progress: {pct:.1f}%", end="", flush=True)
        print("\r    Decoding on target...", end="", flush=True)
        result = self._run_ps(
            f'$b64 = Get-Content -Path "{remote_path}" -Raw; '
            f'$bytes = [System.Convert]::FromBase64String($b64); '
            f'[System.IO.File]::WriteAllBytes("{remote_path}", $bytes)')
        if result:
            print(f"\n[!] Final decode error: {result}")
            return
        print(f"\r[+] Upload complete: {remote_path} ({len(data)} bytes)")

    def do_download(self, remote_path: str, local_path: str, chunk_size: Optional[int] = None):
        if not ntpath.isabs(remote_path):
            remote_path = ntpath.join(self.current_path, remote_path)
        remote_path = ntpath.normpath(remote_path)
        if not os.path.isabs(local_path):
            local_path = os.path.join(os.getcwd(), local_path)
        local_path = os.path.normpath(local_path)
        if chunk_size is None:
            print(f"[*] Downloading {remote_path}...", end="", flush=True)
            out = self._run_ps(
                f'if (-not (Test-Path -LiteralPath "{remote_path}")) {{ "WAC_ERROR_FILE_NOT_FOUND" }} else {{ '
                f'  $bytes = [System.IO.File]::ReadAllBytes("{remote_path}"); '
                f'  [System.Convert]::ToBase64String($bytes) '
                f'}}')
            if "WAC_ERROR_FILE_NOT_FOUND" in out:
                print(f"\r[!] Remote file not found: {remote_path}")
                return
            if not out.strip():
                print("\r[!] Empty response")
                return
            try:
                raw = base64.b64decode(out.strip())
                local_dir = os.path.dirname(local_path)
                if local_dir:
                    os.makedirs(local_dir, exist_ok=True)
                with open(local_path, "wb") as f:
                    f.write(raw)
                print(f"\r[+] Downloaded {remote_path} -> {local_path} ({len(raw)} bytes)")
            except Exception as e:
                print(f"\r[!] Save error: {e}")
            return
        if chunk_size <= 0:
            print("[!] chunk_size must be a positive integer")
            return
        out = self._run_ps(
            f'if (-not (Test-Path -LiteralPath "{remote_path}")) {{ "WAC_ERROR_FILE_NOT_FOUND" }} '
            f'else {{ (Get-Item "{remote_path}").Length }}')
        if "WAC_ERROR_FILE_NOT_FOUND" in out:
            print(f"[!] Remote file not found: {remote_path}")
            return
        try:
            total_size = int(out.strip())
        except ValueError:
            print(f"[!] Could not determine file size: {out}")
            return
        print(f"[*] Downloading {remote_path} ({total_size} bytes) in {chunk_size}-byte chunks...")
        local_dir = os.path.dirname(local_path)
        if local_dir:
            os.makedirs(local_dir, exist_ok=True)
        with open(local_path, "wb") as f:
            offset = 0
            while offset < total_size:
                ps = (
                    f'$fs = [System.IO.File]::OpenRead("{remote_path}"); '
                    f'$fs.Position = {offset}; '
                    f'$buf = New-Object byte[] {chunk_size}; '
                    f'$read = $fs.Read($buf, 0, {chunk_size}); '
                    f'$fs.Close(); '
                    f'if ($read -gt 0) {{ [System.Convert]::ToBase64String($buf, 0, $read) }}')
                out = self._run_ps(ps)
                if not out.strip():
                    print(f"\n[!] Empty chunk at offset {offset}")
                    return
                try:
                    raw = base64.b64decode(out.strip())
                except Exception as e:
                    print(f"\n[!] Decode error at offset {offset}: {e}")
                    return
                f.write(raw)
                offset += len(raw)
                pct = min(100.0, (offset / total_size) * 100)
                print(f"\r    Progress: {pct:.1f}%", end="", flush=True)
        print(f"\r[+] Downloaded {remote_path} -> {local_path} ({offset} bytes)")

    # ── REPL ──────────────────────────────────────────────────────

    def run(self):
        target_str = self.target_url.rstrip("/")
        print(f"""
        ======================================================================
                              WAC Interactive Shell
            Target : {target_str:<48s}
            Node   : {self.node_name:<48s}
            Mode   : powershell.exe -EncodedCommand (UTF-16LE)
        ======================================================================
        """)
        self.init_environment()
        while self.running:
            try:
                cmd_input = input(self._prompt()).strip()
                if not cmd_input:
                    continue
                low = cmd_input.lower()
                if low in ("exit", "quit"):
                    print("[*] Exiting shell.")
                    break
                if low == "help":
                    print("  exit/quit                          - Close shell")
                    print("  cd <path>                          - Change directory")
                    print("  upload <local> [remote] [chunk]    - Upload file to target")
                    print("  download <remote> [local] [chunk]  - Download file from target")
                    print("  <anything else>                   - powershell.exe -EncodedCommand")
                    continue
                if low.startswith("upload "):
                    try:
                        parts = shlex.split(cmd_input, posix=False)
                    except ValueError as e:
                        print(f"[!] Parse error: {e}")
                        continue
                    if len(parts) < 2:
                        print("Usage: upload <local_path> [remote_path] [chunk_size]")
                        continue
                    local_path = parts[1]
                    remote_path = (parts[2] if len(parts) > 2
                        else ntpath.join(self.current_path, os.path.basename(local_path)))
                    try:
                        chunk_size = int(parts[3]) if len(parts) > 3 else 10000
                    except ValueError:
                        print("[!] chunk_size must be an integer")
                        continue
                    self.do_upload(local_path, remote_path, chunk_size)
                    continue
                if low.startswith("download "):
                    try:
                        parts = shlex.split(cmd_input, posix=False)
                    except ValueError as e:
                        print(f"[!] Parse error: {e}")
                        continue
                    if len(parts) < 2:
                        print("Usage: download <remote_path> [local_path] [chunk_size]")
                        continue
                    remote_path = parts[1]
                    local_path = parts[2] if len(parts) > 2 else ntpath.basename(remote_path)
                    try:
                        chunk_size = int(parts[3]) if len(parts) > 3 else None
                    except ValueError:
                        print("[!] chunk_size must be an integer")
                        continue
                    self.do_download(remote_path, local_path, chunk_size)
                    continue
                if low.startswith("cd ") or low in ("cd..", "cd\\"):
                    parts = cmd_input.split(maxsplit=1)
                    target_dir = parts[1] if len(parts) > 1 else ".."
                    if low == "cd\\":
                        target_dir = "\\"
                    self.handle_cd(target_dir)
                    continue
                out = self._run(cmd_input)
                if out:
                    print(out)
            except (KeyboardInterrupt, EOFError):
                print("\n[*] Exiting shell.")
                break
            except Exception as e:
                print(f"\033[1;31m[!] Shell error: {e}\033[0m")


# ─────────────────────────────────────────────────────────────────────
#  Main
# ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="WAC Shell — Windows Admin Center Interactive Shell",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-t", "--target", required=True, help="Target WAC URL")
    parser.add_argument("-n", "--node", required=True, help="Target Node name")
    parser.add_argument("-u", "--username", required=True, help="Domain username")
    parser.add_argument("-p", "--password", required=True, help="Domain password")
    parser.add_argument("-d", "--domain", default="", help="Domain name (optional)")
    parser.add_argument("-c", "--cmd", default=None, help="Single command (non-interactive)")
    args = parser.parse_args()

    if args.cmd:
        client = WACClient(target_url=args.target)
        print(f"[*] Authenticating to {client.base_url} as {args.username}...")
        if not client.login_rsa(args.username, args.password):
            print("[-] Authentication failed.")
            sys.exit(1)
        print("[+] Login successful!")
        inner_ps = (
            f"$ProgressPreference = 'SilentlyContinue'; "
            f"Set-Location -LiteralPath 'C:\\Windows\\System32'; {args.cmd}")
        ps_code = build_runner(inner_ps)
        result = client.invoke_powershell_command(args.node, ps_code)
        raw_out, raw_err = parse_wac_output(result)
        output = clean_output(raw_out)
        if raw_err:
            cleaned_err = clean_output(raw_err)
            if cleaned_err:
                output = (output + "\n" + cleaned_err).strip() if output else cleaned_err
        if output:
            print(f"\n{output}")
        else:
            print("\n[+] No output. Raw response:")
            print(json.dumps(result, indent=2))
        sys.exit(0)

    shell = WACShell(target_url=args.target, username=args.username,
                     password=args.password, node_name=args.node)
    shell.run()


if __name__ == "__main__":
    main()
