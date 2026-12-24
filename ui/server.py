#!/usr/bin/env python3
"""
Local web server and ctypes C-engine bridge for RSA_File_Encryption.
Binds directly to the compiled C modules (rsa.c, keys.c, file_handler.c).
"""

import base64
import ctypes
import json
import mimetypes
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

UI_DIR = Path(__file__).resolve().parent
PROJ_ROOT = UI_DIR.parent
BUILD_DIR = PROJ_ROOT / "build"
DLL_PATH = BUILD_DIR / "rsa_core.dll"


def find_gcc() -> str | None:
    gcc = shutil.which("gcc")
    if gcc:
        return gcc
    candidates = [
        r"C:\msys64\ucrt64\bin\gcc.exe",
        r"C:\msys64\mingw64\bin\gcc.exe",
        r"C:\MinGW\bin\gcc.exe",
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def ensure_dll() -> Path:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    if DLL_PATH.exists():
        return DLL_PATH
    gcc = find_gcc()
    if not gcc:
        raise RuntimeError(
            "rsa_core.dll not found and gcc compiler could not be located."
        )
    env = os.environ.copy()
    gcc_dir = str(Path(gcc).parent)
    env["PATH"] = gcc_dir + os.pathsep + env.get("PATH", "")
    cmd = [
        gcc,
        "-shared",
        "-O2",
        "-static-libgcc",
        "-Wl,--export-all-symbols",
        f"-I{PROJ_ROOT / 'include'}",
        str(PROJ_ROOT / "src" / "rsa.c"),
        str(PROJ_ROOT / "src" / "keys.c"),
        str(PROJ_ROOT / "src" / "file_handler.c"),
        str(UI_DIR / "rsa_bridge.c"),
        "-o",
        str(DLL_PATH),
    ]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to compile rsa_core.dll:\n{proc.stderr}")
    return DLL_PATH


class RSACore:
    """Wrapper around the compiled C library (build/rsa_core.dll)."""

    def __init__(self) -> None:
        dll = ensure_dll()
        self.lib = ctypes.CDLL(str(dll))
        self._bind()

    def _bind(self) -> None:
        u64 = ctypes.c_uint64
        i64 = ctypes.c_int64
        c_int = ctypes.c_int
        c_int_p = ctypes.POINTER(ctypes.c_int)
        c_char_p = ctypes.c_char_p

        # rsa.c
        self.lib.calculer_n.argtypes = [u64, u64]
        self.lib.calculer_n.restype = u64

        self.lib.calculer_phi.argtypes = [u64, u64]
        self.lib.calculer_phi.restype = u64

        self.lib.pgcd.argtypes = [u64, u64]
        self.lib.pgcd.restype = u64

        self.lib.inverse_mod.argtypes = [i64, i64]
        self.lib.inverse_mod.restype = i64

        self.lib.choisir_e.argtypes = [u64]
        self.lib.choisir_e.restype = u64

        self.lib.puiss_mod.argtypes = [u64, u64, u64]
        self.lib.puiss_mod.restype = u64

        self.lib.rsa_chiffrer.argtypes = [u64, u64, u64]
        self.lib.rsa_chiffrer.restype = u64

        self.lib.rsa_dechiffrer.argtypes = [u64, u64, u64]
        self.lib.rsa_dechiffrer.restype = u64

        # keys.c
        self.lib.est_premier.argtypes = [c_int]
        self.lib.est_premier.restype = c_int

        self.lib.calculer_pgcd.argtypes = [c_int, c_int]
        self.lib.calculer_pgcd.restype = c_int

        self.lib.generer_cles.argtypes = [c_int_p, c_int_p, c_int_p, c_int_p, c_int_p]
        self.lib.generer_cles.restype = c_int

        self.lib.sauvegarder_cles.argtypes = [c_int, c_int, c_int]
        self.lib.sauvegarder_cles.restype = c_int

        self.lib.verifier_cles.argtypes = [c_int, c_int, c_int, c_int, c_int]
        self.lib.verifier_cles.restype = c_int

        # file_handler.c
        self.lib.chiffrer_fichier.argtypes = [c_char_p, c_char_p, u64, u64]
        self.lib.chiffrer_fichier.restype = c_int

        self.lib.dechiffrer_fichier.argtypes = [c_char_p, c_char_p, u64, u64]
        self.lib.dechiffrer_fichier.restype = c_int

        # rsa_bridge.c
        self.lib.bridge_srand.argtypes = [ctypes.c_uint]
        self.lib.bridge_srand.restype = None

        self.lib.bridge_est_premier_u64.argtypes = [u64]
        self.lib.bridge_est_premier_u64.restype = c_int

    def is_prime(self, n: int) -> bool:
        if n < 2 or n >= (1 << 64):
            return False
        return self.lib.bridge_est_premier_u64(n) == 1

    def generate_classic(self) -> dict:
        self.lib.bridge_srand(int(time.time() * 1000) & 0xFFFFFFFF)
        p, q, n, e, d = (
            ctypes.c_int(),
            ctypes.c_int(),
            ctypes.c_int(),
            ctypes.c_int(),
            ctypes.c_int(),
        )
        ok = self.lib.generer_cles(
            ctypes.byref(p),
            ctypes.byref(q),
            ctypes.byref(n),
            ctypes.byref(e),
            ctypes.byref(d),
        )
        if ok != 1:
            raise RuntimeError("C function generer_cles() failed.")
        phi = self.lib.calculer_phi(p.value, q.value)
        return {
            "p": p.value,
            "q": q.value,
            "n": n.value,
            "phi": int(phi),
            "e": e.value,
            "d": d.value,
            "mode": "classic",
            "valid": bool(
                self.lib.verifier_cles(p.value, q.value, n.value, e.value, d.value)
            ),
        }

    def _random_prime(self, low: int, high: int, exclude: int | None = None) -> int:
        for _ in range(5000):
            cand = random.randrange(low | 1, high + 1, 2)
            if cand != exclude and self.is_prime(cand):
                return cand
        raise RuntimeError("Could not find a prime in the requested range.")

    def generate_from_primes(self, p: int, q: int, custom_e: int | None = None, mode: str = "custom") -> dict:
        if not self.is_prime(p):
            raise ValueError(f"p = {p} is not a prime number.")
        if not self.is_prime(q):
            raise ValueError(f"q = {q} is not a prime number.")
        if p == q:
            raise ValueError("p and q must be distinct primes.")

        # Check product fits u64 and inverse_mod fits signed 64-bit
        if p * q >= (1 << 63):
            raise ValueError("n = p * q must stay below 2^63 - 1 for 64-bit signed inverse_mod.")

        n = int(self.lib.calculer_n(p, q))
        phi = int(self.lib.calculer_phi(p, q))

        if custom_e is not None:
            e = int(custom_e)
            if e <= 1 or e >= phi:
                raise ValueError(f"e must satisfy 1 < e < phi(n) ({phi}).")
            if int(self.lib.pgcd(e, phi)) != 1:
                raise ValueError(f"e = {e} is not coprime with phi(n) = {phi}.")
        else:
            e = int(self.lib.choisir_e(phi))
            if e == 0:
                raise RuntimeError("choisir_e() could not find a valid public exponent e.")

        d = int(self.lib.inverse_mod(e, phi))
        if d < 0:
            raise RuntimeError("inverse_mod() failed to compute private exponent d.")

        valid = True
        if max(p, q, n, e, d) < (1 << 31):
            valid = self.lib.verifier_cles(p, q, n, e, d) == 1
        else:
            valid = (
                self.is_prime(p)
                and self.is_prime(q)
                and p != q
                and n == p * q
                and self.lib.pgcd(e, phi) == 1
                and (e * d) % phi == 1
            )

        return {
            "p": p,
            "q": q,
            "n": n,
            "phi": phi,
            "e": e,
            "d": d,
            "mode": mode,
            "valid": valid,
        }


RSA = RSACore()


def read_project_keys() -> dict:
    pub_file = PROJ_ROOT / "public.key"
    priv_file = PROJ_ROOT / "private.key"
    result: dict = {
        "public_exists": pub_file.exists(),
        "private_exists": priv_file.exists(),
        "public": None,
        "private": None,
        "public_raw": "",
        "private_raw": "",
    }
    if pub_file.exists():
        raw = pub_file.read_text(encoding="utf-8", errors="replace").strip()
        result["public_raw"] = raw
        parts = raw.split()
        if len(parts) >= 2:
            try:
                result["public"] = {"n": int(parts[0]), "e": int(parts[1])}
            except ValueError:
                pass
    if priv_file.exists():
        raw = priv_file.read_text(encoding="utf-8", errors="replace").strip()
        result["private_raw"] = raw
        parts = raw.split()
        if len(parts) >= 2:
            try:
                result["private"] = {"n": int(parts[0]), "d": int(parts[1])}
            except ValueError:
                pass
    return result


def save_project_keys(n: int, e: int | None, d: int | None) -> None:
    if e is not None:
        (PROJ_ROOT / "public.key").write_text(f"{n} {e}\n", encoding="utf-8")
    if d is not None:
        (PROJ_ROOT / "private.key").write_text(f"{n} {d}\n", encoding="utf-8")


def bytes_hex_preview(data: bytes, limit: int = 64) -> str:
    slice_data = data[:limit]
    return " ".join(f"{b:02X}" for b in slice_data)


def u64_blocks_preview(data: bytes, limit: int = 16) -> list[int]:
    count = min(len(data) // 8, limit)
    blocks = []
    for i in range(count):
        chunk = data[i * 8 : (i + 1) * 8]
        blocks.append(int.from_bytes(chunk, "little"))
    return blocks


def text_preview(data: bytes, limit: int = 512) -> tuple[bool, str]:
    sample = data[:limit]
    try:
        decoded = sample.decode("utf-8")
        printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
        is_text = len(decoded) == 0 or (printable / len(decoded)) >= 0.85
        return is_text, decoded if is_text else ""
    except UnicodeDecodeError:
        return False, ""


class RequestHandler(BaseHTTPRequestHandler):
    server_version = "RSAProjectUI/1.0"

    def log_message(self, format: str, *args) -> None:
        # Keep console output clean
        pass

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length > 50 * 1024 * 1024:
            raise ValueError("Payload exceeds 50 MB limit.")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/status":
            keys = read_project_keys()
            self._send_json(
                200,
                {
                    "ok": True,
                    "project_root": str(PROJ_ROOT),
                    "dll_loaded": DLL_PATH.exists(),
                    "gcc_available": find_gcc() is not None,
                    "keys": keys,
                },
            )
            return

        # Serve static UI files
        if path == "/" or path == "":
            rel = "index.html"
        else:
            rel = path.lstrip("/")

        target = (UI_DIR / rel).resolve()
        if not str(target).startswith(str(UI_DIR.resolve())) or not target.is_file():
            self.send_error(404, "Not Found")
            return

        mime, _ = mimetypes.guess_type(str(target))
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mime or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            data = self._read_json()

            if path == "/api/keys/generate":
                mode = data.get("mode", "safe8")
                save = bool(data.get("save", True))

                if mode == "classic":
                    res = RSA.generate_classic()
                elif mode == "safe8":
                    p = RSA._random_prime(17, 127)
                    q = RSA._random_prime(17, 127, exclude=p)
                    while p * q < 256:
                        p = RSA._random_prime(17, 127)
                        q = RSA._random_prime(17, 127, exclude=p)
                    res = RSA.generate_from_primes(p, q, mode="safe8")
                elif mode == "large":
                    p = RSA._random_prime(1009, 65521)
                    q = RSA._random_prime(1009, 65521, exclude=p)
                    res = RSA.generate_from_primes(p, q, mode="large")
                elif mode == "custom":
                    p = int(data["p"])
                    q = int(data["q"])
                    raw_e = data.get("e")
                    custom_e = int(raw_e) if raw_e not in (None, "", 0) else None
                    res = RSA.generate_from_primes(p, q, custom_e=custom_e, mode="custom")
                else:
                    raise ValueError(f"Unknown key generation mode: {mode}")

                if save:
                    save_project_keys(res["n"], res["e"], res["d"])

                res["byte_safe"] = res["n"] >= 256
                res["project_keys"] = read_project_keys()
                self._send_json(200, {"ok": True, **res})
                return

            if path == "/api/keys/save":
                n = int(data["n"])
                e = int(data["e"]) if data.get("e") not in (None, "") else None
                d = int(data["d"]) if data.get("d") not in (None, "") else None
                if n < 2:
                    raise ValueError("Modulus n must be >= 2.")
                save_project_keys(n, e, d)
                self._send_json(
                    200, {"ok": True, "project_keys": read_project_keys()}
                )
                return

            if path == "/api/keys/verify":
                p = int(data["p"])
                q = int(data["q"])
                n = int(data["n"])
                e = int(data["e"])
                d = int(data["d"])
                p_ok = RSA.is_prime(p)
                q_ok = RSA.is_prime(q)
                distinct_ok = p != q
                n_ok = n == p * q
                phi = (p - 1) * (q - 1)
                coprime_ok = int(RSA.lib.pgcd(e, phi)) == 1 if phi > 0 and e > 1 else False
                inv_ok = ((e * d) % phi == 1) if phi > 0 and d > 0 else False
                all_ok = p_ok and q_ok and distinct_ok and n_ok and coprime_ok and inv_ok
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "valid": all_ok,
                        "checks": {
                            "p_prime": p_ok,
                            "q_prime": q_ok,
                            "distinct": distinct_ok,
                            "n_matches": n_ok,
                            "coprime_e_phi": coprime_ok,
                            "e_d_inverse": inv_ok,
                        },
                        "phi": phi,
                    },
                )
                return

            if path == "/api/encrypt":
                raw_bytes = base64.b64decode(data["content_b64"])
                filename = os.path.basename(data.get("filename") or "file.txt")
                if data.get("use_project_key"):
                    pk = read_project_keys().get("public")
                    if not pk:
                        raise ValueError("public.key not found in project directory.")
                    n, e = pk["n"], pk["e"]
                else:
                    n = int(data["n"])
                    e = int(data["e"])
                if n < 2:
                    raise ValueError("Modulus n must be >= 2.")

                overflow_count = sum(1 for b in raw_bytes if b >= n)

                with tempfile.TemporaryDirectory() as tmp:
                    src = Path(tmp) / "input.bin"
                    dst = Path(tmp) / "output.enc"
                    src.write_bytes(raw_bytes)
                    t0 = time.perf_counter()
                    rc = RSA.lib.chiffrer_fichier(
                        str(src).encode("utf-8"),
                        str(dst).encode("utf-8"),
                        e,
                        n,
                    )
                    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
                    if rc != 1 or not dst.exists():
                        raise RuntimeError("C function chiffrer_fichier() returned failure.")
                    out_bytes = dst.read_bytes()

                self._send_json(
                    200,
                    {
                        "ok": True,
                        "output_filename": f"{filename}.enc",
                        "output_b64": base64.b64encode(out_bytes).decode("ascii"),
                        "input_size": len(raw_bytes),
                        "output_size": len(out_bytes),
                        "block_count": len(out_bytes) // 8,
                        "elapsed_ms": elapsed_ms,
                        "overflow_count": overflow_count,
                        "n_used": n,
                        "e_used": e,
                        "input_hex_preview": bytes_hex_preview(raw_bytes),
                        "output_hex_preview": bytes_hex_preview(out_bytes),
                        "output_blocks_preview": u64_blocks_preview(out_bytes),
                    },
                )
                return

            if path == "/api/decrypt":
                raw_bytes = base64.b64decode(data["content_b64"])
                filename = os.path.basename(data.get("filename") or "secret.enc")
                if len(raw_bytes) % 8 != 0:
                    raise ValueError(
                        f"Encrypted file size ({len(raw_bytes)} bytes) must be a multiple of 8 bytes (sizeof unsigned long long)."
                    )
                if data.get("use_project_key"):
                    sk = read_project_keys().get("private")
                    if not sk:
                        raise ValueError("private.key not found in project directory.")
                    n, d = sk["n"], sk["d"]
                else:
                    n = int(data["n"])
                    d = int(data["d"])
                if n < 2:
                    raise ValueError("Modulus n must be >= 2.")

                with tempfile.TemporaryDirectory() as tmp:
                    src = Path(tmp) / "input.enc"
                    dst = Path(tmp) / "output.bin"
                    src.write_bytes(raw_bytes)
                    t0 = time.perf_counter()
                    rc = RSA.lib.dechiffrer_fichier(
                        str(src).encode("utf-8"),
                        str(dst).encode("utf-8"),
                        d,
                        n,
                    )
                    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
                    if rc != 1 or not dst.exists():
                        raise RuntimeError("C function dechiffrer_fichier() returned failure.")
                    out_bytes = dst.read_bytes()

                if filename.lower().endswith(".enc"):
                    out_name = filename[:-4] or "decrypted.bin"
                else:
                    out_name = f"decrypted_{filename}"

                is_text, decoded = text_preview(out_bytes)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "output_filename": out_name,
                        "output_b64": base64.b64encode(out_bytes).decode("ascii"),
                        "input_size": len(raw_bytes),
                        "output_size": len(out_bytes),
                        "block_count": len(raw_bytes) // 8,
                        "elapsed_ms": elapsed_ms,
                        "n_used": n,
                        "d_used": d,
                        "is_text": is_text,
                        "text_preview": decoded,
                        "output_hex_preview": bytes_hex_preview(out_bytes),
                    },
                )
                return

            if path == "/api/playground":
                mode = data.get("mode", "text")
                action = data.get("action", "encrypt")
                exp = int(data["exp"])
                n = int(data["n"])
                if n < 2:
                    raise ValueError("Modulus n must be >= 2.")

                if mode == "integer":
                    m = int(data["value"])
                    if m < 0:
                        raise ValueError("Integer input must be >= 0.")
                    res = (
                        int(RSA.lib.rsa_chiffrer(m, exp, n))
                        if action == "encrypt"
                        else int(RSA.lib.rsa_dechiffrer(m, exp, n))
                    )
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "mode": "integer",
                            "action": action,
                            "input": m,
                            "output": res,
                            "overflow": m >= n,
                        },
                    )
                    return

                if mode == "text":
                    if action == "encrypt":
                        text = str(data.get("value", ""))
                        raw = text.encode("utf-8")
                        steps = []
                        ciphers = []
                        for idx, b in enumerate(raw[:128]):
                            c = int(RSA.lib.rsa_chiffrer(b, exp, n))
                            ciphers.append(c)
                            steps.append(
                                {
                                    "index": idx,
                                    "char": chr(b) if 32 <= b < 127 else f"0x{b:02X}",
                                    "m": b,
                                    "c": c,
                                    "overflow": b >= n,
                                }
                            )
                        all_ciphers = [
                            int(RSA.lib.rsa_chiffrer(b, exp, n)) for b in raw
                        ]
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "mode": "text",
                                "action": "encrypt",
                                "cipher_blocks": all_ciphers,
                                "cipher_csv": " ".join(str(x) for x in all_ciphers),
                                "steps": steps,
                                "overflow_count": sum(1 for b in raw if b >= n),
                            },
                        )
                        return
                    else:
                        tokens = str(data.get("value", "")).replace(",", " ").split()
                        nums = [int(t) for t in tokens]
                        out_bytes = bytearray()
                        steps = []
                        for idx, c in enumerate(nums):
                            m = int(RSA.lib.rsa_dechiffrer(c, exp, n))
                            b = m & 0xFF
                            out_bytes.append(b)
                            if idx < 128:
                                steps.append(
                                    {
                                        "index": idx,
                                        "c": c,
                                        "m": m,
                                        "byte": b,
                                        "char": chr(b) if 32 <= b < 127 else f"0x{b:02X}",
                                    }
                                )
                        decoded = bytes(out_bytes).decode("utf-8", errors="replace")
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "mode": "text",
                                "action": "decrypt",
                                "plaintext": decoded,
                                "steps": steps,
                            },
                        )
                        return

                raise ValueError(f"Unsupported playground mode: {mode}")

            if path == "/api/tests/run":
                gcc = find_gcc()
                env = os.environ.copy()
                if gcc:
                    env["PATH"] = str(Path(gcc).parent) + os.pathsep + env.get("PATH", "")

                results = []
                test_specs = [
                    (
                        "test_rsa",
                        [str(PROJ_ROOT / "tests" / "test_rsa.c"), str(PROJ_ROOT / "src" / "rsa.c")],
                        BUILD_DIR / "test_rsa.exe",
                    ),
                    (
                        "test_keys",
                        [str(PROJ_ROOT / "tests" / "test_keys.c"), str(PROJ_ROOT / "src" / "keys.c")],
                        BUILD_DIR / "test_keys.exe",
                    ),
                ]
                with tempfile.TemporaryDirectory() as tmp:
                    for name, sources, exe in test_specs:
                        if not exe.exists():
                            if not gcc:
                                results.append(
                                    {
                                        "name": name,
                                        "passed": False,
                                        "output": "Test binary missing and gcc not found.",
                                    }
                                )
                                continue
                            cproc = subprocess.run(
                                [gcc, "-Wall", f"-I{PROJ_ROOT / 'include'}", *sources, "-o", str(exe)],
                                env=env,
                                capture_output=True,
                                text=True,
                            )
                            if cproc.returncode != 0:
                                results.append(
                                    {
                                        "name": name,
                                        "passed": False,
                                        "output": cproc.stdout + "\n" + cproc.stderr,
                                    }
                                )
                                continue
                        rproc = subprocess.run(
                            [str(exe)],
                            cwd=tmp,
                            capture_output=True,
                            text=True,
                            timeout=10,
                        )
                        out_text = (rproc.stdout + ("\n" + rproc.stderr if rproc.stderr else "")).strip()
                        has_fail = ("ECHEC" in out_text) or ("ERREUR" in out_text) or (rproc.returncode != 0)
                        results.append(
                            {
                                "name": name,
                                "passed": not has_fail,
                                "exit_code": rproc.returncode,
                                "output": out_text,
                            }
                        )
                self._send_json(200, {"ok": True, "tests": results})
                return

            self.send_error(404, "Unknown API endpoint")
        except Exception as exc:
            self._send_json(400, {"ok": False, "error": str(exc)})


def main() -> None:
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    host = os.environ.get("RSA_UI_HOST", "127.0.0.1")
    port = int(os.environ.get("RSA_UI_PORT", "8765"))
    server = ThreadingHTTPServer((host, port), RequestHandler)
    print(f"RSA File Encryption UI running at http://{host}:{port}", flush=True)
    print(f"Project root: {PROJ_ROOT}")
    print(f"C core DLL:   {DLL_PATH}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.server_close()


if __name__ == "__main__":
    main()
