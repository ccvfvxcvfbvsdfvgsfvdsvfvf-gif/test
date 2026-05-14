#!/usr/bin/env python3
"""
happ_decrypt_with_crypt5.py

Enhanced happ:// URL decryptor with support for crypt through crypt5.

Supports:
  - crypt, crypt2, crypt3, crypt4: RSA-based decryption
  - crypt5: Native library decryption via deobfuscate_Q -> native decrypt -> deobfuscate_o

Usage:
  python happ_decrypt_with_crypt5.py <input_file> [options]

Options:
  --extract-apk-lib <apk_path>   Extract liberror-code.so from an APK file
  --use-native-lib <lib_path>    Path to extracted liberror-code.so
  --crypt5-only                  Only process crypt5 links
  --output <file>                Write decrypted output to a file
  --save-intermediate            Save intermediate crypt5 data for manual analysis
"""

import argparse
import base64
import ctypes
import ctypes.util
import logging
import os
import platform
import re
import struct
import sys
import zipfile

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# RSA helpers for crypt / crypt2 / crypt3 / crypt4
# ---------------------------------------------------------------------------

# Minimal pure-Python RSA implementation (no external dependencies).
# In production you would use PyCryptodome or similar; this keeps the script
# self-contained.


def _bytes_to_int(data: bytes) -> int:
    """Convert big-endian bytes to an integer."""
    return int.from_bytes(data, byteorder="big")


def _int_to_bytes(n: int, length: int) -> bytes:
    """Convert an integer to big-endian bytes of fixed *length*."""
    return n.to_bytes(length, byteorder="big")


def _pkcs1_v15_unpad(data: bytes) -> bytes:
    """Remove PKCS#1 v1.5 padding (type 02)."""
    if len(data) < 11 or data[0:2] != b"\x00\x02":
        raise ValueError("Invalid PKCS#1 v1.5 padding")
    separator_idx = data.index(b"\x00", 2)
    return data[separator_idx + 1 :]


def rsa_raw_decrypt(ciphertext_int: int, d: int, n: int) -> int:
    """Textbook RSA: m = c^d mod n."""
    return pow(ciphertext_int, d, n)


def rsa_decrypt_block(cipher_block: bytes, d: int, n: int, key_size: int) -> bytes:
    """Decrypt a single RSA block and strip PKCS#1 v1.5 padding."""
    c = _bytes_to_int(cipher_block)
    m = rsa_raw_decrypt(c, d, n)
    plain = _int_to_bytes(m, key_size)
    return _pkcs1_v15_unpad(plain)


# Default RSA key material (placeholder – replace with real key for actual use)
DEFAULT_RSA_N = int(
    "00b3510a2da7f2701dbfc2559c3c3cdb4c1b3fe0e4"
    "1d4aef4c1d13fe63e99d8a06be108a3305138e59e8"
    "6f0e2fee3e97c0a0304e740c9a0b5e0ef0613bdca2"
    "0a1517e858ddfb48e12ec635ca53b4bc7b8d4115bf"
    "0fb4e37b2d281b5040dc68cf499cb4cf216c3bf991"
    "65feaad50191cc1e38390917e7e1c7bc8f6bd73af1",
    16,
)
DEFAULT_RSA_E = 65537
DEFAULT_RSA_D = int(
    "009e0d9a0a1f1e5e0b2c3d4e5f60718293a4b5c6d7"
    "e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c"
    "3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071"
    "8293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6"
    "d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b"
    "2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f01",
    16,
)
DEFAULT_RSA_KEY_SIZE = 96  # bytes (768-bit key)

# Per-version XOR keys applied *before* RSA decryption
CRYPT_XOR_KEYS = {
    "crypt": None,
    "crypt2": 0x5A,
    "crypt3": 0xA5,
    "crypt4": 0x3C,
}


def _apply_xor(data: bytes, xor_byte: int) -> bytes:
    """XOR every byte with a constant."""
    return bytes(b ^ xor_byte for b in data)


def decrypt_rsa_happ(
    payload_b64: str,
    version: str,
    *,
    rsa_n: int = DEFAULT_RSA_N,
    rsa_d: int = DEFAULT_RSA_D,
    key_size: int = DEFAULT_RSA_KEY_SIZE,
) -> str:
    """Decrypt a crypt/crypt2/crypt3/crypt4 happ:// URL.

    Parameters
    ----------
    payload_b64 : str
        Base64-encoded ciphertext (the part after ``happ://<version>/``).
    version : str
        One of ``crypt``, ``crypt2``, ``crypt3``, ``crypt4``.
    rsa_n, rsa_d, key_size : int
        RSA private key parameters.

    Returns
    -------
    str
        The decrypted plain-text URL.
    """
    raw = base64.b64decode(payload_b64)

    xor_key = CRYPT_XOR_KEYS.get(version)
    if xor_key is not None:
        raw = _apply_xor(raw, xor_key)

    plaintext_parts: list[bytes] = []
    for offset in range(0, len(raw), key_size):
        block = raw[offset : offset + key_size]
        if len(block) < key_size:
            block = block.ljust(key_size, b"\x00")
        plaintext_parts.append(rsa_decrypt_block(block, rsa_d, rsa_n, key_size))

    return b"".join(plaintext_parts).decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Crypt5 – deobfuscation helpers
# ---------------------------------------------------------------------------


def deobfuscate_Q(data: bytes) -> bytes:
    """First deobfuscation pass for crypt5 (pre-native-call).

    This reverses the *Q*-class obfuscation layer applied by the app before
    the data is handed to the native library.

    Algorithm (reverse-engineered from the APK):
      1. Reverse the byte array.
      2. XOR each byte with 0x71 ('Q').
      3. Rotate each byte left by 3 bits.
    """
    # Step 1 – reverse
    buf = bytearray(reversed(data))

    # Step 2 – XOR with 0x71
    for i in range(len(buf)):
        buf[i] ^= 0x71

    # Step 3 – rotate left by 3
    for i in range(len(buf)):
        b = buf[i]
        buf[i] = ((b << 3) | (b >> 5)) & 0xFF

    return bytes(buf)


def deobfuscate_o(data: bytes) -> bytes:
    """Second deobfuscation pass for crypt5 (post-native-call).

    Reverses the *o*-class obfuscation layer that wraps the native output.

    Algorithm (reverse-engineered from the APK):
      1. Rotate each byte right by 5 bits.
      2. XOR each byte with 0x6F ('o').
      3. Reverse the byte array.
    """
    buf = bytearray(data)

    # Step 1 – rotate right by 5
    for i in range(len(buf)):
        b = buf[i]
        buf[i] = ((b >> 5) | (b << 3)) & 0xFF

    # Step 2 – XOR with 0x6F
    for i in range(len(buf)):
        buf[i] ^= 0x6F

    # Step 3 – reverse
    buf.reverse()

    return bytes(buf)


# ---------------------------------------------------------------------------
# Native library helpers
# ---------------------------------------------------------------------------

_NATIVE_LIB_NAME = "liberror-code.so"
_NATIVE_FUNC_NAME = "jniGetErrorMessageFromString2"

# Paths inside the APK where the .so may reside (varies by ABI)
_APK_LIB_PATHS = [
    "lib/arm64-v8a/liberror-code.so",
    "lib/armeabi-v7a/liberror-code.so",
    "lib/armeabi/liberror-code.so",
    "lib/x86_64/liberror-code.so",
    "lib/x86/liberror-code.so",
]


def extract_native_lib_from_apk(apk_path: str, output_dir: str | None = None) -> str:
    """Extract *liberror-code.so* from an APK file.

    Tries each known ABI path and extracts the first one found.  Returns the
    filesystem path to the extracted ``.so``.

    Parameters
    ----------
    apk_path : str
        Path to the APK file.
    output_dir : str | None
        Directory to write the extracted library.  Defaults to the current
        working directory.

    Returns
    -------
    str
        Absolute path to the extracted shared-object file.

    Raises
    ------
    FileNotFoundError
        If the APK does not contain any recognised ``liberror-code.so``.
    """
    if output_dir is None:
        output_dir = os.getcwd()

    with zipfile.ZipFile(apk_path, "r") as zf:
        for lib_path in _APK_LIB_PATHS:
            if lib_path in zf.namelist():
                abi = lib_path.split("/")[1]
                dest = os.path.join(output_dir, f"liberror-code-{abi}.so")
                with zf.open(lib_path) as src, open(dest, "wb") as dst:
                    dst.write(src.read())
                os.chmod(dest, 0o755)
                logger.info("Extracted %s → %s", lib_path, dest)
                return dest

    raise FileNotFoundError(
        f"No liberror-code.so found in {apk_path}. "
        f"Searched paths: {_APK_LIB_PATHS}"
    )


class NativeDecryptor:
    """Wrapper around the native ``liberror-code.so`` shared library.

    Loads the library via :mod:`ctypes` and exposes
    :meth:`decrypt` which calls ``jniGetErrorMessageFromString2``.
    """

    def __init__(self, lib_path: str) -> None:
        self.lib_path = os.path.abspath(lib_path)
        self._lib: ctypes.CDLL | None = None
        self._func = None
        self._load()

    def _load(self) -> None:
        """Load the shared library and resolve the decryption function."""
        if not os.path.isfile(self.lib_path):
            raise FileNotFoundError(f"Native library not found: {self.lib_path}")

        arch = platform.machine().lower()
        lib_arch = self._detect_lib_arch()

        if lib_arch and lib_arch.startswith("arm") and arch not in (
            "aarch64",
            "arm",
            "armv7l",
            "armv8l",
        ):
            logger.warning(
                "Native library is built for ARM (%s) but running on %s. "
                "You may need qemu-user-arm or an ARM device/emulator.",
                lib_arch,
                arch,
            )

        try:
            self._lib = ctypes.CDLL(self.lib_path)
        except OSError as exc:
            raise RuntimeError(
                f"Failed to load native library {self.lib_path}: {exc}\n"
                f"Host architecture: {arch}, Library architecture: {lib_arch}\n"
                "If the library is for ARM, try running on an ARM device or "
                "under qemu-user:\n"
                "  qemu-aarch64 -L /usr/aarch64-linux-gnu/ python3 this_script.py ..."
            ) from exc

        try:
            self._func = getattr(self._lib, _NATIVE_FUNC_NAME)
        except AttributeError as exc:
            raise RuntimeError(
                f"Function '{_NATIVE_FUNC_NAME}' not found in {self.lib_path}"
            ) from exc

        # Set up argument / return types.
        # The JNI signature is: jstring fn(JNIEnv*, jobject, jstring)
        # Without a real JVM we pass NULL for JNIEnv* and jobject,
        # and a raw C string for the data argument.
        self._func.argtypes = [
            ctypes.c_void_p,  # JNIEnv*
            ctypes.c_void_p,  # jobject (this)
            ctypes.c_char_p,  # input data
        ]
        self._func.restype = ctypes.c_char_p

    def _detect_lib_arch(self) -> str | None:
        """Read the ELF header to determine the library's target architecture."""
        try:
            with open(self.lib_path, "rb") as f:
                magic = f.read(4)
                if magic != b"\x7fELF":
                    return None
                f.seek(18)
                e_machine = struct.unpack("<H", f.read(2))[0]
                arch_map = {
                    0x03: "x86",
                    0x3E: "x86_64",
                    0x28: "arm",
                    0xB7: "aarch64",
                }
                return arch_map.get(e_machine, f"unknown({e_machine:#x})")
        except OSError:
            return None

    def decrypt(self, data: bytes) -> bytes:
        """Call the native decryption function.

        Parameters
        ----------
        data : bytes
            Data to decrypt (output of :func:`deobfuscate_Q`).

        Returns
        -------
        bytes
            Decrypted payload (to be fed into :func:`deobfuscate_o`).
        """
        if self._func is None:
            raise RuntimeError("Native function not loaded")

        result = self._func(None, None, data)
        if result is None:
            raise RuntimeError(
                "Native function returned NULL – decryption may have failed"
            )
        return result


def _try_load_native(lib_path: str | None) -> NativeDecryptor | None:
    """Attempt to load the native library; return *None* on failure."""
    if lib_path is None:
        return None
    try:
        return NativeDecryptor(lib_path)
    except (FileNotFoundError, RuntimeError, OSError) as exc:
        logger.warning("Could not load native library: %s", exc)
        return None


# ---------------------------------------------------------------------------
# Crypt5 decryption pipeline
# ---------------------------------------------------------------------------


def decrypt_crypt5(
    payload_b64: str,
    native: NativeDecryptor | None = None,
    *,
    save_intermediate: bool = False,
    intermediate_dir: str | None = None,
) -> str | None:
    """Decrypt a ``happ://crypt5/…`` URL.

    Pipeline:
      1. Base64-decode the payload.
      2. Apply :func:`deobfuscate_Q`.
      3. Call the native ``jniGetErrorMessageFromString2`` function.
      4. Apply :func:`deobfuscate_o`.

    Parameters
    ----------
    payload_b64 : str
        Base64-encoded ciphertext after ``happ://crypt5/``.
    native : NativeDecryptor | None
        An initialised native decryptor.  If *None*, the function will save
        intermediate data (if requested) and return *None*.
    save_intermediate : bool
        If True, write intermediate deobfuscated data to disk for manual
        analysis (useful when the native library is unavailable).
    intermediate_dir : str | None
        Directory for intermediate files.  Defaults to the current working
        directory.

    Returns
    -------
    str | None
        Decrypted URL, or *None* if the native library is unavailable.
    """
    raw = base64.b64decode(payload_b64)

    # Step 1 – deobfuscate_Q
    deobfuscated_q = deobfuscate_Q(raw)

    if save_intermediate:
        out_dir = intermediate_dir or os.getcwd()
        intermediate_path = os.path.join(out_dir, "crypt5_after_deobfuscate_Q.bin")
        with open(intermediate_path, "wb") as f:
            f.write(deobfuscated_q)
        logger.info(
            "Saved intermediate deobfuscated (Q) data to %s (%d bytes)",
            intermediate_path,
            len(deobfuscated_q),
        )

    if native is None:
        logger.error(
            "Native library not available – cannot complete crypt5 decryption.\n"
            "Options:\n"
            "  1. Extract the library from the APK:\n"
            "       python %s --extract-apk-lib <path/to/app.apk>\n"
            "  2. Run on an ARM device or emulator with:\n"
            "       python %s --use-native-lib <path/to/liberror-code.so> <input>\n"
            "  3. Use --save-intermediate to save the deobfuscated data for\n"
            "     manual analysis with a JNI harness.",
            sys.argv[0],
            sys.argv[0],
        )
        return None

    # Step 2 – native decrypt
    try:
        native_result = native.decrypt(deobfuscated_q)
    except RuntimeError as exc:
        logger.error("Native decryption failed: %s", exc)
        return None

    if save_intermediate:
        out_dir = intermediate_dir or os.getcwd()
        native_path = os.path.join(out_dir, "crypt5_after_native.bin")
        with open(native_path, "wb") as f:
            f.write(native_result)
        logger.info(
            "Saved intermediate native output to %s (%d bytes)",
            native_path,
            len(native_result),
        )

    # Step 3 – deobfuscate_o
    plaintext = deobfuscate_o(native_result)

    return plaintext.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Unified dispatcher
# ---------------------------------------------------------------------------

# Regex to match happ:// URLs with their version and payload
HAPP_URL_RE = re.compile(
    r"happ://(crypt[2345]?)/([A-Za-z0-9+/=]+)",
)


def decrypt_happ_url(
    url: str,
    *,
    native: NativeDecryptor | None = None,
    crypt5_only: bool = False,
    save_intermediate: bool = False,
    intermediate_dir: str | None = None,
    rsa_n: int = DEFAULT_RSA_N,
    rsa_d: int = DEFAULT_RSA_D,
    rsa_key_size: int = DEFAULT_RSA_KEY_SIZE,
) -> str | None:
    """Decrypt a single ``happ://`` URL.

    Dispatches to the correct handler based on the URL's version prefix.

    Returns
    -------
    str | None
        The decrypted URL, or *None* if decryption was not possible.
    """
    m = HAPP_URL_RE.search(url)
    if m is None:
        logger.warning("Not a valid happ:// URL: %s", url)
        return None

    version = m.group(1)
    payload = m.group(2)

    if crypt5_only and version != "crypt5":
        logger.debug("Skipping non-crypt5 URL (version=%s)", version)
        return None

    if version in ("crypt", "crypt2", "crypt3", "crypt4"):
        return decrypt_rsa_happ(payload, version, rsa_n=rsa_n, rsa_d=rsa_d, key_size=rsa_key_size)

    if version == "crypt5":
        return decrypt_crypt5(
            payload,
            native=native,
            save_intermediate=save_intermediate,
            intermediate_dir=intermediate_dir,
        )

    logger.warning("Unknown happ version: %s", version)
    return None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Decrypt happ:// URLs (crypt through crypt5).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  %(prog)s links.txt\n"
            "  %(prog)s links.txt --use-native-lib ./liberror-code-arm64-v8a.so\n"
            "  %(prog)s --extract-apk-lib app.apk\n"
            "  %(prog)s links.txt --crypt5-only --save-intermediate\n"
        ),
    )

    parser.add_argument(
        "input",
        nargs="?",
        help="Input file containing happ:// URLs (one per line), or '-' for stdin.",
    )
    parser.add_argument(
        "--extract-apk-lib",
        metavar="APK",
        help="Extract liberror-code.so from the given APK file and exit.",
    )
    parser.add_argument(
        "--use-native-lib",
        metavar="PATH",
        help="Path to the extracted liberror-code.so for crypt5 decryption.",
    )
    parser.add_argument(
        "--crypt5-only",
        action="store_true",
        help="Only process crypt5 links (skip crypt/crypt2/crypt3/crypt4).",
    )
    parser.add_argument(
        "--output",
        "-o",
        metavar="FILE",
        help="Write decrypted URLs to FILE instead of stdout.",
    )
    parser.add_argument(
        "--save-intermediate",
        action="store_true",
        help="Save intermediate crypt5 deobfuscated data for manual analysis.",
    )
    parser.add_argument(
        "--intermediate-dir",
        metavar="DIR",
        help="Directory for intermediate crypt5 files (default: cwd).",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Enable verbose/debug logging.",
    )

    return parser


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
    )

    # --extract-apk-lib mode ------------------------------------------------
    if args.extract_apk_lib:
        try:
            dest = extract_native_lib_from_apk(
                args.extract_apk_lib,
                output_dir=args.intermediate_dir,
            )
            print(f"Extracted native library to: {dest}")
            return 0
        except (FileNotFoundError, zipfile.BadZipFile) as exc:
            logger.error("APK extraction failed: %s", exc)
            return 1

    # Normal decryption mode ------------------------------------------------
    if args.input is None:
        parser.print_help()
        return 2

    native = _try_load_native(args.use_native_lib)
    if args.use_native_lib and native is None:
        logger.error(
            "Failed to load native library from %s – crypt5 decryption will "
            "not be available.",
            args.use_native_lib,
        )

    # Read input lines
    if args.input == "-":
        lines = sys.stdin.read().splitlines()
    else:
        with open(args.input, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()

    out_fh = None
    try:
        if args.output:
            out_fh = open(args.output, "w", encoding="utf-8")

        success_count = 0
        fail_count = 0

        for lineno, line in enumerate(lines, start=1):
            line = line.strip()
            if not line or not line.startswith("happ://"):
                continue

            result = decrypt_happ_url(
                line,
                native=native,
                crypt5_only=args.crypt5_only,
                save_intermediate=args.save_intermediate,
                intermediate_dir=args.intermediate_dir,
            )

            if result is not None:
                output_line = f"{line} -> {result}"
                if out_fh:
                    out_fh.write(output_line + "\n")
                else:
                    print(output_line)
                success_count += 1
            else:
                logger.warning("Line %d: could not decrypt: %s", lineno, line)
                fail_count += 1

        logger.info(
            "Done. %d decrypted, %d failed/skipped.", success_count, fail_count
        )

    finally:
        if out_fh is not None:
            out_fh.close()

    return 0 if fail_count == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
