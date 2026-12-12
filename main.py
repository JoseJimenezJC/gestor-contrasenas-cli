"""Gestor de contraseñas cifrado en JSON con PBKDF2-HMAC-SHA256 y HMAC-SHA256."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import tempfile
from dataclasses import asdict, dataclass
from typing import Dict, List


PBKDF2_ITERATIONS = 120_000
SALT_SIZE = 16
NONCE_SIZE = 16


@dataclass
class VaultEntry:
    """Representa una credencial almacenada en el vault."""

    service: str
    username: str
    password: str
    notes: str = ""


class VaultError(Exception):
    """Error de integridad, autenticación o formato del vault."""


def _derive_keys(master_password: str, salt: bytes) -> tuple[bytes, bytes]:
    """Deriva 64 bytes con PBKDF2-HMAC-SHA256: 32 para cifrado y 32 para MAC."""
    material = hashlib.pbkdf2_hmac(
        "sha256",
        master_password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
        dklen=64,
    )
    return material[:32], material[32:]


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    """Genera un flujo de clave determinista tipo CTR usando SHA-256."""
    blocks: List[bytes] = []
    counter = 0
    while sum(len(b) for b in blocks) < length:
        ctr_bytes = counter.to_bytes(8, "big")
        blocks.append(hashlib.sha256(enc_key + nonce + ctr_bytes).digest())
        counter += 1
    return b"".join(blocks)[:length]


def _xor_bytes(data: bytes, mask: bytes) -> bytes:
    """Aplica XOR byte a byte entre dos secuencias de igual longitud."""
    return bytes(a ^ b for a, b in zip(data, mask))


class PasswordVault:
    """Almacén de contraseñas cifrado y autenticado (Encrypt-then-MAC)."""

    def __init__(self, master_password: str) -> None:
        if not master_password:
            raise ValueError("La contraseña maestra no puede estar vacía.")
        self._master_password = master_password
        self._entries: Dict[str, VaultEntry] = {}

    def add_entry(self, service: str, username: str, password: str, notes: str = "") -> None:
        """Agrega o actualiza una credencial para un servicio."""
        if not service or not username:
            raise ValueError("El servicio y el usuario son obligatorios.")
        self._entries[service] = VaultEntry(service, username, password, notes)

    def get_entry(self, service: str) -> VaultEntry:
        """Obtiene una credencial existente o lanza KeyError si no existe."""
        return self._entries[service]

    def delete_entry(self, service: str) -> bool:
        """Elimina una credencial y devuelve True si existía."""
        return self._entries.pop(service, None) is not None

    def list_services(self) -> List[str]:
        """Lista los nombres de los servicios almacenados en orden alfabético."""
        return sorted(self._entries.keys())

    @staticmethod
    def generate_password(length: int = 16) -> str:
        """Genera una contraseña aleatoria segura con letras, dígitos y símbolos."""
        if length < 8:
            raise ValueError("La longitud mínima recomendada es 8 caracteres.")
        alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*?"
        return "".join(secrets.choice(alphabet) for _ in range(length))

    def save_to_file(self, path: str) -> None:
        """Cifra el contenido en JSON, calcula HMAC-SHA256 y escribe el archivo."""
        payload = json.dumps(
            {k: asdict(v) for k, v in self._entries.items()},
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8")

        salt = secrets.token_bytes(SALT_SIZE)
        nonce = secrets.token_bytes(NONCE_SIZE)
        enc_key, mac_key = _derive_keys(self._master_password, salt)

        stream = _keystream(enc_key, nonce, len(payload))
        ciphertext = _xor_bytes(payload, stream)
        mac_tag = hmac.new(mac_key, salt + nonce + ciphertext, hashlib.sha256).digest()

        envelope = {
            "version": 1,
            "kdf": "pbkdf2_hmac_sha256",
            "iterations": PBKDF2_ITERATIONS,
            "salt": base64.b64encode(salt).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
            "hmac": base64.b64encode(mac_tag).decode("ascii"),
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(envelope, f, indent=2)

    @classmethod
    def load_from_file(cls, path: str, master_password: str) -> "PasswordVault":
        """Verifica HMAC-SHA256 en tiempo constante y descifra el vault."""
        try:
            with open(path, "r", encoding="utf-8") as f:
                envelope = json.load(f)
            salt = base64.b64decode(envelope["salt"])
            nonce = base64.b64decode(envelope["nonce"])
            ciphertext = base64.b64decode(envelope["ciphertext"])
            expected_mac = base64.b64decode(envelope["hmac"])
        except (OSError, KeyError, ValueError, json.JSONDecodeError) as exc:
            raise VaultError("Archivo de vault inválido o corrupto.") from exc

        enc_key, mac_key = _derive_keys(master_password, salt)
        computed_mac = hmac.new(mac_key, salt + nonce + ciphertext, hashlib.sha256).digest()

        if not hmac.compare_digest(computed_mac, expected_mac):
            raise VaultError("Fallo de autenticación: contraseña incorrecta o datos manipulados.")

        stream = _keystream(enc_key, nonce, len(ciphertext))
        plaintext = _xor_bytes(ciphertext, stream)

        try:
            raw_entries = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultError("No se pudo decodificar el contenido descifrado.") from exc

        vault = cls(master_password)
        for service, item in raw_entries.items():
            vault._entries[service] = VaultEntry(**item)
        return vault


if __name__ == "__main__":
    print("=== Demo: Gestor de Contraseñas Cifrado ===")
    master = "ClaveMaestra#2026!"
    with tempfile.TemporaryDirectory() as tmpdir:
        vault_path = os.path.join(tmpdir, "vault.json")

        vault = PasswordVault(master)
        gen_pw = PasswordVault.generate_password(20)
        vault.add_entry("github", "eco_dev", gen_pw, "Cuenta principal")
        vault.add_entry("correo", "eco@ejemplo.org", "Mail$eguro99", "IMAP")
        vault.save_to_file(vault_path)
        print(f"Vault guardado en {vault_path} con servicios: {vault.list_services()}")

        loaded = PasswordVault.load_from_file(vault_path, master)
        assert loaded.list_services() == ["correo", "github"]
        assert loaded.get_entry("github").password == gen_pw
        assert loaded.get_entry("correo").username == "eco@ejemplo.org"

        # Verificar rechazo con contraseña incorrecta
        wrong_failed = False
        try:
            PasswordVault.load_from_file(vault_path, "ClaveIncorrecta")
        except VaultError:
            wrong_failed = True
        assert wrong_failed, "Debe fallar con contraseña maestra incorrecta"

        # Verificar detección de manipulación (tampering)
        with open(vault_path, "r", encoding="utf-8") as f:
            tampered = json.load(f)
        ct_bytes = bytearray(base64.b64decode(tampered["ciphertext"]))
        ct_bytes[0] ^= 0xFF
        tampered["ciphertext"] = base64.b64encode(bytes(ct_bytes)).decode("ascii")
        with open(vault_path, "w", encoding="utf-8") as f:
            json.dump(tampered, f)

        tamper_detected = False
        try:
            PasswordVault.load_from_file(vault_path, master)
        except VaultError:
            tamper_detected = True
        assert tamper_detected, "Debe detectar manipulación del ciphertext mediante HMAC"
        print("Pruebas de cifrado, descifrado, clave errónea y manipulación superadas.")
