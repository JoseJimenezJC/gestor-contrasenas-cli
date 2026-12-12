# 01 - Gestor de Contraseñas Cifrado (Vault JSON)

- **Nivel:** Medio
- **Qué hace:** Implementa un almacén de contraseñas persistido en JSON con cifrado autenticado (*Encrypt-then-MAC*) usando únicamente la biblioteca estándar de Python. Permite guardar, consultar, eliminar y generar contraseñas, validando la integridad del archivo antes de descifrarlo.
- **Conceptos clave:**
  - Derivación de claves con `hashlib.pbkdf2_hmac` (PBKDF2-HMAC-SHA256).
  - Separación de clave de cifrado y clave de autenticación.
  - Cifrado de flujo tipo contador (CTR) con SHA-256 y nonce aleatorio.
  - Autenticación de mensajes con `hmac.new` y comparación segura en tiempo constante (`hmac.compare_digest`).
- **Cómo ejecutarlo:**
  ```bash
  python3 main.py
  ```
