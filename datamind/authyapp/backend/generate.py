import secrets

jwt_secret = secrets.token_hex(32)  # 64 caracteres hexadecimales
print(jwt_secret)