import os, io, re
from datetime import datetime, timedelta
from typing import Optional
import bcrypt, pyotp, jwt, qrcode
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr
from supabase import create_client
from cryptography.fernet import Fernet
from dotenv import load_dotenv
from upstash_redis import Redis
import requests

load_dotenv()

# Variables de entorno
SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY")
UPSTASH_REDIS_REST_URL = os.getenv("UPSTASH_REDIS_REST_URL")
UPSTASH_REDIS_REST_TOKEN = os.getenv("UPSTASH_REDIS_REST_TOKEN")
RECAPTCHA_SECRET_KEY = os.getenv("RECAPTCHA_SECRET_KEY")
JWT_SECRET = os.getenv("JWT_SECRET")
JWT_ALG = os.getenv("JWT_ALG", "HS256")
ACCESS_TOKEN_EXPIRES_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRES_MINUTES", "60"))
FERNET_KEY = os.getenv("FERNET_KEY")
FRONTEND_ORIGIN = os.getenv("FRONTEND_ORIGIN", "http://127.0.0.1:5500")

if not all([SUPABASE_URL, SUPABASE_KEY, UPSTASH_REDIS_REST_URL, FERNET_KEY]):
    raise RuntimeError("Faltan variables .env")

supabase = create_client(SUPABASE_URL, SUPABASE_KEY)

rdb = Redis(
    url=UPSTASH_REDIS_REST_URL,
    token=UPSTASH_REDIS_REST_TOKEN
)

fernet = Fernet(FERNET_KEY.encode())

app = FastAPI(title="API de Autenticación con 2FA y reCAPTCHA",
              description="API para registro, login y verificación OTP con control de intentos y reCAPTCHA.",
              version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[FRONTEND_ORIGIN],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

# --------------------------------------
# Modelos Pydantic con ejemplos
# --------------------------------------
class RegisterIn(BaseModel):
    email: EmailStr
    password: str
    captcha: Optional[str] = None

    class Config:
        schema_extra = {
            "example": {
                "email": "usuario@correo.com",
                "password": "Password123",
                "captcha": "03AGdBq24..."
            }
        }

class OTPIn(BaseModel):
    email: EmailStr
    code1: str
    code2: str

    class Config:
        schema_extra = {
            "example": {
                "email": "usuario@correo.com",
                "code1": "123456",
                "code2": "654321"
            }
        }

class LoginIn(BaseModel):
    email: EmailStr
    password: str
    code: str
    device_credential_id: Optional[str] = None
    captcha_token: Optional[str] = None

    class Config:
        schema_extra = {
            "example": {
                "email": "usuario@correo.com",
                "password": "Password123",
                "code": "123456",
                "captcha_token": "03AGdBq24..."
            }
        }

# --------------------------------------
# Funciones auxiliares
# --------------------------------------
def rate_limit_hit(key: str, limit: int, ttl_s: int) -> bool:
    cnt = rdb.incr(key)
    if rdb.ttl(key) == -1:
        rdb.expire(key, ttl_s)
    return int(cnt) > limit

def create_access_token(sub: str) -> str:
    exp = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRES_MINUTES)
    return jwt.encode({"sub": sub, "exp": exp}, JWT_SECRET, algorithm=JWT_ALG)

def provisioning_uri(email: str, secret: str, issuer: str = "Authyapp") -> str:
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=email, issuer_name=issuer)

def qrcode_data_url(text: str) -> str:
    img = qrcode.make(text)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    import base64
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()

# --------------------------------------
# Endpoints
# --------------------------------------
@app.get("/health", summary="Estado de la API", response_description="Estado OK")
def health():
    return {"status": "ok"}

@app.post(
    "/register",
    summary="Registrar un nuevo usuario",
    description="Registra un usuario, valida contraseña, aplica reCAPTCHA si se exceden intentos y genera OTP.",
    response_description="Datos de usuario registrado y QR para 2FA",
    responses={
        200: {"description": "Usuario registrado exitosamente"},
        400: {"description": "Error de validación de contraseña o CAPTCHA"},
        429: {"description": "Demasiados intentos, requiere CAPTCHA"}
    }
)
def register(data: RegisterIn):
    register_key = f"register:{data.email}"
    attempts = int(rdb.get(register_key) or 0)

    # Validaciones de contraseña
    if len(data.password) < 8:
        raise HTTPException(422, "La contraseña debe tener al menos 8 caracteres")
    if not re.search(r"[A-Z]", data.password):
        raise HTTPException(422, "La contraseña debe incluir al menos una letra mayúscula")
    if not re.search(r"[a-z]", data.password):
        raise HTTPException(422, "La contraseña debe incluir al menos una letra minúscula")
    if not re.search(r"[0-9]", data.password):
        raise HTTPException(422, "La contraseña debe incluir al menos un número")

    # Captcha si excede intentos
    if attempts >= 3:
        if not data.captcha:
            raise HTTPException(429, "Demasiados intentos, resuelve el captcha")
        resp = requests.post(
            "https://www.google.com/recaptcha/api/siteverify",
            data={"secret": RECAPTCHA_SECRET_KEY, "response": data.captcha}
        ).json()
        if not resp.get("success"):
            raise HTTPException(429, "Captcha inválido")
        rdb.delete(register_key)
        attempts = 0

    rdb.incr(register_key)
    rdb.expire(register_key, 600)

    pw_hash = bcrypt.hashpw(data.password.encode(), bcrypt.gensalt()).decode()
    secret = pyotp.random_base32()
    enc_secret = fernet.encrypt(secret.encode()).decode()
    try:
        supabase.table("users").insert({
            "email": data.email,
            "password_hash": pw_hash,
            "otp_secret": enc_secret
        }).execute()
    except Exception as e:
        raise HTTPException(400, f"No se pudo registrar: {e}")

    uri = provisioning_uri(data.email, secret)
    qr = qrcode_data_url(uri)
    return {"message": "Usuario registrado", "otp_uri": uri, "qr_data_url": qr}

@app.post(
    "/activate_otp",
    summary="Activar OTP (2FA)",
    description="Valida dos códigos OTP consecutivos para activar la autenticación de dos factores.",
    response_description="Confirmación de activación",
    responses={
        200: {"description": "2FA activado correctamente"},
        401: {"description": "Códigos inválidos"},
        404: {"description": "Usuario no encontrado"}
    }
)
def activate_otp(data: OTPIn):
    user = supabase.table("users").select("*").eq("email", data.email).limit(1).execute().data
    if not user: 
        raise HTTPException(404, "Usuario no encontrado")
    user = user[0]
    enc_secret = user["otp_secret"]
    secret = fernet.decrypt(enc_secret.encode()).decode()
    totp = pyotp.TOTP(secret)
    if not (totp.verify(data.code1, valid_window=1) and totp.verify(data.code2, valid_window=1)):
        raise HTTPException(401, "Códigos inválidos")
    supabase.table("users").update({"is_active": True}).eq("email", data.email).execute()
    return {"message": "2FA activado"}

@app.post(
    "/login",
    summary="Iniciar sesión",
    description="Valida credenciales, aplica reCAPTCHA si se exceden intentos y genera token JWT.",
    response_description="Token de acceso JWT y mensaje de éxito",
    responses={
        200: {"description": "Login correcto"},
        401: {"description": "Password u OTP incorrecto"},
        403: {"description": "Usuario no tiene 2FA activado"},
        404: {"description": "Usuario no encontrado"},
        429: {"description": "Demasiados intentos, requiere CAPTCHA"}
    }
)
def login(data: LoginIn):
    login_key = f"login_pw:{data.email}"
    attempts = int(rdb.get(login_key) or 0)

    # Si excede intentos, se requiere captcha
    if attempts >= 3:
        if not data.captcha_token:
            raise HTTPException(429, "Demasiados intentos, resuelve el captcha")

        # Verificar captcha con Google
        resp = requests.post(
            "https://www.google.com/recaptcha/api/siteverify",
            data={"secret": RECAPTCHA_SECRET_KEY, "response": data.captcha_token}
        ).json()
        if not resp.get("success"):
            raise HTTPException(429, "Captcha inválido")
        
        # Captcha válido → resetear contador
        rdb.delete(login_key)
        attempts = 0

    # Incrementar contador solo después de validar captcha o si no se llegó al límite
    rdb.incr(login_key)
    rdb.expire(login_key, 300)

    # Buscar usuario
    user = supabase.table("users").select("*").eq("email", data.email).limit(1).execute().data
    if not user:
        raise HTTPException(404, "Usuario no encontrado")
    user = user[0]

    # Verificar password
    if not bcrypt.checkpw(data.password.encode(), user["password_hash"].encode()):
        raise HTTPException(401, "Password incorrecta")
    if not user["is_active"]:
        raise HTTPException(403, "Usuario no tiene 2FA activado")

    # Verificar OTP
    secret = fernet.decrypt(user["otp_secret"].encode()).decode()
    totp = pyotp.TOTP(secret)
    if not totp.verify(data.code, valid_window=1):
        raise HTTPException(401, "OTP inválido")

    token = create_access_token(user["email"])
    return {"message": "Login correcto", "access_token": token, "token_type": "bearer"}
@app.get(
    "/check_code",
    summary="Verificar código OTP",
    description="Valida si un código OTP es válido para un token de usuario.",
    response_description="Indicador de validez del código",
    responses={
        200: {"description": "Código válido o no"},
        401: {"description": "Token inválido"}
    }
)
def check_code(code: str, token: str):
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
    except:
        raise HTTPException(401, "Token inválido")
    user_email = payload["sub"]
    user = supabase.table("users").select("*").eq("email", user_email).limit(1).execute().data[0]
    secret = fernet.decrypt(user["otp_secret"].encode()).decode()
    totp = pyotp.TOTP(secret)
    return {"valid": totp.verify(code, valid_window=1)}
