from fastapi import FastAPI, APIRouter, HTTPException, Depends, Request
from pydantic import BaseModel
import hashlib
import uuid

# ============================================================
#   API DE AUTENTICACIÓN - TODO EN UN SOLO ARCHIVO
#   Arquitectura basada en tu diagrama C4
# ============================================================


app = FastAPI(title="API de Autenticación (Simple, Un Solo Archivo)")


# ============================================================
# MODELOS
# ============================================================

class LoginRequest(BaseModel):
    username: str
    password: str


# ============================================================
# SERVICIOS AUXILIARES
# ============================================================

class PasswordHasher:
    def hash(self, text: str):
        return hashlib.sha256(text.encode()).hexdigest()

    def verify(self, plain: str, hashed: str):
        return self.hash(plain) == hashed


# ============================================================
# REPOSITORIOS
# ============================================================

class UserRepository:
    def __init__(self):
        hasher = PasswordHasher()
        self.users = {
            1: {"id": 1, "username": "admin", "password_hash": hasher.hash("1234")},
            2: {"id": 2, "username": "danny", "password_hash": hasher.hash("password")}
        }

    def get_user_by_username(self, username: str):
        for u in self.users.values():
            if u["username"] == username:
                return u
        return None

    def get_user_by_id(self, user_id: int):
        return self.users.get(user_id)


class SessionRepository:
    def __init__(self):
        self.sessions = {}  # simulamos Redis

    def save_session(self, session_id: str, user_id: int):
        self.sessions[session_id] = user_id

    def get_user_id(self, session_id: str):
        return self.sessions.get(session_id)

    def delete_session(self, session_id: str):
        if session_id in self.sessions:
            del self.sessions[session_id]


# ============================================================
# SERVICIOS DE DOMINIO
# ============================================================

class SessionService:
    def __init__(self, repo: SessionRepository):
        self.repo = repo

    def create_session(self, user_id: int) -> str:
        session_id = str(uuid.uuid4())
        self.repo.save_session(session_id, user_id)
        return session_id

    def validate_session(self, session_id: str):
        return self.repo.get_user_id(session_id)

    def delete_session(self, session_id: str):
        self.repo.delete_session(session_id)


class AuthService:
    def __init__(self):
        self.user_repo = UserRepository()
        self.session_repo = SessionRepository()
        self.hasher = PasswordHasher()
        self.session_service = SessionService(self.session_repo)

    def login(self, username: str, password: str):
        user = self.user_repo.get_user_by_username(username)
        if not user:
            return None

        if not self.hasher.verify(password, user["password_hash"]):
            return None

        return self.session_service.create_session(user["id"])

    def logout(self, session_id: str):
        self.session_service.delete_session(session_id)

    def require_user(self, session_id: str):
        user_id = self.session_service.validate_session(session_id)
        if not user_id:
            raise HTTPException(status_code=401, detail="Sesión inválida")
        return self.user_repo.get_user_by_id(user_id)


auth_service = AuthService()


# ============================================================
# CONTROLADOR (AuthController)
# ============================================================

router = APIRouter(prefix="/auth", tags=["Autenticación"])


@router.post("/login")
def login(data: LoginRequest):
    session_id = auth_service.login(data.username, data.password)
    if not session_id:
        raise HTTPException(status_code=401, detail="Credenciales incorrectas")

    return {"session_id": session_id}


@router.get("/logout")
def logout(session_id: str):
    auth_service.logout(session_id)
    return {"message": "Sesión cerrada"}


@router.get("/me")
def me(user=Depends(auth_service.require_user)):
    return {"user": user}


app.include_router(router)


# ============================================================
# MIDDLEWARE DE SEGURIDAD (simplificado)
# ============================================================

@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # (En esta versión simple no bloqueamos rutas)
    return await call_next(request)


# ============================================================
# ENDPOINT PRINCIPAL
# ============================================================

@app.get("/")
def root():
    return {"message": "API de Autenticación funcionando 🇪🇨"}


# ============================================================
# FIN DEL ARCHIVO
# ============================================================
