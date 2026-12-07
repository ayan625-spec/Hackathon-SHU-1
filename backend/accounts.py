"""Same-origin visitor accounts backed by Appwrite Auth."""

import hashlib
import re
from dataclasses import dataclass
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field, SecretStr, field_validator

SESSION_COOKIE = "__Host-devflow_session"
SESSION_VALUE = re.compile(r"[A-Za-z0-9_=+./%\-]{32,2048}")
USERNAME = r"[a-z0-9][a-z0-9_-]{2,31}"
ACCOUNT_DOMAIN = "@accounts.devflow-sentinel.invalid"
ACCOUNT_PATH = "/api/auth/"
PUBLIC_ACCOUNT_ROUTES = {
    ("GET", ACCOUNT_PATH + "methods"),
    ("POST", ACCOUNT_PATH + "signup"),
    ("POST", ACCOUNT_PATH + "login"),
    ("POST", ACCOUNT_PATH + "logout"),
}


class Credentials(BaseModel):
    username: str = Field(pattern=f"^{USERNAME}$")
    password: SecretStr = Field(min_length=12, max_length=128)

    @field_validator("username", mode="before")
    @classmethod
    def normalize_username(cls, value):
        return value.strip().lower() if isinstance(value, str) else value


def provider_unavailable():
    return HTTPException(503, "Account service is temporarily unavailable. Try again shortly.")


@dataclass(frozen=True)
class AccountSessions:
    endpoint: str
    project: str
    origin: str

    def __post_init__(self):
        parsed = urlsplit(self.origin)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or self.origin != f"https://{parsed.netloc}" or "*" in self.origin):
            raise RuntimeError("DEVFLOW_ACCOUNT_ORIGIN requires the exact HTTPS console origin.")

    @property
    def provider_cookie(self):
        return f"a_session_{self.project}"

    async def request(self, method, path, *, session=None, data=None):
        headers = {"X-Appwrite-Project": self.project}
        if session:
            headers["Cookie"] = f"{self.provider_cookie}={session}"
        # Each call has its own cookie jar. Appwrite's client limits stay enabled.
        try:
            async with httpx.AsyncClient(base_url=self.endpoint, trust_env=False, timeout=8) as client:
                response = await client.request(method, path, headers=headers, json=data)
        except httpx.HTTPError:
            raise provider_unavailable() from None
        if response.status_code == 429:
            raise HTTPException(429, "Account request limit reached. Try again later.",
                                headers={"Retry-After": "60"})
        return response

    async def owner(self, session):
        if not SESSION_VALUE.fullmatch(session):
            return None
        response = await self.request("GET", "/account", session=session)
        if response.status_code in {401, 403}:
            return None
        if response.status_code != 200:
            raise provider_unavailable()
        try:
            account = response.json()
            user_id = account["$id"]
            email = account["email"]
            registration = account["registration"]
            if not all(isinstance(value, str) and value for value in (user_id, email, registration)):
                raise ValueError
        except (TypeError, ValueError, KeyError):
            raise provider_unavailable() from None
        if (not re.fullmatch(r"dv-[a-f0-9]{32}", user_id)
                or not re.fullmatch(USERNAME + re.escape(ACCOUNT_DOMAIN), email)):
            return None
        # Keep account IDs separate from bearer IDs and prevent reuse after account deletion.
        identity = hashlib.sha256(f"{self.project}:{user_id}:{registration}".encode()).hexdigest()
        return "account:" + identity

    async def sign_in(self, credentials, response, *, signup=False):
        email = credentials.username + ACCOUNT_DOMAIN
        data = {"email": email, "password": credentials.password.get_secret_value()}
        if signup:
            created = await self.request("POST", "/account", data={**data, "userId": "dv-" + uuid4().hex})
            if created.status_code == 409:
                raise HTTPException(409, "Choose another username or sign in to your existing account.")
            if created.status_code in {400, 422}:
                raise HTTPException(422, "Choose a valid username and a different password.")
            if created.status_code != 201:
                raise provider_unavailable()
        logged_in = await self.request("POST", "/account/sessions/email", data=data)
        if logged_in.status_code in {400, 401, 403, 404}:
            raise HTTPException(401, "The username or password is incorrect.")
        if logged_in.status_code != 201:
            raise provider_unavailable()
        session = logged_in.cookies.get(self.provider_cookie, "")
        if not SESSION_VALUE.fullmatch(session):
            raise provider_unavailable()
        response.set_cookie(SESSION_COOKIE, session, secure=True, httponly=True, samesite="lax")
        return {"signed_in": True}

    def routes(self):
        router = APIRouter(prefix=ACCOUNT_PATH.rstrip("/"))

        @router.get("/methods")
        async def methods():
            return {"accounts": True}

        @router.post("/signup", status_code=201)
        async def signup(credentials: Credentials, response: Response):
            return await self.sign_in(credentials, response, signup=True)

        @router.post("/login")
        async def login(credentials: Credentials, response: Response):
            return await self.sign_in(credentials, response)

        @router.post("/logout")
        async def logout(request: Request, response: Response):
            session = request.cookies.get(SESSION_COOKIE, "")
            if SESSION_VALUE.fullmatch(session):
                deleted = await self.request("DELETE", "/account/sessions/current", session=session)
                if deleted.status_code not in {204, 401, 403, 404}:
                    raise provider_unavailable()
            response.delete_cookie(SESSION_COOKIE, secure=True, httponly=True, samesite="lax")
            return {"signed_in": False}

        return router
