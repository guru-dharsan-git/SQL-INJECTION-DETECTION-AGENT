from fastapi import FastAPI

from sqli_guard import GuardConfig, SQLiMiddleware

app = FastAPI()
app.add_middleware(SQLiMiddleware, config=GuardConfig.from_env())


@app.get("/users")
async def users(search: str = "") -> dict[str, str]:
    # Keep parameterized queries in the real application; middleware is an
    # additional layer, not a replacement for safe database access.
    return {"search": search}

