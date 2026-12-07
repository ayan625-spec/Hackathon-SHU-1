import os

import uvicorn

from backend.access import production_mode


def serve(app):
    production = production_mode()
    uvicorn.run(
        app,
        host=os.getenv("FASTAPI_HOST", "0.0.0.0" if production else "127.0.0.1"),
        port=int((os.getenv("PORT") if production else None) or os.getenv("FASTAPI_PORT", 8000)),
        workers=1,
        proxy_headers=False,
        timeout_keep_alive=5,
        timeout_graceful_shutdown=20,
        limit_concurrency=80 if production else None,
        h11_max_incomplete_event_size=16384,
    )


def main():
    from backend.main import app

    serve(app)


if __name__ == "__main__":
    main()
