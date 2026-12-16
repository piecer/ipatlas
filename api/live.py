"""IPAtlas v2. Synthetic identities are for private, seeded databases only."""
import argparse
import asyncio
import json
import logging
import os
import re
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from psycopg import Error as DatabaseError
from psycopg_pool import ConnectionPool, PoolTimeout, TooManyRequests
from starlette.exceptions import HTTPException

import workflow
from auth import authenticate

from . import inventory
from .inputs import Cursors, Problem

PORTAL = Path(__file__).resolve().parents[1] / 'portal'
LOG = logging.getLogger('uvicorn.error')
UUID_PATTERN = re.compile('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', re.IGNORECASE | re.ASCII)


def now():
    return inventory.utc(datetime.now(UTC))


def fault(request, status, code):
    return JSONResponse({'as_of': now(), 'code': code, 'request_id': request.state.request_id}, status)


def unique(pairs):
    data = dict(pairs)
    if len(pairs) != len(data):
        raise Problem()
    return data


async def receive_post(request):
    # Consume short POST bodies even on early authorization/header failures.
    # Closing with unread bytes can reset a Connection: close client mid-error.
    buf = bytearray()
    try:
        async with asyncio.timeout(5):
            async for chunk in request.stream():
                if len(chunk) + len(buf) > 16384:
                    raise Problem()
                buf.extend(chunk)
    except TimeoutError as exc:
        raise Problem() from exc
    return buf


def body(request):
    if request.headers.get('content-type', '').partition(';')[0].lower() != 'application/json':
        raise Problem()
    try:
        data = json.loads(request.state.raw.decode(), object_pairs_hook=unique)
        if not isinstance(data, dict) or any(type(v) not in (str, int) for v in data.values()):
            raise Problem()
        for value in (*data.keys(), *data.values()):
            if isinstance(value, str) and ('\x00' in value or len(value.encode()) > 4096):
                raise Problem()
        return data
    except (ValueError, RecursionError) as exc:
        raise Problem() from exc


def create_app(*, writes=False):
    if os.environ.get('IPAM_DISPOSABLE') != 'yes':
        raise RuntimeError('Only isolated IPAtlas demo databases are supported')
    pool = ConnectionPool(open=False, min_size=1, max_size=16, max_waiting=48, timeout=4,
                          kwargs={'connect_timeout': 3, 'options': '-c timezone=UTC -c statement_timeout=5000 '
                                  '-c lock_timeout=3000 -c idle_in_transaction_session_timeout=10000'})
    cursors = Cursors()

    @asynccontextmanager
    async def lifespan(app):
        try:
            pool.open(wait=True, timeout=10)
            with pool.connection() as db:
                if db.execute('SELECT synthetic FROM ipam_demo.v2_marker').fetchall() != [(True,)]:
                    raise RuntimeError('Missing IPAtlas v2 demo marker')
                app.state.integrated, = db.execute("SELECT to_regclass('ipam_demo.mixed') IS NOT NULL").fetchone()
            yield
        finally:
            pool.close()

    app = FastAPI(openapi_url=None, lifespan=lifespan, redirect_slashes=False)

    @app.exception_handler(HTTPException)
    async def missing(request, exc):
        return fault(request, 404, 'NOT_FOUND')

    @app.exception_handler(RequestValidationError)
    async def invalid(request, exc):
        return fault(request, 422, 'INVALID_INPUT')

    @app.middleware('http')
    async def boundary(request, call_next):
        request.state.request_id = str(uuid4())
        try:
            if request.method == 'POST':
                request.state.raw = await receive_post(request)
            host = request.headers.get('host', '')
            origin = request.headers.get('origin')
            if (not re.fullmatch(r'(?:127\.0\.0\.1|localhost)(?::[0-9]{1,5})?', host)
                    or (origin is not None and origin != 'http://' + host)):
                raise Problem(403, 'FORBIDDEN')
            if len(request.scope['query_string']) > 2048:
                raise Problem()
            if request.url.path.startswith('/api/'):
                tokens = request.headers.getlist('authorization')
                actor = authenticate(tokens[0] if len(tokens) == 1 else None, integrated=app.state.integrated)
                if actor is None:
                    raise Problem(401, 'UNAUTHENTICATED')
                request.state.actor = actor
                request.state.params = unique(request.query_params.multi_items())
            response = await call_next(request)
        except (Problem, workflow.ChangeError) as exc:
            response = fault(request, exc.status, exc.code)
        except (TooManyRequests, PoolTimeout):
            response = fault(request, 429, 'BUSY')
        except DatabaseError as exc:
            LOG.warning('request_id=%s sqlstate=%s', request.state.request_id, exc.sqlstate)
            response = fault(request, 503, 'DATABASE_UNAVAILABLE')
        except Exception as exc:  # noqa: BLE001 - redact failures at the outermost HTTP boundary
            LOG.error('request_id=%s failure=%s', request.state.request_id, type(exc).__name__)
            response = fault(request, 503, 'UNAVAILABLE')
        response.headers.update({'X-Request-Id': request.state.request_id, 'Cache-Control': 'no-store',
                                 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
                                 'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                                            "frame-ancestors 'none'; base-uri 'none'; object-src 'none'"})
        if response.status_code == 401:
            response.headers['WWW-Authenticate'] = 'Bearer'
        return response

    @app.get('/')
    async def portal():
        return FileResponse(PORTAL / 'live.html')

    @app.get('/{asset}')
    async def asset(asset: str):
        if asset not in ('live.js', 'live.css'):
            raise Problem(404, 'NOT_FOUND')
        return FileResponse(PORTAL / asset)

    @app.get('/api/v2/session')
    async def session(request: Request):
        if request.state.params:
            raise Problem()
        actor = request.state.actor
        info = {'as_of': now(), 'subject': actor.subject, 'actions': sorted(actor.actions),
                'vrfs': sorted(actor.vrfs), 'write_enabled': writes}
        if app.state.integrated and 'edge' in actor.vrfs:
            info['integrated'] = True
        return info

    def read(request, action, operation, *args):
        actor = request.state.actor
        if action not in actor.actions:
            raise Problem(403, 'FORBIDDEN')
        with pool.connection() as db:
            db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
            return JSONResponse(operation(db, actor, request.state.params, *args))

    @app.get('/api/v2/addresses')
    def addresses(request: Request):
        return read(request, 'read', inventory.addresses, cursors)

    @app.get('/api/v2/history')
    def history(request: Request):
        return read(request, 'history', inventory.history)

    @app.get('/api/v2/rollups')
    def rollups(request: Request):
        return read(request, 'read', inventory.rollups)

    def change(request, operation, *args):
        if request.state.params:
            raise Problem()
        with pool.connection() as db:
            result = operation(db, request.state.actor, *args)
            return JSONResponse(result, 202 if operation is workflow.submit else 200)

    def admit(request, action, *, mutate=False):
        if action not in request.state.actor.actions or (mutate and not writes):
            raise Problem(403, 'FORBIDDEN')

    @app.post('/api/v2/changes/preview')
    def preview(request: Request):
        admit(request, 'request')
        return change(request, workflow.preview, body(request))

    @app.post('/api/v2/changes')
    def submit(request: Request):
        admit(request, 'request', mutate=True)
        keys = request.headers.getlist('idempotency-key')
        if len(keys) != 1 or not UUID_PATTERN.fullmatch(keys[0]):
            raise Problem()
        return change(request, workflow.submit, body(request), keys[0])

    @app.get('/api/v2/changes/{change_id}')
    def review(request: Request, change_id: str):
        if not UUID_PATTERN.fullmatch(change_id):
            raise Problem()
        return change(request, workflow.get_change, change_id)

    @app.post('/api/v2/changes/{change_id}/approve')
    def approve(request: Request, change_id: str):
        admit(request, 'approve', mutate=True)
        data = body(request)
        if (not UUID_PATTERN.fullmatch(change_id) or data.keys() != {'diff_hash'}
                or not isinstance(data['diff_hash'], str)):
            raise Problem()
        return change(request, workflow.approve, change_id, data['diff_hash'])

    return app


def main():
    import uvicorn
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=18766)
    parser.add_argument('--enable-writes', action='store_true')
    args = parser.parse_args()
    uvicorn.run(create_app(writes=args.enable_writes), host='127.0.0.1', port=args.port,
                access_log=False, proxy_headers=False, ws='none')


if __name__ == '__main__':
    main()
