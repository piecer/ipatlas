"""IPAtlas v2. Launch dedicated HTTPS account services through ops.accounts."""
import argparse
import asyncio
import json
import logging
import os
import re
from contextlib import asynccontextmanager, contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event, Thread
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from psycopg import Error as DatabaseError
from psycopg.errors import SerializationFailure
from psycopg_pool import ConnectionPool, PoolTimeout, TooManyRequests
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException

import workflow
from auth import demo_subject
from auth.defaults import USERS
from auth.policy import resolve
from auth.single_operator import fresh_login, inventory_actor

from . import (
    access,
    audits,
    dashboard,
    exports,
    followup,
    inbox,
    inventory,
    pools,
    probe_settings,
    probes,
    signin,
)
from . import pilot as pilot_api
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


def body(request, *, policy=False):
    if request.headers.get('content-type', '').partition(';')[0].lower() != 'application/json':
        raise Problem()
    try:
        data = json.loads(request.state.raw.decode(), object_pairs_hook=unique)
        if not isinstance(data, dict):
            raise Problem()
        if policy:  # The operation-specific schema also accepts booleans, nulls and lists.
            return data
        if any(type(v) not in (str, int) for v in data.values()):
            raise Problem()
        for value in (*data.keys(), *data.values()):
            if isinstance(value, str) and ('\x00' in value or len(value.encode()) > 4096):
                raise Problem()
        return data
    except (ValueError, RecursionError) as exc:
        raise Problem() from exc


def request_key(request):
    keys = request.headers.getlist('idempotency-key')
    if len(keys) != 1 or not UUID_PATTERN.fullmatch(keys[0]):
        raise Problem()
    return keys[0]


def export_worker(pool, stop, wake, operator_local=None):
    # The database is the queue. A missed notification or a restart cannot
    # strand a committed job. Hold no connection while idle or backing off.
    while not stop.is_set():
        wake.clear()
        try:
            with pool.connection() as db:
                processed = exports.run_one(db, operator_local=operator_local)
        except Exception as exc:
            LOG.warning('export worker retry: %s', type(exc).__name__)
            stop.wait(1)
        else:
            if not processed:
                wake.wait(1)


def create_app(*, writes=False, pilot=None, shared_cursors=None, accounts=None, practice=False, quick_apply=False,
               single_operator=False, probe_dir=None):
    if type(single_operator) is not bool or (single_operator and (accounts is None or writes is not True)):
        raise ValueError('Single operator requires explicit writable account login')
    if type(quick_apply) is not bool or (quick_apply and (practice is not True or writes is not True)):
        raise ValueError('Quick apply requires explicit writable practice')
    if practice and (not writes or accounts is not None or pilot is not None or shared_cursors is not None):
        raise ValueError('Practice requires the writable, single-process synthetic demo')
    if accounts is not None and (not isinstance(accounts, signin.Origin) or pilot is not None or shared_cursors is not None):
        raise ValueError('Account authentication cannot mix with pilot or demo readers')
    monitoring = None
    if probe_dir is not None:
        if accounts is None:
            raise ValueError('Probe monitoring requires account login')
        monitoring = probes.load_policy(probe_dir, local=accounts.local)
    managed = monitoring if isinstance(monitoring, probes.Managed) else None
    if accounts is None and os.environ.get('IPAM_DISPOSABLE') != 'yes':
        raise RuntimeError('Only isolated IPAtlas demo databases are supported')
    if pilot is not None and (writes or pilot not in ('soc', 'security')):
        raise ValueError('The core pilot only supports read-only synthetic analysts')
    # Keep JIT out of interactive reads. A parameterized /32 can be estimated
    # at thousands of rows, making compilation dwarf the actual index lookup.
    pool = ConnectionPool(open=False, min_size=1, max_size=8 if shared_cursors is not None else 16,
                          max_waiting=48, timeout=4,
                          kwargs={'connect_timeout': 3, 'options': '-c jit=off -c timezone=UTC -c statement_timeout=5000 '
                                  '-c lock_timeout=3000 -c idle_in_transaction_session_timeout=10000'})
    cursors = Cursors() if shared_cursors is None else shared_cursors

    @asynccontextmanager
    async def lifespan(app):
        app.state.broker = None
        stop, wake = Event(), Event()
        worker = None
        try:
            pool.open(wait=True, timeout=10)
            with pool.connection() as db:
                if accounts:
                    from ops.accounts import ready
                    ready(db, local=accounts.local)
                    if single_operator:
                        app.state.operator_start, = db.execute('SELECT clock_timestamp()').fetchone()
                elif db.execute("SELECT to_regclass('ipam.login_profile') IS NOT NULL").fetchone() != (False,):
                    raise RuntimeError('Account database cannot use demo identities')
                elif db.execute('SELECT synthetic FROM ipam_demo.v2_marker').fetchall() != [(True,)]:
                    raise RuntimeError('Missing IPAtlas v2 demo marker')
                app.state.integrated, = db.execute("SELECT to_regclass('ipam_demo.mixed') IS NOT NULL").fetchone()
                restricted, = db.execute("SELECT to_regclass('ipam_demo.read_pilot') IS NOT NULL").fetchone()
                (app.state.cutover,), = db.execute("SELECT to_regclass('ipam_demo.cutover') IS NOT NULL").fetchall()
                if practice and (not app.state.integrated or app.state.cutover or restricted):
                    raise RuntimeError('Practice requires the integrated synthetic demo')
                app.state.followup = None
                if app.state.cutover:
                    app.state.followup = 'rehearsal'
                elif app.state.integrated and not pilot and not accounts and db.execute("""SELECT
                        to_regclass('ipam_demo.followup_case') IS NOT NULL AND
                        to_regclass('ipam_demo.followup_feed') IS NOT NULL""").fetchone() == (True,):
                    app.state.followup = 'synthetic-history'
                if app.state.cutover and (pilot or shared_cursors is not None):
                    raise RuntimeError('The isolated handover requires its own application')
                if restricted and not pilot:
                    raise RuntimeError('The pilot database requires pilot mode')
                if pilot:
                    from auth.pilot import Broker
                    app.state.broker = Broker(pilot)
            if writes and not app.state.cutover:
                app.state.export_wake = wake
                operator_local = accounts.local if accounts and single_operator else None
                worker = Thread(target=export_worker, args=(pool, stop, wake, operator_local), name='ipatlas-exports')
                worker.start()
            yield
        finally:
            if worker is not None and worker.ident is not None:
                stop.set()
                wake.set()
                await asyncio.to_thread(worker.join)
            if app.state.broker is not None:
                app.state.broker.close()
            pool.close()

    app = FastAPI(openapi_url=None, lifespan=lifespan, redirect_slashes=False)
    if accounts:
        signin.routes(app, pool, accounts, writes, body)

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
            if accounts:
                await accounts.admit(request, pool)
            elif (len(request.headers.getlist('host')) != 1 or len(request.headers.getlist('origin')) > 1
                    or not re.fullmatch(r'(?:127\.0\.0\.1|localhost)(?::[0-9]{1,5})?', host)
                    or (origin is not None and origin != 'http://' + host)):
                raise Problem(403, 'FORBIDDEN')
            if len(request.scope['query_string']) > 2048:
                raise Problem()
            if request.url.path.startswith('/api/'):
                request.state.params = unique(request.query_params.multi_items())
                if accounts:
                    if request.url.path.startswith(pilot_api.PREFIX):
                        raise Problem(404, 'NOT_FOUND')
                elif pilot:
                    request.state.subject = pilot_api.identify(request, app.state.broker)
                elif request.url.path.startswith(pilot_api.PREFIX):
                    raise Problem(404, 'NOT_FOUND')
                else:
                    tokens = request.headers.getlist('authorization')
                    request.state.subject = demo_subject(tokens[0] if len(tokens) == 1 else None)
                    if request.state.subject is None:
                        raise Problem(401, 'UNAUTHENTICATED')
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
        if accounts:
            response.headers['Content-Security-Policy'] += "; form-action 'self'"
            response.headers['Cross-Origin-Resource-Policy'] = 'same-origin'
            if not accounts.local:
                response.headers['Strict-Transport-Security'] = 'max-age=31536000'
            if response.status_code == 403 and hasattr(request.state, 'subject'):
                try:
                    await run_in_threadpool(signin.denied, pool, request)
                except (DatabaseError, PoolTimeout, TooManyRequests, RuntimeError):
                    LOG.error('request_id=%s denial audit unavailable', request.state.request_id)
        elif response.status_code == 401:
            response.headers['WWW-Authenticate'] = 'Bearer'
        if hasattr(request.state, 'revision'):
            response.headers['X-Access-Revision'] = str(request.state.revision)
        return response

    def demo_roles():
        # Only the fixed picker IDs, never directory names or custom users.
        with pool.connection() as db:
            (small_site,), = db.execute("SELECT to_regclass('ipam_demo.small_site') IS NOT NULL").fetchall()
            choices = (['maker', 'checker', 'access', *(f'reader{i}' for i in range(1, 8))]
                       if small_site else [subject for subject, _, _ in USERS])
            rows = db.execute('''SELECT subject FROM ipam.access_user
                                 WHERE enabled AND deleted_at IS NULL AND subject=ANY(%s)''', (choices,))
            enabled = {row[0] for row in rows}
            return ' '.join(subject for subject in choices if subject in enabled), small_site

    @app.get('/')
    async def portal(request: Request):
        if accounts:
            if not hasattr(request.state, 'subject') or request.state.limited:
                return FileResponse(PORTAL / 'login.html')
            return HTMLResponse(signin.portal(PORTAL, accounts.local))
        if pilot or app.state.cutover:
            mode = 'data-pilot="core"' if pilot else 'data-rehearsal="lab"'
        elif writes:
            roles, small_site = await run_in_threadpool(demo_roles)
            mode = f'data-demo-roles="{roles}"'
            if small_site:
                mode += ' data-small-site="true"'
            if practice:
                mode += ' data-practice="true"'
                if quick_apply:
                    mode += ' data-quick-apply="true"'
        else:
            return FileResponse(PORTAL / 'live.html')
        html = (PORTAL / 'live.html').read_text(encoding='utf-8')
        return HTMLResponse(html.replace('<body>', f'<body {mode}>', 1))

    @app.get('/{asset}')
    async def asset(asset: str):
        assets = ('live.js', 'live.css', 'inbox.js', 'change_receipt.js', 'access.js', 'access.css', 'access_history.js',
                  'operations.js', 'operations.css',
                  'planning.js', 'planning.css', 'metrics.js', 'inspection.js', 'followup.js', 'followup.css',
                  'dashboard.js', 'dashboard.css', 'pools.js', 'pools.css', 'pool_tree.js', 'pool_tree.css')
        if monitoring:
            assets += ('probes.js', 'probes.css')
        if accounts:
            assets += ('login.js', 'login.css', 'account.js', 'account.css', 'identity.js',
                       'probe_settings.js', 'probe_settings.css')
        if asset not in assets and not (pilot and asset == 'pilot.js'):
            raise Problem(404, 'NOT_FOUND')
        return FileResponse(PORTAL / asset)

    @contextmanager
    def authorized(request, action=None, *, mutate=False, query=False, snapshot=False):
        with pool.connection() as db:
            if query or snapshot:
                # Row-share policy lock and inventory read live in this same snapshot.
                db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
            if snapshot:
                # Pin the clock on the first SELECT of each attempt: BEGIN can
                # precede a visible approval, while catalog() can follow a hidden one.
                (request.state.directory_as_of,), = db.execute('SELECT clock_timestamp()').fetchall()
            edit = mutate and action == 'manage_access'
            if accounts:
                from auth.accounts import locked
                actor, login = locked(db, request.state.token, request.state.subject, edit=edit)
                if (single_operator and action != 'manage_access' and actor.subject == 'access'
                        and fresh_login(db, login, app.state.operator_start)):
                    request.state.operator = actor
                    actor = inventory_actor(db, actor, local=accounts.local)
            else:
                actor = resolve(db, request.state.subject, edit=edit)
            if pilot:
                from auth.pilot import restrict
                broker = app.state.broker
                token = request.headers['authorization']
                if actor is None:
                    broker.revoke(token)
                elif broker.subject(token) != actor.subject:
                    raise Problem(401, 'UNAUTHENTICATED')
                else:
                    actor = restrict(actor)
            if actor is None:
                raise Problem(401, 'UNAUTHENTICATED')
            request.state.revision = actor.revision
            if (action and action not in actor.actions) or (mutate and not writes):
                raise Problem(403, 'FORBIDDEN')
            request.state.write_enabled = writes
            if app.state.cutover and not query:
                # The fence is held through commit, including idempotent retries.
                active = db.execute('SELECT phase FROM ipam_demo.cutover FOR SHARE').fetchall() == [('ATLAS',)]
                request.state.write_enabled = writes and active and bool(actor.actions & {'request', 'approve'})
                if (mutate or action == 'request') and (not active or action not in ('request', 'approve')):
                    raise Problem(403, 'FORBIDDEN')
            if mutate and action != 'manage_access':
                expected = request.headers.getlist('x-access-revision')
                if expected and expected != [str(actor.revision)]:
                    raise Problem(409, 'POLICY_STALE')
            if not query and request.state.params:
                raise Problem()
            yield db, actor
            if pilot and broker.subject(token) != actor.subject:
                raise Problem(401, 'UNAUTHENTICATED')

    @app.get('/api/v2/session')
    def session(request: Request):
        with authorized(request) as (_, actor):
            info = access.session(actor, request.state.write_enabled, app.state.integrated, now())
            admin = getattr(request.state, 'operator', None)
            if admin:
                info['single_operator'] = True
                info['actions'] = sorted(actor.actions | admin.actions)
                info['groups'] = [{'id': g.id, 'name': g.name} for g in admin.groups]
            if app.state.followup and followup.eligible(actor):
                info['followup'] = True
            if monitoring and 'read' in actor.actions:
                info['probes'] = True
            if accounts:
                owned = [v for v in actor.vrfs if admin or probe_settings.permitted(actor, v)]
                if owned:
                    info['probe_vrfs'] = owned
            if not pilot and not app.state.cutover:
                permitted = [v for v in actor.vrfs if pools.eligible(actor, v)]
                if permitted:
                    info['pool_vrfs'] = permitted
            return JSONResponse(info)

    def directory_response(db, data):
        if accounts:
            data['logins'] = access.login_status(db, data)
            data['pool_versions'] = access.pool_versions(db, data)
            saved = data.get('registered_pool')
            if saved and data['pool_versions'].get(saved['vrf']) != saved['policy_version']:
                raise Problem(503, 'WRITE_FAILED')
        return JSONResponse(data)

    def retry_read(load):
        # A writer can commit while the REPEATABLE READ snapshot waits for
        # access_state. Retry the entire read once, including identity lookup.
        try:
            return load()
        except SerializationFailure:
            return load()

    @app.get('/api/v2/access')
    def directory(request: Request):
        def load():
            # Ordinary approvals can advance pool versions under the shared access lock.
            with authorized(request, 'manage_access', snapshot=accounts is not None) as (db, _):
                at = request.state.directory_as_of if accounts is not None else None
                return directory_response(db, access.catalog(db, request.state.write_enabled, as_of=at))
        return retry_read(load) if accounts else load()

    @app.post('/api/v2/access')
    def edit_directory(request: Request):
        with authorized(request, 'manage_access', mutate=True) as (db, actor):
            payload = body(request, policy=True)
            # Practice uses the four seeded VRFs with live synthetic feeds.
            setup = accounts is not None or (practice and payload.get('op') in (
                'create_department', 'update_department', 'delete_department'))
            data = access.update(db, actor, payload, request.state.request_id, setup=setup)
            if accounts:
                from auth.accounts import invalidate
                invalidate(db, payload, request.state.request_id, actor)
            request.state.revision = data['revision']
            return directory_response(db, data)

    def read(request, action, operation, *args):
        def load():
            with authorized(request, action, query=True) as (db, actor):
                return JSONResponse(operation(db, actor, request.state.params, *args))
        return retry_read(load)

    @app.get('/api/v2/access/history')
    def access_history(request: Request):
        return read(request, 'manage_access', access.history)

    @app.get('/api/v2/addresses')
    def addresses(request: Request):
        return read(request, 'read', inventory.addresses, cursors)

    @app.get('/api/v2/history')
    def history(request: Request):
        return read(request, 'history', inventory.history)

    @app.get('/api/v2/rollups')
    def rollups(request: Request):
        return read(request, 'read', inventory.rollups)

    @app.get('/api/v2/pools')
    def pool_report(request: Request):
        if pilot or app.state.cutover:
            raise Problem(404, 'NOT_FOUND')
        return read(request, 'read', pools.report)

    @app.get('/api/v2/dashboard')
    def allocation_dashboard(request: Request):
        return read(request, 'read', dashboard.report)

    @app.get('/api/v2/probes')
    def probe_report(request: Request):
        if monitoring is None:
            raise Problem(404, 'NOT_FOUND')
        # A concurrent replacement must not be joined to an older owner snapshot,
        # even if collection started before this GET. Reuse the same bytes on retry.
        raw = probes.capture(monitoring, request.state.params.get('vrf')) if managed else probes.capture(monitoring)
        return read(request, 'read', probes.report, monitoring, raw)

    @app.get('/api/v2/probe-settings')
    def get_probe_settings(request: Request):
        if not accounts:
            raise Problem(404, 'NOT_FOUND')
        params = request.state.params
        raw = probes.capture(managed, params.get('vrf')) if managed else None

        def load():
            with authorized(request, 'read', query=True) as (db, actor):
                return JSONResponse(probe_settings.catalog(
                    db, actor, params, managed, raw, local=accounts.local, writes=writes,
                    solo=hasattr(request.state, 'operator')))
        return retry_read(load)

    @app.post('/api/v2/probe-settings')
    def edit_probe_settings(request: Request):
        if not accounts:
            raise Problem(404, 'NOT_FOUND')
        with authorized(request, 'read', mutate=True) as (db, actor):
            if not request.headers.getlist('x-access-revision'):
                raise Problem(409, 'POLICY_STALE')
            data = body(request, policy=True)
            vrf = data.get('vrf')
            solo = hasattr(request.state, 'operator')
            raw = probes.capture(managed, vrf) if managed else None
            if managed and raw == b'':
                # A broken result file must not block edits; a changed authorization policy must.
                try:
                    current = probes.load_policy(managed.folder, local=managed.local)
                except (ValueError, OSError) as exc:
                    raise Problem(503, 'UNAVAILABLE') from exc
                if current.digest != managed.digest:
                    raise Problem(503, 'UNAVAILABLE')
            probe_settings.update(db, actor, data, request.state.request_id, managed, solo=solo)
            return JSONResponse(probe_settings.catalog(
                db, actor, {'vrf': vrf}, managed, raw, local=accounts.local, writes=writes, solo=solo))

    @app.get('/api/v2/dashboard/verification')
    def verify_dashboard(request: Request):
        if pilot or app.state.cutover:
            raise Problem(404, 'NOT_FOUND')
        return read(request, 'history', dashboard.verification)

    @app.get('/api/v2/dashboard/ledger-pair')
    def dashboard_ledger_pair(request: Request):
        if pilot or app.state.cutover:
            raise Problem(404, 'NOT_FOUND')
        return read(request, 'history', dashboard.ledger_pair)

    @app.get('/api/v2/followup')
    def followup_report(request: Request):
        return read(request, 'history', followup.report, app.state.followup)

    @app.get('/api/v2/audit')
    def address_audit(request: Request):
        return read(request, 'audit', audits.address)

    @app.get('/api/v2/export-audit')
    def export_audit(request: Request):
        return read(request, 'audit', audits.exports)

    def remaining_ms(db, expires_at, limit_ms):
        # Receipt timestamps are stable on retry, not a fresh reading of the DB clock.
        (checked_at,) = db.execute('SELECT clock_timestamp()').fetchone()
        remaining = (datetime.fromisoformat(expires_at) - checked_at) // timedelta(milliseconds=1)
        return str(max(0, min(remaining, limit_ms)))

    def export_receipt(db, result, status=200):
        response = JSONResponse(result, status)
        response.headers['X-Export-Remaining-Ms'] = (
            '0' if result['status'] == 'EXPIRED' else remaining_ms(db, result['expires_at'], 900_000))
        return response

    @app.get('/api/v2/exports')
    def list_exports(request: Request):
        if pilot or app.state.cutover:
            raise Problem(404, 'NOT_FOUND')
        return read(request, 'export', exports.page, cursors)

    @app.post('/api/v2/exports')
    def submit_export(request: Request):
        with authorized(request, 'export', mutate=True) as (db, actor):
            result = exports.submit(db, actor, body(request), request_key(request), request.state.request_id)
            response = export_receipt(db, result, 202)
        app.state.export_wake.set()
        return response

    @app.get('/api/v2/exports/{job_id}')
    def export_status(request: Request, job_id: str):
        with authorized(request, 'export') as (db, actor):
            return export_receipt(db, exports.status(db, actor, job_id))

    @app.post('/api/v2/exports/{job_id}/download')
    def download(request: Request, job_id: str):
        with authorized(request, 'export', mutate=True) as (db, actor):
            if body(request):
                raise Problem()
            content = exports.download(db, actor, job_id, request.state.request_id)
        # Do not release any bytes until the download audit commits.
        return Response(content, media_type='text/csv', headers={
            'Content-Disposition': f'attachment; filename="ipatlas-{job_id.lower()}.csv"'})

    if pilot:
        @app.post('/api/v2/pilot/ticket')
        @app.post('/api/v2/pilot/exchange')
        def login(request: Request):
            result = pilot_api.exchange(app.state.broker, body(request), issue=request.url.path.endswith('/ticket'))
            return JSONResponse(dict(as_of=now(), **result))

        @app.post('/api/v2/pilot/logout')
        def logout(request: Request):
            if body(request):
                raise Problem()
            if not app.state.broker.revoke(request.headers['authorization']):
                raise Problem(401, 'UNAUTHENTICATED')
            return JSONResponse(dict(as_of=now(), revoked=True))

        @app.get('/api/v2/pilot/status')
        def pilot_status(request: Request):
            return read(request, 'read', pilot_api.status, cursors)

    def change_payload(request):
        payload = body(request)
        if 'force' in payload and (accounts is None or not writes):
            raise Problem(403, 'FORBIDDEN')
        if app.state.cutover and (payload.get('action') != 'ASSIGN' or 'valid_from' in payload or 'valid_to' in payload):
            raise Problem(403, 'FORBIDDEN')
        return payload

    @app.post('/api/v2/changes/preview')
    def preview(request: Request):
        with authorized(request, 'request') as (db, actor):
            return JSONResponse(workflow.preview(db, actor, change_payload(request)))

    def change_receipt(db, result, status=200):
        # Keep the original receipt stable on retry. Its as_of is the time of
        # submission, not the current DB clock used to enforce approval expiry.
        response = JSONResponse(result, status)
        if result['status'] == 'PENDING':
            response.headers['X-Approval-Remaining-Ms'] = remaining_ms(
                db, result['expires_at'], workflow.APPROVAL_HOURS * 3_600_000)
        return response

    @app.get('/api/v2/changes')
    def list_changes(request: Request):
        if pilot or app.state.cutover:
            raise Problem(404, 'NOT_FOUND')
        return read(request, None, inbox.page, cursors)

    @app.post('/api/v2/changes')
    def submit(request: Request):
        with authorized(request, 'request', mutate=True) as (db, actor):
            if getattr(request.state, 'operator', None):
                raise Problem(403, 'FORBIDDEN')
            payload = change_payload(request)
            expected = preview_hash(request) if 'force' in payload else None
            receipt = workflow.submit(db, actor, payload, request_key(request))
            if expected is not None and receipt['diff_hash'] != expected:
                raise Problem(409, 'DIFF_MISMATCH')
            return change_receipt(db, receipt, 202)

    def preview_hash(request):
        hashes = request.headers.getlist('x-preview-hash')
        if (not request.headers.getlist('x-access-revision') or len(hashes) != 1
                or not re.fullmatch('[0-9a-f]{64}', hashes[0])):
            raise Problem()
        return hashes[0]

    if single_operator:
        @app.post('/api/v2/operator/apply')
        def apply_operator(request: Request):
            with authorized(request, 'request', mutate=True) as (db, actor):
                if not getattr(request.state, 'operator', None):
                    raise Problem(403, 'FORBIDDEN')
                result = workflow.apply_direct(db, actor, change_payload(request), request_key(request), preview_hash(request))
                return change_receipt(db, result)

        @app.get('/api/v2/operator/receipt')
        def operator_receipt(request: Request):
            with authorized(request, 'request') as (db, actor):
                if not getattr(request.state, 'operator', None):
                    raise Problem(403, 'FORBIDDEN')
                row = db.execute('''SELECT change_id FROM ipam.change_request
                    WHERE requester=%s AND request_key=%s AND approver=%s AND audit_id IS NOT NULL''',
                    (actor.subject, request_key(request), workflow.DIRECT)).fetchone()
                if row is None:
                    raise Problem(404, 'NOT_FOUND')
                return change_receipt(db, workflow.get_change(db, actor, str(row[0])))

    if quick_apply:
        automatic_subject = 'practice:auto'

        def require_practice_manager(db, actor):
            if actor.subject != 'manager':
                raise Problem(403, 'FORBIDDEN')
            # Verify the profile on this connection, not just at startup.
            marker = db.execute('''SELECT synthetic FROM ipam_demo.v2_marker CROSS JOIN ipam_demo.mixed
                WHERE to_regclass('ipam.login_profile') IS NULL
                  AND to_regclass('ipam_demo.read_pilot') IS NULL
                  AND to_regclass('ipam_demo.cutover') IS NULL FOR SHARE''').fetchall()
            if marker != [(True,)]:
                raise Problem(403, 'FORBIDDEN')

        @app.get('/api/v2/practice/receipt')
        def practice_receipt(request: Request):
            # A delegation is neither a pool history entry nor a single IP
            # inbox item. Look up its receipt without repeating the write.
            with authorized(request, 'request') as (db, actor):
                require_practice_manager(db, actor)
                row = db.execute('''SELECT change_id FROM ipam.change_request
                    WHERE requester=%s AND request_key=%s AND approver=%s AND audit_id IS NOT NULL
                      AND payload->>'action'='DELEGATE' ''',
                    (actor.subject, request_key(request), automatic_subject)).fetchone()
                if row is None:
                    raise Problem(404, 'NOT_FOUND')
                return change_receipt(db, workflow.get_change(db, actor, str(row[0])))

        @app.post('/api/v2/practice/apply')
        def apply_practice(request: Request):
            with authorized(request, 'request', mutate=True) as (db, actor):
                require_practice_manager(db, actor)
                expected = preview_hash(request)
                # Use the live demo reviewer's scope, but never attribute an
                # automated decision to a person. ':' cannot occur in a login ID.
                reviewer = resolve(db, 'approver')
                if reviewer is None or 'approve' not in reviewer.actions:
                    raise Problem(403, 'FORBIDDEN')
                automatic = replace(reviewer, subject=automatic_subject, name='검증용 자동 처리')
                # One transaction: even a changed preview or a failed second
                # authorization must leave no pending request behind.
                receipt = workflow.submit(db, actor, change_payload(request), request_key(request),
                                          replay_approver=automatic.subject)
                if receipt['diff_hash'] != expected:
                    raise Problem(409, 'DIFF_MISMATCH')
                return change_receipt(db, workflow.approve(db, automatic, receipt['change_id'], expected))

    @app.get('/api/v2/changes/{change_id}')
    def review(request: Request, change_id: str):
        with authorized(request) as (db, actor):
            if not UUID_PATTERN.fullmatch(change_id):
                raise Problem()
            return change_receipt(db, workflow.get_change(db, actor, change_id))

    @app.post('/api/v2/changes/{change_id}/approve')
    def approve(request: Request, change_id: str):
        with authorized(request, 'approve', mutate=True) as (db, actor):
            data = body(request)
            if (not UUID_PATTERN.fullmatch(change_id) or data.keys() not in ({'diff_hash'}, {'diff_hash', 'force'})
                    or not isinstance(data['diff_hash'], str)):
                raise Problem()
            if 'force' in data and not accounts:
                raise Problem(403, 'FORBIDDEN')
            return JSONResponse(workflow.approve(db, actor, change_id, data['diff_hash'], force=data.get('force')))

    return app


def main():
    import uvicorn
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--port', type=int, default=18766)
    parser.add_argument('--local-accounts', action='store_true', help='Private loopback account demo only')
    parser.add_argument('--probe-dir', type=Path, help='Local account monitoring directory')
    parser.add_argument('--single-operator', action='store_true', help='Direct IP management by access in the account demo')
    parser.add_argument('--practice', action='store_true', help='For ops.local demo --practice only')
    parser.add_argument('--quick-apply', action='store_true', help='Offer one-step changes in practice only')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--enable-writes', action='store_true')
    mode.add_argument('--pilot', choices=('soc', 'security'))
    mode.add_argument('--read-workers', type=int, choices=range(1, 9), default=1)
    args = parser.parse_args()
    if args.probe_dir is not None and not args.local_accounts:
        parser.error('--probe-dir requires --local-accounts')
    if args.single_operator and not (args.local_accounts and args.enable_writes and not args.practice):
        parser.error('--single-operator requires --local-accounts --enable-writes without practice')
    if args.quick_apply and not args.practice:
        parser.error('--quick-apply requires --practice')
    if args.practice and (not args.enable_writes or args.local_accounts or args.read_workers != 1):
        parser.error('practice requires a writable synthetic demo without accounts or parallel readers')
    if args.local_accounts and (args.pilot or args.read_workers != 1):
        parser.error('account login cannot use pilot or parallel demo workers')
    profile = signin.Origin(f'http://127.0.0.1:{args.port}', local=True) if args.local_accounts else None
    if args.read_workers > 1:
        from .readers import serve_forever
        return serve_forever(args.port, args.read_workers)
    uvicorn.run(create_app(writes=args.enable_writes, pilot=args.pilot, accounts=profile, probe_dir=args.probe_dir,
                           practice=args.practice, quick_apply=args.quick_apply, single_operator=args.single_operator),
                host='127.0.0.1', port=args.port,
                access_log=False, proxy_headers=False, ws='none')


if __name__ == '__main__':
    main()
