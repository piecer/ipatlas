"""One read-only loopback endpoint, independent app workers and a private cursor owner."""
import asyncio
import multiprocessing as mp
import os
import signal
import socket
import tempfile
from contextlib import contextmanager
from multiprocessing.managers import BaseManager
from time import monotonic, sleep
from typing import TYPE_CHECKING

from api.inputs import Cursors


class _Owner(BaseManager):
    if TYPE_CHECKING:
        _process: mp.Process

        def store(self) -> Cursors: ...


# Only cursor operations cross a private Unix socket. Credentials, principals,
# database connections and address responses never live in this manager.
_Owner.register('store', Cursors, exposed=('issue', 'position', 'resume'))


def _worker(sock, store, ready, done):
    import uvicorn

    from api.live import create_app

    # Only the coordinator handles terminal interrupts and drains all readers.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    parent = mp.parent_process()
    if parent is None:
        raise RuntimeError('worker requires coordinator')

    async def run():
        config = uvicorn.Config(create_app(shared_cursors=store), access_log=False, proxy_headers=False,
                                log_level='warning', ws='none', timeout_graceful_shutdown=6)
        server = uvicorn.Server(config)
        task = asyncio.create_task(server.serve(sockets=[sock]))
        while not task.done():
            if server.started and not ready.is_set():
                ready.set()
            if done.is_set() or not parent.is_alive():
                server.should_exit = True
                break
            await asyncio.sleep(0.05)
        await task
        if not done.is_set():
            raise RuntimeError('reader stopped unexpectedly')

    asyncio.run(run())


@contextmanager
def _serve(port, workers):
    if not 1 <= workers <= 8 or not 0 <= port <= 65535 or os.getenv('IPAM_DISPOSABLE') != 'yes':
        raise ValueError('expected 1..8 local synthetic readers')
    ctx = mp.get_context('spawn')
    done = ctx.Event()
    children = []
    with socket.socket() as sock, tempfile.TemporaryDirectory(prefix='ipa-cursors-') as tmp:
        sock.bind(('127.0.0.1', port))
        sock.listen(256)
        with _Owner(address=os.path.join(tmp, 'cursor.sock'), ctx=ctx) as owner:
            store = owner.store()
            try:
                deadline = monotonic() + 30
                ready = [ctx.Event() for _ in range(workers)]
                for started in ready:
                    child = ctx.Process(target=_worker, args=(sock, store, started, done))
                    child.start()
                    children.append(child)

                def check():
                    if not owner._process.is_alive():
                        raise RuntimeError('cursor owner unavailable')
                    if any(not process.is_alive() for process in children):
                        raise RuntimeError('read worker unavailable')

                for started in ready:
                    while not started.wait(0.1):
                        check()
                        if monotonic() >= deadline:
                            raise RuntimeError('reader startup timeout')
                check()
                yield f'http://127.0.0.1:{sock.getsockname()[1]}', check
                check()
            finally:
                done.set()
                deadline = monotonic() + 12
                for child in children:
                    child.join(max(0, deadline - monotonic()))
                    if child.is_alive():
                        child.kill()
                        child.join(3)
                if any(child.exitcode != 0 for child in children):
                    raise RuntimeError('reader shutdown failed')


@contextmanager
def serving(port, workers):
    with _serve(port, workers) as (base, _):
        yield base


def serve_forever(port, workers):
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        with _serve(port, workers) as (url, check):
            print(f'Read-only IPAtlas: {url} ({workers} workers)', flush=True)
            while True:
                check()
                sleep(1)
    except KeyboardInterrupt:
        return
