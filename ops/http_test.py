"""Real loopback HTTP and lifespan for disposable database acceptance tests."""
from contextlib import contextmanager
import socket
from threading import Thread
from time import monotonic, sleep

import uvicorn

from api.live import create_app


@contextmanager
def serve(*, writes=False, pilot=None, practice=False, quick_apply=False):
    app = create_app(writes=writes, pilot=pilot, practice=practice, quick_apply=quick_apply)
    config = uvicorn.Config(app, access_log=False, proxy_headers=False,
                            log_level='warning', ws='none', timeout_graceful_shutdown=10)
    server = uvicorn.Server(config)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        address, port = sock.getsockname()
        thread = Thread(target=server.run, kwargs={'sockets': [sock]}, daemon=True)
        thread.start()
        try:
            deadline = monotonic() + 15
            while not server.started:
                if not thread.is_alive() or monotonic() >= deadline:
                    raise RuntimeError('v2 server did not start')
                sleep(0.02)
            yield f'http://{address}:{port}'
        finally:
            server.should_exit = True
            thread.join(15)
            if thread.is_alive():
                raise RuntimeError('v2 server did not stop')
