"""Startup bootstrap: make the gateway spool the authoritative mirror.

At first start the gateway connects to the backend each account is
currently routed to and pulls every regular file into the account's spool
directory, recording confirmed prefixes (``.part`` files) or products.
On later starts only missing spool files are refetched; the persisted state
is otherwise trusted.

After this point the specification guarantees that all changes to those
files flow through the gateway, so no further reconciliation is needed
while the process runs.
"""

from __future__ import annotations

import logging
import os

from .backend import BackendSession
from .state import is_part

log = logging.getLogger("ftpswitch.ingest")


def ingest_account(config, state, backend_name):
    backend = config.backends[backend_name]
    account = config.accounts[state.account]
    pulled = 0
    checked = 0
    with BackendSession(backend, account) as sess:
        for vpath, size in sess.walk_files():
            checked += 1
            rec = state.get(vpath)
            # BPS-derived products are virtual: their bytes are streamed
            # from the pinned patch + immutable base, never stored as a
            # whole image, and nothing was pushed to the backend.
            if rec is not None and rec.kind == "bps":
                continue
            local = state.spool_path(vpath)
            if rec is not None and os.path.exists(local) and \
                    os.path.getsize(local) >= rec.confirmed:
                continue
            os.makedirs(os.path.dirname(local), exist_ok=True)
            tmp = local + ".pull"
            sess.download(vpath, tmp)
            os.replace(tmp, local)
            actual = os.path.getsize(local)
            if rec is None:
                kind = "part" if is_part(vpath) else "product"
                # A staging file present at onboarding contains only the
                # previously confirmed prefix by specification; record the
                # length of the bytes actually pulled into the spool.
                if kind == "part":
                    state.put_part(vpath, actual)
                else:
                    state.files[vpath] = _product(actual)
                state.save()
            pulled += 1
            log.info("ingested %s (%d bytes) for account %r",
                     vpath, size, state.account)
    log.info("account %r: %d backend files inspected, %d pulled from %r",
             state.account, checked, pulled, backend_name)
    return pulled


def _product(size):
    from .state import FileRecord
    return FileRecord("product", size)
