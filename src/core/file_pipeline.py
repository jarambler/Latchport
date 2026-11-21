"""Overlap the next TLS read with one ordered disk write and hash update."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager


@contextmanager
def writer(stream, digest, *, enabled):
    def persist(block):
        stream.write(block)
        digest.update(block)

    if not enabled:
        yield persist
        return

    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="file-writer") as executor:
        pending = None

        def write(block):
            nonlocal pending
            if pending is not None:
                pending.result()
            pending = executor.submit(persist, block)

        yield write
        if pending is not None:
            pending.result()
