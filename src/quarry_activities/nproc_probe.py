"""Find the invoking user's process count with a bounded fork probe.

``RLIMIT_NPROC`` caps the number of processes of the *real user ID* on the whole
machine, not the number a sandboxed command starts.  A fixed value therefore
blocks every sandboxed fork on an account that already runs more processes than
the value, and allows an unbounded flood on an account that runs none.  The count
is measured instead: the smallest soft limit that admits a fork is the count plus
one, so a bracketing search over the soft limit finds the count, and the caller
sets the limit to the count plus an allowance.

Only the *soft* limit is probed.  A hard limit cannot be raised again once it has
been lowered, so touching it would poison every later probe.

This module imports stdlib only and is also executed by file path as a helper
process, so every limit change stays inside that helper: ``setrlimit`` is process
wide, and the worker that spawns the helper keeps its own limits untouched.
"""

from __future__ import annotations

import errno
import os
import sys
import time
from collections.abc import Callable

#: Largest number of fork probes one search may spend.
MAX_PROBES: int = 64

#: Longest wall-clock time one search may spend, in seconds.
SEARCH_BUDGET_SECONDS: float = 2.0

#: First soft limit the ascent tries; the search doubles from here, then bisects.
_ASCENT_START: int = 64

#: Highest soft limit the ascent tries when the inherited hard limit is
#: unlimited.  No machine runs this many processes, so reaching it is a failure.
_ASCENT_CEILING: int = 1 << 62


class ProcessCountError(Exception):
    """Raised when the invoking user's process count cannot be measured."""


def search_process_count(
    probe: Callable[[int], bool],
    hard: int,
    *,
    max_probes: int = MAX_PROBES,
    budget_s: float = SEARCH_BUDGET_SECONDS,
) -> int:
    """Return the invoking user's current process count.

    *probe* reports whether a fork succeeds with the soft ``RLIMIT_NPROC`` set to
    its argument; *hard* is the inherited hard limit (negative when unlimited,
    and never changed by this function).  The kernel refuses a fork once the
    user's process total reaches the soft limit, so the smallest admitting limit
    is the count plus one and the count is that limit minus one.

    The search doubles from :data:`_ASCENT_START` (clamped at *hard*) until a
    limit admits a fork, then bisects between the last refusing and the first
    admitting limit.  It spends at most *max_probes* probes and *budget_s*
    seconds; exhausting either bound raises :class:`ProcessCountError`.
    """
    started = time.monotonic()
    probes_left = max_probes
    finite = hard >= 0

    def run_probe(candidate: int) -> bool:
        nonlocal probes_left
        if probes_left <= 0:
            msg = f"probe budget of {max_probes} probes exhausted"
            raise ProcessCountError(msg)
        spent = time.monotonic() - started
        if spent > budget_s:
            msg = f"time budget of {budget_s:g} s exhausted after {spent:.3f} s"
            raise ProcessCountError(msg)
        probes_left -= 1
        return probe(candidate)

    candidate = min(_ASCENT_START, hard) if finite else _ASCENT_START
    lower = 0
    upper: int | None = None
    while upper is None:
        if run_probe(candidate):
            upper = candidate
            break
        lower = candidate
        if finite:
            if candidate >= hard:
                msg = f"no process limit up to the inherited hard limit {hard} admits a fork"
                raise ProcessCountError(msg)
            candidate = min(candidate * 2, hard)
        else:
            if candidate > _ASCENT_CEILING:
                msg = f"no process limit up to {candidate} admits a fork"
                raise ProcessCountError(msg)
            candidate *= 2
    while upper - lower > 1:
        middle = (lower + upper) // 2
        if run_probe(middle):
            upper = middle
        else:
            lower = middle
    return upper - 1


def fork_probe(candidate: int, hard: int) -> bool:
    """Try a fork with the soft ``RLIMIT_NPROC`` set to *candidate*.

    The hard limit is passed through unchanged.  The probe child exits at once;
    the parent reaps it and reports whether the fork was admitted.  A refusal
    with ``EAGAIN`` means the account is at the limit; any other error is a
    measurement failure.
    """
    import resource

    resource.setrlimit(resource.RLIMIT_NPROC, (candidate, hard))
    try:
        pid = os.fork()
    except OSError as exc:
        if exc.errno == errno.EAGAIN:
            return False
        msg = f"fork probe failed: {exc}"
        raise ProcessCountError(msg) from exc
    if pid == 0:  # pragma: no cover - the probe child never returns
        os._exit(0)
    os.waitpid(pid, 0)
    return True


def main() -> int:
    """Print ``count=<n> hard=<h>``, or the refusal cause on stderr.

    Exits 0 with the measurement on stdout, or 3 with the cause on stderr.
    """
    import resource

    _soft, hard = resource.getrlimit(resource.RLIMIT_NPROC)
    try:
        count = search_process_count(
            lambda candidate: fork_probe(candidate, hard),
            hard,
            max_probes=MAX_PROBES,
            budget_s=SEARCH_BUDGET_SECONDS,
        )
    except ProcessCountError as exc:
        print(str(exc), file=sys.stderr)
        return 3
    print(f"count={count} hard={hard}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
