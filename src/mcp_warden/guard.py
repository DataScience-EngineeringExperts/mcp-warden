"""The ``guard`` stdio proxy runner (GUARD_PROXY.md §1, §2.3, §2.6).

Single async event loop (anyio). Spawns the child MCP server as an argv array in
its OWN process group, forwards signals to the child, runs two direction tasks
(client->server, server->client) — each with ONE reader/framer — and exits with
the child's exit code.

The frame-handling/inspection/block logic lives in ``guard_loop.py``; this module
owns process lifecycle, the byte plumbing, and signal forwarding.
"""

from __future__ import annotations

import logging
import os
import secrets
import subprocess
import sys
from typing import Any, Callable

import anyio
from anyio.abc import Process

from .framing import (
    FRAME_OVER_CAP_PARSE_ERROR,
    MODE_CONTENT_LENGTH,
    MODE_NEWLINE,
    FrameReader,
    declared_over_cap_value,
)
from .guard_evidence import LocalEvidenceCapture, authorize_supervised_handoff, evidence_abort
from .guard_io import wrap_recv, wrap_send
from .guard_lifecycle import (
    exit_code_for_child,
    forward_signals,
    synthesize_pending_errors,
    teardown_child,
    win32_register_child,
    win32_release_child,
)
from .guard_loop import GuardConfig, GuardState, handle_c2s, handle_s2c
from .guard_strict import (
    GUARD_STRICT_EXIT,  # noqa: F401 — re-exported; tests import guard.GUARD_STRICT_EXIT
    _find_strict_abort,
    _handle_strict_abort,
)
from .stdio_zipapp import (
    ZipappError,
    launch_measured_zipapp,
    launch_supervised_zipapp,
    supervised_identity,
)

logger = logging.getLogger("mcp_warden.guard")

GUARD_FATAL_EXIT = 2
GUARD_TRANSPORT_EXIT = 2  # client-disconnect transport exit (v0.1 IO-error code)
#: :data:`GUARD_STRICT_EXIT` (3) is defined in and re-exported from
#: :mod:`mcp_warden.guard_strict` (alongside the strict-abort helpers); imported
#: above so existing callers/tests can keep referencing ``guard.GUARD_STRICT_EXIT``.


class _Channels:
    """Shared, single-loop-owned signals between the pumps and the teardown path."""

    def __init__(self) -> None:
        #: Client-facing framing mode observed on s2c (for synthesizing -32002).
        self.client_mode: str = MODE_NEWLINE
        #: True once the client closed its end (EOF on guard stdin) -> §2.2 teardown.
        self.client_eof: bool = False
        #: True once a broken-pipe was seen on client stdout (clean teardown).
        self.client_pipe_broken: bool = False


async def _pump_client_to_server(
    state: GuardState,
    reader: FrameReader,
    server_stdin,
    client_stdout,
    chan: "_Channels",
) -> None:
    """Read client frames, enforce request policy, forward to server stdin (§4.1).

    On client EOF (stdin closed) sets ``chan.client_eof`` so the main loop runs
    the §2.2 process-group teardown. A truncated/partial frame at EOF is
    discarded with a ``WRD-RES-FRAME-ERROR`` note (fail-open, §2.3) — never hung.
    """
    try:
        while True:
            frame = await reader.read_frame()
            if frame is None:
                chan.client_eof = True
                break
            _note_truncation(state, "c2s", frame)
            over_cap = (len(frame.body) if reader.mode == MODE_CONTENT_LENGTH else len(frame.raw)) > state.config.max_frame_bytes
            if state.local_evidence is not None and (over_cap or frame.parse_error == FRAME_OVER_CAP_PARSE_ERROR):
                raise evidence_abort()
            if len(frame.raw) > state.config.max_frame_bytes and state.local_evidence is None:
                # Over-cap: pass through unmodified with a frame-error note (§2.4).
                from .guard_loop import _frame_error_note

                state.emit(_frame_error_note("c2s", None, "frame exceeds max-frame-bytes (passed through)"))
                out = frame.raw
            else:
                out = handle_c2s(state, frame, reader.mode or MODE_NEWLINE)
            if out or state.pending_client_error is not None:
                authorize_supervised_handoff(state)
            if state.pending_client_error is not None:
                # A request was withheld; send the synthesized error back to client.
                await client_stdout.send(state.pending_client_error)
                state.pending_client_error = None
                continue
            if out:
                await server_stdin.send(out)
    except anyio.BrokenResourceError:
        # The server pipe broke (child gone). Treat as EOF on this direction.
        logger.debug("client->server pump: server stream closed")
    finally:
        try:
            await server_stdin.aclose()
        except Exception:  # noqa: BLE001 - best-effort close on shutdown
            pass


async def _pump_server_to_client(
    state: GuardState,
    reader: FrameReader,
    client_stdout,
    chan: "_Channels",
) -> None:
    """Read server frames, inspect tools/call results, forward to client (§4.2).

    Records the client-facing framing mode for later ``-32002`` synthesis. A
    broken pipe on client stdout is a CLEAN teardown (client gone), not a crash:
    no traceback (§2.2.3).
    """
    try:
        while True:
            frame = await reader.read_frame()
            if frame is None:
                break
            chan.client_mode = reader.mode or MODE_NEWLINE
            _note_truncation(state, "s2c", frame)
            # Over-cap detection (issue #37) is MODE-AWARE to cover both s2c shapes
            # WITHOUT false-killing a fully-inspectable Content-Length frame whose
            # body is exactly the cap (issue #37 NO-SHIP fix — false-positive KILL):
            #   * Case A (Content-Length declared > cap): the framing layer never
            #     reads the body and stamps FRAME_OVER_CAP_PARSE_ERROR (raw is the
            #     header only, so a raw-length check would MISS it) -> over-cap.
            #   * Content-Length mode (parsed frame): compare the BODY only. The
            #     parsed body is <= cap by construction (_parse_content_length
            #     rejects declared > cap), so this never false-kills; the old
            #     len(frame.raw) > cap fired on a legit header+CRLFCRLF+body whose
            #     body == cap (raw = header + 4 + cap > cap), killing a clean frame.
            #   * Case B (newline, no Content-Length): the whole body IS frame.raw,
            #     so the raw length is the real body size.
            if frame.parse_error == FRAME_OVER_CAP_PARSE_ERROR:
                over_cap = True
            elif reader.mode == MODE_CONTENT_LENGTH:
                over_cap = len(frame.body) > state.config.max_frame_bytes
            else:
                over_cap = len(frame.raw) > state.config.max_frame_bytes
            if over_cap:
                if state.local_evidence is not None:
                    raise evidence_abort()
                out = _handle_s2c_over_cap(state, frame)
            else:
                out = handle_s2c(state, frame, reader.mode or MODE_NEWLINE)
            if out:
                try:
                    authorize_supervised_handoff(state)
                    await client_stdout.send(out)
                except anyio.BrokenResourceError:
                    chan.client_pipe_broken = True
                    logger.debug("server->client pump: client stdout closed (clean teardown)")
                    break
    except anyio.BrokenResourceError:
        logger.debug("server->client pump: stream closed")


def _handle_s2c_over_cap(state: GuardState, frame) -> bytes:
    """Handle an over-``max-frame-bytes`` server->client frame (issue #37).

    Default / non-strict-frame-cap behavior is UNCHANGED from before #37: emit a
    ``WRD-RES-FRAME-ERROR`` note and pass the frame through (fail-open). Under
    ``--strict-frame-cap`` the same over-cap frame fail-CLOSES the session: a
    SANITIZED forensic note (SIZES ONLY — never any body/secret bytes) is emitted
    FIRST, then a :class:`StrictInspectionAbort` is raised. The raise happens here,
    BEFORE the caller forwards ``out`` to the client (binding F4), so the offending
    frame is NEVER sent. s2c ONLY: the c2s pump keeps its byte-for-byte fail-open
    path (binding F3).

    Args:
        state: The guard state (carries the config + finding sink).
        frame: The over-cap :class:`~mcp_warden.framing.Frame`.

    Returns:
        ``frame.raw`` to pass through (non-strict-frame-cap only).

    Raises:
        StrictInspectionAbort: under ``--strict-frame-cap`` (site ``frame-cap-s2c``).
    """
    from .guard_loop import StrictInspectionAbort, _frame_error_note

    # FIX 3 (#37): one declared-value extractor shared with the over-cap predicate.
    # For Case A, frame.raw is the header block (the body was never read), so the
    # helper recovers the server-asserted Content-Length from it. Case B (newline)
    # has no Content-Length -> None -> the note reports raw_length only. SIZES ONLY.
    if frame.parse_error == FRAME_OVER_CAP_PARSE_ERROR:
        declared = declared_over_cap_value(frame.raw, state.config.max_frame_bytes)
    else:
        declared = None
    if state.config.strict_frame_cap or state.config.normalization_image is not None:
        # Forensic note BEFORE raising (binding F5): direction + sizes only, never
        # body/secret bytes. `declared` is the server-asserted Content-Length when
        # known (Case A), else None (Case B, where raw_length is the real size).
        detail = f"s2c result frame exceeds max-frame-bytes (raw_length={len(frame.raw)}"
        if declared is not None:
            detail += f", declared_content_length={declared}"
        detail += "; session terminated)"
        state.emit(_frame_error_note("s2c", None, detail))
        # rpc_id=None -> _handle_strict_abort synthesizes -32003 to ALL in-flight
        # ids (no hang). Do NOT partial-parse the over-cap frame to recover its id.
        raise StrictInspectionAbort(
            site="frame-cap-s2c", tool="?", exc_type="FrameCapExceeded", rpc_id=None
        )
    # Non-strict-frame-cap: today's fail-open pass-through, byte-for-byte unchanged.
    state.emit(_frame_error_note("s2c", None, "frame exceeds max-frame-bytes (passed through)"))
    return frame.raw


def _note_truncation(state: GuardState, direction: str, frame) -> None:
    """Emit a WRD-RES-FRAME-ERROR note for a truncated frame at EOF (§2.3, fail-open)."""
    if frame.json is None and frame.parse_error and "truncated" in frame.parse_error:
        from .guard_loop import _frame_error_note

        state.emit(_frame_error_note(direction, None, frame.parse_error))


async def _pump_stderr(server_stderr, client_stderr) -> None:
    """Forward child stderr to guard stderr unmodified/uninspected (§4.5)."""
    try:
        async for chunk in server_stderr:
            await client_stderr.send(chunk)
    except anyio.BrokenResourceError:
        pass


def _install_signal_forwarding(tg: anyio.abc.TaskGroup, proc: Process) -> None:
    """Forward guard signals to the child's process group (§2.6, POSIX-only)."""
    sigs = list(forward_signals())
    if not sigs:
        return  # Windows or no signal model: nothing to forward here

    async def _watch() -> None:
        with anyio.open_signal_receiver(*sigs) as receiver:
            async for signum in receiver:
                logger.info("guard received signal %s; forwarding to child pgrp", signum)
                _signal_child(proc, signum)

    try:
        tg.start_soon(_watch)
    except Exception as exc:  # signal receiver unavailable (e.g. non-main thread)
        logger.debug("signal forwarding unavailable: %s", exc)


def _signal_child(proc: Process, signum: int) -> None:
    """Send a signal to the child's process group (best-effort, POSIX)."""
    pid = proc.pid
    try:
        if os.name == "posix":
            os.killpg(os.getpgid(pid), signum)
        else:  # Windows: experimental best-effort
            proc.terminate()
    except (ProcessLookupError, PermissionError, OSError) as exc:
        logger.debug("could not signal child %s: %s", pid, exc)


def _ordinary_posix_identity() -> bool:
    """Check that the ordinary guard has a single identity before spawning."""
    try:
        if hasattr(os, "getresuid") and hasattr(os, "getresgid"):
            return len(set(os.getresuid())) == 1 and len(set(os.getresgid())) == 1
        return os.getuid() == os.geteuid() and os.getgid() == os.getegid()
    except (AttributeError, OSError):
        return False


async def run_guard_async(
    command: str,
    args: list[str],
    state: GuardState,
    *,
    stdin=None,
    stdout=None,
    stderr=None,
) -> int:
    """Run the guard proxy until the child exits; return the child's exit code.

    Args:
        command: ``argv[0]`` of the server launch (argv array; NEVER a shell).
        args: Remaining argv.
        state: The configured :class:`GuardState`.
        stdin/stdout/stderr: Override byte streams (used by tests). Defaults to
            the real process stdio when ``None``.

    Returns:
        The child's exit code (or :data:`GUARD_FATAL_EXIT` on guard fatal error).
    """
    if state.config.normalization_image is not None:
        state.config.validate_normalization()
        if state.record is not None:
            return GUARD_FATAL_EXIT  # universal mode never records uninspected raw input
    contained = state.local_evidence is not None and state.local_evidence.containment
    if state.config.supervised_launch and not contained:
        logger.error("guard: SUPERVISED-PROFILE")
        return GUARD_FATAL_EXIT
    if os.name == "posix" and not state.config.supervised_launch and not _ordinary_posix_identity():
        logger.error("guard: SUPERVISED-PROFILE")
        return GUARD_FATAL_EXIT
    if state.local_evidence is not None:
        from .evidence_key_service import EvidenceKeyServiceError

        if contained and (state.on_finding is not None or not state.config.valid_containment()):
            logger.error("guard: EVD-REFUSED")
            return GUARD_FATAL_EXIT
        if state.record is not None or state.config.normalization_image is not None:
            return GUARD_FATAL_EXIT
        try:
            state.local_evidence.preflight(supervised=state.config.supervised_launch)
        except (OSError, ValueError, EvidenceKeyServiceError):
            logger.error("guard: EVD-REFUSED")
            return GUARD_FATAL_EXIT
    client_in = stdin if stdin is not None else wrap_recv(
        sys.stdin.buffer, cancellable_fd=state.local_evidence is not None,
    )
    client_out = stdout if stdout is not None else wrap_send(sys.stdout.buffer, cancellable_fd=contained)
    client_err = stderr if stderr is not None else wrap_send(sys.stderr.buffer, cancellable_fd=contained)

    posix_kwargs: dict[str, Any] = {}
    if os.name == "posix":
        posix_kwargs["start_new_session"] = True  # own process group (§2.6)
    elif os.name == "nt":
        # Place child in its own console group so CTRL_BREAK_EVENT targets only
        # the child (not guard); required for _win32_send_ctrl to work correctly.
        posix_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

    try:
        process_options = dict(
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE if state.local_evidence is None else subprocess.DEVNULL,
            **posix_kwargs,
        )
        state.measured_zipapp_digest = None
        state.supervised_launch_id = state.supervised_ticket = state.supervised_tool_uid = None
        if state.config.supervised_launch:
            tool_uid, tool_gid = supervised_identity()
            if state.config.stdio_zipapp_sha256 is None or state.local_evidence is None:
                raise ZipappError("SUPERVISED-PROFILE")
            launch_id = secrets.token_hex(16)
            proc, state.measured_zipapp_digest, state.supervised_ticket = await launch_supervised_zipapp(
                command,
                args,
                state.config.stdio_zipapp_sha256,
                tool_uid=tool_uid,
                tool_gid=tool_gid,
                on_measured=lambda digest: state.local_evidence.supervised_preflight(
                    tool_uid=tool_uid, artifact_digest=digest, launch_id=launch_id,
                ),
                **process_options,
            )
            state.supervised_launch_id = launch_id
            state.supervised_tool_uid = tool_uid
        elif state.config.stdio_zipapp_sha256 is None:
            proc = await anyio.open_process([command, *args], **process_options)
        else:
            proc, state.measured_zipapp_digest = await launch_measured_zipapp(
                command, args, state.config.stdio_zipapp_sha256, **process_options,
            )
    except ZipappError as exc:
        logger.error("guard: %s", exc)
        return GUARD_FATAL_EXIT
    except FileNotFoundError:
        if state.local_evidence is None:
            logger.error("guard: server command not found: %s", command)
        else:
            logger.error("guard: EVD-CHILD")
        return GUARD_FATAL_EXIT
    except Exception as exc:  # spawn failure
        if state.local_evidence is None:
            logger.error("guard: failed to spawn child: %s", exc)
        else:
            logger.error("guard: EVD-CHILD")
        return GUARD_FATAL_EXIT

    # Windows: assign child to a Job Object with KILL_ON_JOB_CLOSE so the child
    # tree is reaped when guard exits (even on unexpected exit). No-op on POSIX.
    win32_register_child(proc.pid)

    strict_evidence = state.local_evidence is not None
    c2s_reader = FrameReader(client_in.receive, state.config.max_frame_bytes, strict_evidence=strict_evidence)
    s2c_reader = FrameReader(proc.stdout.receive, state.config.max_frame_bytes, strict_evidence=strict_evidence)
    chan = _Channels()

    async def _watch_child(tg: anyio.abc.TaskGroup) -> None:
        """Await child exit; cancel the loop so teardown can run (§2.1)."""
        await proc.wait()
        tg.cancel_scope.cancel()

    async def _watch_client_eof(tg: anyio.abc.TaskGroup) -> None:
        """Poll for client EOF; cancel the loop so the §2.2 teardown can run."""
        while not chan.client_eof and not chan.client_pipe_broken:
            await anyio.sleep(0.02)
            if proc.returncode is not None:
                return  # child already exiting; _watch_child owns the cancel
        tg.cancel_scope.cancel()

    try:
        async with anyio.create_task_group() as tg:
            _install_signal_forwarding(tg, proc)
            tg.start_soon(_pump_client_to_server, state, c2s_reader, proc.stdin, client_out, chan)
            tg.start_soon(_pump_server_to_client, state, s2c_reader, client_out, chan)
            if proc.stderr is not None:
                tg.start_soon(_pump_stderr, proc.stderr, client_err)
            tg.start_soon(_watch_child, tg)
            tg.start_soon(_watch_client_eof, tg)
    except BaseException as group_exc:  # noqa: BLE001 - unwrap to find a strict abort
        # anyio task groups collect failures into a (Base)ExceptionGroup. A
        # StrictInspectionAbort is a BaseException, so it lands in a
        # BaseExceptionGroup; unwrap to find it. Anything else re-raises.
        #
        # SystemExit(3) invariant (audit B1): exit 3 is the strict-abort code and
        # is paired with exactly one structured `strict_abort` stderr line emitted
        # by `_handle_strict_abort`. An unrelated `SystemExit(3)` propagating
        # through the task group is theoretically possible — `_find_strict_abort`
        # would return None for it and it re-raises here, so the process would
        # still exit 3 but WITHOUT a `strict_abort` stderr line. Operators MUST
        # treat "exit 3 with NO structured `strict_abort` stderr line" as a guard
        # internal error, not a strict abort.
        abort = _find_strict_abort(group_exc)
        if abort is None:
            if state.local_evidence is None or not isinstance(group_exc, Exception):
                raise
            abort = evidence_abort()
        return await _handle_strict_abort(state, proc, client_out, client_err, chan.client_mode, abort)

    # Decide the teardown path: client gone first vs child exited first (§2.1/§2.2).
    client_gone = (chan.client_eof or chan.client_pipe_broken) and proc.returncode is None
    if client_gone:
        # §2.2: no synthetic responses are owed to a gone client; reap the child.
        await teardown_child(proc, on_note=state.emit)
        code = exit_code_for_child(proc.returncode) if proc.returncode is not None else GUARD_TRANSPORT_EXIT
        logger.info("guard: client disconnected; child reaped, exit code %s", code)
        win32_release_child(proc.pid)
        return code

    # §2.1: child exited (possibly mid-call). Synthesize -32002 for every pending
    # id BEFORE the client pipes close, then exit with the child's status.
    await synthesize_pending_errors(state, client_out, chan.client_mode, proc.returncode)
    code = exit_code_for_child(proc.returncode)
    logger.info("guard: child exited with code %s", code)
    win32_release_child(proc.pid)
    return code


def run_guard(
    command: str,
    args: list[str],
    config: GuardConfig,
    *,
    lock: Any = None,
    policy: Any = None,
    exfil_denylist: tuple[str, ...] | None = None,
    inject_phrases: tuple[str, ...] | None = None,
    on_finding: Callable | None = None,
    record: Callable | None = None,
    record_withheld: Callable | None = None,
    on_summary: Callable[[int], None] | None = None,
    local_evidence: LocalEvidenceCapture | None = None,
) -> int:
    """Synchronous entry point for the CLI: build state and run the loop.

    Args:
        command/args: The server launch argv.
        config: The :class:`GuardConfig`.
        lock/policy: Optional loaded lock + policy.
        exfil_denylist/inject_phrases: Merged seed+org lists (defaults to seed).
        on_finding/record: Optional sinks.
        record_withheld: Optional observer for a locally withheld recorded request.
        on_summary: Optional callback invoked once, after the loop finishes, with
            the count of inspected ``tools/call`` result frames (issue #12 base-rate
            denominator). A plain integer — never any result content.

    Returns:
        The child's exit code.
    """
    from . import res_rules

    state = GuardState(
        config=config,
        lock=lock,
        policy=policy,
        exfil_denylist=exfil_denylist or res_rules.SEED_EXFIL_DENYLIST,
        inject_phrases=inject_phrases or res_rules.SEED_INJECT_PHRASES,
        on_finding=on_finding,
        record=record,
        record_withheld=record_withheld,
        local_evidence=local_evidence,
    )
    code = anyio.run(run_guard_async, command, args, state)
    if on_summary is not None:
        on_summary(state.frames_inspected)
    return code
