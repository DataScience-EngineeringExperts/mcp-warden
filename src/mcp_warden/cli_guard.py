"""CLI command bodies for ``guard`` + ``inspect`` (GUARD_PROXY.md §8).

Split from ``cli.py`` to keep each module under the LOC budget. ``register(app,
console, err_console)`` attaches the two commands to the given typer app.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import replace
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from . import res_rules
from .emit_res import (
    build_result_sarif,
    result_findings_to_jsonl,
    result_sarif_to_json,
    run_summary_to_dict,
)
from .guard import run_guard
from .guard_banner import render_posture_banner
from .guard_evidence import LocalEvidenceCapture
from .guard_lifecycle import (
    GUARD_PLATFORM_REFUSE_EXIT,
    is_degraded_platform,
    platform_refusal_message,
)
from .guard_loop import GuardConfig, GuardState
from .inspector import TraceError, analyze_trace, exit_code_for
from .lockfile import read_lock
from .normalization_ipc import NormalizationError
from .normalization_models import NormalizationProfileV1
from .policy_model import PolicyError, load_policy
from .result_inspection import ResultFinding, severity_to_level


def register(app: typer.Typer, console: Console, err_console: Console) -> None:
    """Attach the ``guard`` and ``inspect`` commands to ``app``."""

    def _load_line_list(path: Optional[Path]) -> tuple[str, ...]:
        """Load a literal-entry file (one domain/phrase per line; '#' comments)."""
        if path is None:
            return ()
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            err_console.print(f"[red]error:[/red] could not read {path}: {exc}")
            raise typer.Exit(code=2) from exc
        return tuple(ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#"))

    def _split(server_cmd: list[str]) -> tuple[str, list[str]]:
        if not server_cmd:
            err_console.print("[red]error:[/red] no server command provided")
            raise typer.Exit(code=2)
        return server_cmd[0], list(server_cmd[1:])

    def _warn_deprecated(err: Console, **flags: bool) -> None:
        """Emit a one-line stderr deprecation note for each supplied v0.2 --block-* no-op.

        In v0.3 the deterministic tier blocks by default, so the v0.2 enable flags
        are inert (GUARD_PROXY_V3.md §4.5). They are accepted (old scripts keep
        working) but each prints a single deprecation line and changes nothing.
        """
        _names = {
            "block_ansi": "--block-ansi",
            "block_secret_echo": "--block-secret-echo",
            "block_exfil_domain": "--block-exfil-domain",
            "block_list_changed": "--block-list-changed",
            "block_policy": "--block-policy",
            "block_deterministic": "--block-deterministic",
        }
        for key, supplied in flags.items():
            if supplied:
                err.print(
                    f"[yellow]deprecated:[/yellow] {_names[key]} is a no-op in v0.3 "
                    f"(its category blocks by default); see GUARD_PROXY_V3.md §4.5",
                    highlight=False,
                )

    @app.command()
    def guard(
        server_cmd: list[str] = typer.Argument(None, help="MCP server launch argv (e.g. node ./server.js)"),
        url: Optional[str] = typer.Option(None, "--url", help="Upstream Streamable HTTP MCP endpoint"),
        http_token_env: Optional[str] = typer.Option(None, "--http-token-env", help="Environment variable containing the upstream bearer token"),
        http_timeout: float = typer.Option(30.0, "--http-timeout", help="HTTP call deadline in seconds"),
        http_concurrency: int = typer.Option(8, "--http-concurrency", help="Maximum concurrent HTTP calls (1–32)"),
        stdio_zipapp_sha256: Optional[str] = typer.Option(None, "--stdio-zipapp-sha256", help="Verify a self-contained Linux Python zipapp against an independently approved sha256: digest on every launch."),
        supervised_launch: bool = typer.Option(False, "--supervised-launch", help="Require a separately enrolled recorder and lower-privilege tool identity for a contained Linux zipapp."),
        normalizer_image: Optional[str] = typer.Option(None, "--normalizer-image", help="Immutable qualified Linux worker image ID; enables fail-closed universal inspection"),
        lock: Optional[Path] = typer.Option(None, "--lock", help="Arms per-tool precision + tools/list_changed gate"),
        policy_file: Optional[Path] = typer.Option(None, "--policy", help="Arms runtime argument policy (POLICY_MODEL.md)"),
        exfil_denylist: Optional[Path] = typer.Option(None, "--exfil-denylist", help="Org never-callback domains (merged)"),
        inject_phrases: Optional[Path] = typer.Option(None, "--inject-phrases", help="Org exact injection phrases (merged)"),
        no_block_ansi: bool = typer.Option(False, "--no-block-ansi", help="Demote WRD-RES-ANSI to shadow"),
        no_block_secret_echo: bool = typer.Option(False, "--no-block-secret-echo", help="Demote WRD-RES-SECRET-ECHO to shadow"),
        no_block_exfil_domain: bool = typer.Option(False, "--no-block-exfil-domain", help="Demote WRD-RES-EXFIL-DOMAIN to shadow"),
        allow_exfil_domain: bool = typer.Option(False, "--allow-exfil-domain", help="Alias of --no-block-exfil-domain"),
        no_block_exfil_ip_literal: bool = typer.Option(False, "--no-block-exfil-ip-literal", help="Demote WRD-RES-EXFIL-IP-LITERAL to shadow"),
        no_block_exfil_dns_ssrf: bool = typer.Option(False, "--no-block-exfil-dns-ssrf", help="Demote WRD-RES-EXFIL-DNS-SSRF to shadow (disables runtime DNS resolution)"),
        no_block_list_changed: bool = typer.Option(False, "--no-block-list-changed", help="Demote tools/list_changed gate to shadow"),
        no_block_policy: bool = typer.Option(False, "--no-block-policy", help="Demote argument-policy deny to shadow"),
        no_block_deterministic: bool = typer.Option(False, "--no-block-deterministic", help="Demote the WHOLE deterministic tier + both gates"),
        block_inject_phrase: bool = typer.Option(False, "--block-inject-phrase", help="Opt-in block for WRD-RES-INJECT-PHRASE (fuzzy)"),
        block_inject_phrase_only: Optional[Path] = typer.Option(
            None,
            "--block-inject-phrase-only",
            help=(
                "Block ONLY these exact injection phrases (one per line; '#' comments); "
                "every other curated phrase stays monitor-only. Narrower than "
                "--block-inject-phrase (which promotes the whole fuzzy tier). Does NOT "
                "change the rule's tier or default. If --block-inject-phrase is also set, "
                "block-all wins."
            ),
        ),
        block_ansi: bool = typer.Option(False, "--block-ansi", help="DEPRECATED no-op (now default-on)", hidden=True),
        block_secret_echo: bool = typer.Option(False, "--block-secret-echo", help="DEPRECATED no-op", hidden=True),
        block_exfil_domain: bool = typer.Option(False, "--block-exfil-domain", help="DEPRECATED no-op", hidden=True),
        block_list_changed: bool = typer.Option(False, "--block-list-changed", help="DEPRECATED no-op", hidden=True),
        block_policy: bool = typer.Option(False, "--block-policy", help="DEPRECATED no-op", hidden=True),
        block_deterministic: bool = typer.Option(False, "--block-deterministic", help="DEPRECATED no-op", hidden=True),
        redact_secret_echo: bool = typer.Option(False, "--redact-secret-echo", help="Redact secret echoes in place vs error-replace"),
        audit_only: bool = typer.Option(False, "--audit-only", help="Force warnings; disable ALL blocking (highest precedence)"),
        strict: bool = typer.Option(
            False,
            "--strict/--no-strict",
            help=(
                "Fail-CLOSED on internal inspection errors (integrity over availability): "
                "terminate the session non-zero (exit 3) if any tool-result / argument-policy "
                "/ tools-list inspection cannot complete, instead of failing open. This fires on "
                "inspection BUGS and policy CONFIGURATION errors too, not only on malicious inputs "
                "-- any uncompleted inspection ends the session (a false-positive kill is the "
                "deliberate integrity-over-availability trade-off). Default off (fail-open). "
                "Framing/EOF/over-cap stay fail-open in all modes."
            ),
        ),
        strict_frame_cap: bool = typer.Option(
            False,
            "--strict-frame-cap",
            help=(
                "Terminate the session (exit 3) if a server->client result frame exceeds "
                "--max-frame-bytes (closes the padded-frame inspection bypass). Independent "
                "of --strict. Raise --max-frame-bytes for legitimately large results -- that "
                "widens the per-frame memory cap for ALL frames."
            ),
        ),
        sarif: Optional[Path] = typer.Option(None, "--sarif", help="Write a SARIF report on shutdown"),
        json_out: Optional[Path] = typer.Option(None, "--json", help="Write JSONL findings on shutdown"),
        # A split-credential supervised guard has the tool's real UID while the
        # recorder's effective group can access the socket.  Click's default readable
        # check uses the real credentials and would reject that intentional
        # boundary before the recorder can connect.
        evidence_socket: Optional[Path] = typer.Option(None, "--evidence-socket", readable=False, help="Opt in to local encrypted tool evidence on a custodian Unix socket"),
        evidence_service_uid: Optional[int] = typer.Option(None, "--evidence-service-uid", help="Expected evidence custodian UID"),
        evidence_tenant: Optional[str] = typer.Option(None, "--evidence-tenant", help="Exact tenant in the evidence grant manifest"),
        contain_incidents: bool = typer.Option(False, "--contain-incidents", help="Terminate this Linux stdio session on a covered block and preserve encrypted incident evidence"),
        record: Optional[Path] = typer.Option(None, "--record", help="Record observed frames for later inspect"),
        max_frame_bytes: int = typer.Option(8 * 1024 * 1024, "--max-frame-bytes", help="Per-frame memory cap"),
        max_inflight: int = typer.Option(1024, "--max-inflight", help="Request-correlation map bound"),
        quiet: bool = typer.Option(
            False, "--quiet/--no-quiet", "--no-banner",
            help="Suppress the startup posture banner (clean stderr for tooling integrations)",
        ),
        allow_degraded_platform: bool = typer.Option(
            False,
            "--allow-degraded-platform",
            help=(
                "Knowingly run guard on a NON-POSIX platform (EXPERIMENTAL) where the "
                "subprocess-lifecycle guarantees are reduced (process-group isolation, "
                "signal forwarding, orphan-free teardown). Without this flag, guard REFUSES "
                "to start on a non-POSIX platform (exit 2) rather than run with a false sense "
                "of full runtime protection. POSIX platforms ignore this flag entirely. "
                "See GUARD_PROXY_V3.md §3."
            ),
        ),
    ) -> None:
        """Mediate MCP over stdio or a Streamable HTTP upstream."""
        if stdio_zipapp_sha256 is not None and (url is not None or len(server_cmd or []) != 1):
            err_console.print("error: ZIPAPP-PROFILE")
            raise typer.Exit(code=2)
        if supervised_launch and (stdio_zipapp_sha256 is None or not contain_incidents or url is not None):
            err_console.print("error: SUPERVISED-PROFILE")
            raise typer.Exit(code=2)
        local_evidence = None
        if contain_incidents or any(option is not None for option in (
            evidence_socket, evidence_service_uid, evidence_tenant,
        )):
            if (
                any(option is None for option in (evidence_socket, evidence_service_uid, evidence_tenant))
                or any(option is not None for option in (url, record, sarif, json_out, normalizer_image))
                or not 1 <= max_inflight <= 1024 or not 1 <= max_frame_bytes <= 8 * 1024 * 1024
            ):
                err_console.print("error: EVD-OPTIONS")
                raise typer.Exit(code=2)
            from .evidence_key_service import EvidenceKeyServiceError

            try:
                local_evidence = LocalEvidenceCapture(
                    evidence_socket, service_uid=evidence_service_uid, tenant=evidence_tenant,
                    containment=contain_incidents,
                )
            except (OSError, ValueError, EvidenceKeyServiceError):
                err_console.print("error: EVD-REFUSED")
                raise typer.Exit(code=2) from None
        token = None
        if url is None:
            if http_token_env is not None or http_timeout != 30.0 or http_concurrency != 8:
                err_console.print("error: HTTP options require --url")
                raise typer.Exit(code=2)
            command, args = _split(server_cmd)
        else:
            if normalizer_image is not None:
                err_console.print("error: universal normalization is unsupported over Streamable HTTP")
                raise typer.Exit(code=2)
            if server_cmd or is_degraded_platform():
                err_console.print("error: --url requires POSIX stdio and cannot be combined with a server command")
                raise typer.Exit(code=2)
            if http_token_env is not None:
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", http_token_env):
                    token = os.environ.get(http_token_env)
                if not token:
                    err_console.print("error: upstream bearer environment variable is invalid or empty")
                    raise typer.Exit(code=2)
        # Non-POSIX platform gate (GUARD_PROXY_V3.md §3.3): runtime lifecycle
        # guarantees are reduced off-POSIX, so guard must NOT silently run with a
        # false sense of full protection. Emit a LOUD, redacted, structured warning
        # naming each reduced guarantee; then REFUSE (exit 2) unless the operator
        # opted in with --allow-degraded-platform, in which case we proceed AFTER the
        # warning. On POSIX this whole block is inert (is_degraded_platform() is
        # False), so the POSIX path is byte-for-byte unchanged.
        if is_degraded_platform():
            err_console.print(platform_refusal_message(command, args), highlight=False)
            if not allow_degraded_platform:
                err_console.print(
                    "[red]error:[/red] refusing to run guard on a non-POSIX platform without "
                    "--allow-degraded-platform (runtime protection would be degraded; "
                    "see GUARD_PROXY_V3.md §3)",
                    highlight=False,
                )
                raise typer.Exit(code=GUARD_PLATFORM_REFUSE_EXIT)
        _warn_deprecated(
            err_console,
            block_ansi=block_ansi,
            block_secret_echo=block_secret_echo,
            block_exfil_domain=block_exfil_domain,
            block_list_changed=block_list_changed,
            block_policy=block_policy,
            block_deterministic=block_deterministic,
        )
        # --no-block-deterministic demotes the whole tier + both gates (§4.2);
        # --allow-exfil-domain is the sole affirmative alias of --no-block-exfil-domain.
        if normalizer_image is not None and record is not None:
            err_console.print("error: universal mode cannot record uninspected raw frames")
            raise typer.Exit(code=2)
        try:
            _validated_normalizer(normalizer_image)
            _validate_universal_flags(normalizer_image, audit_only, no_block_ansi,
                                      no_block_secret_echo, no_block_exfil_domain,
                                      allow_exfil_domain, no_block_exfil_ip_literal,
                                      no_block_list_changed, no_block_policy, no_block_deterministic)
        except NormalizationError:
            err_console.print("error: NRM-PROFILE")
            raise typer.Exit(code=2) from None
        cfg = GuardConfig(
            normalization_image=normalizer_image,
            stdio_zipapp_sha256=stdio_zipapp_sha256,
            supervised_launch=supervised_launch,
            no_block_ansi=no_block_ansi or no_block_deterministic,
            no_block_secret_echo=no_block_secret_echo or no_block_deterministic,
            no_block_exfil_domain=no_block_exfil_domain or allow_exfil_domain or no_block_deterministic,
            no_block_exfil_ip_literal=no_block_exfil_ip_literal or no_block_deterministic,
            no_block_exfil_dns_ssrf=no_block_exfil_dns_ssrf or no_block_deterministic,
            no_block_list_changed=no_block_list_changed or no_block_deterministic,
            no_block_policy=no_block_policy or no_block_deterministic,
            block_inject_phrase=block_inject_phrase,
            block_inject_phrases_subset=frozenset(
                res_rules.normalize_phrase_text(p) for p in _load_line_list(block_inject_phrase_only)
            ),
            armed_list_changed=lock is not None,
            armed_policy=policy_file is not None,
            redact_secret_echo=redact_secret_echo,
            audit_only=audit_only,
            strict=strict or url is not None or local_evidence is not None,
            strict_frame_cap=strict_frame_cap or url is not None,
            max_frame_bytes=max_frame_bytes,
            max_inflight=max_inflight,
        )

        lock_doc = None
        if lock is not None:
            try:
                lock_doc = read_lock(lock)
            except (FileNotFoundError, ValueError) as exc:
                err_console.print(f"[red]error:[/red] {exc}")
                raise typer.Exit(code=2) from exc

        policy = None
        if policy_file is not None:
            try:
                policy, messages = load_policy(policy_file)
            except PolicyError as exc:
                err_console.print(f"[red]error:[/red] {exc}")
                raise typer.Exit(code=2) from exc
            if any(m.level == "error" for m in messages):
                err_console.print("[red]error:[/red] policy has lint errors; fix them before guarding")
                raise typer.Exit(code=2)

        exfil = res_rules.SEED_EXFIL_DENYLIST + _load_line_list(exfil_denylist)
        phrases = res_rules.SEED_INJECT_PHRASES + _load_line_list(inject_phrases)

        findings_sink: list = []
        record_lines: list[str] = []
        summary_box = {"frames_inspected": 0}
        inject_findings = 0
        report_truncated = False

        def _on_summary(n: int) -> None:
            summary_box["frames_inspected"] = n

        def _on_finding(f) -> None:
            nonlocal inject_findings, report_truncated
            inject_findings += f.rule_id == "WRD-RES-INJECT-PHRASE"
            if url is not None:
                f = replace(f, message=f.message[:1024], snippet=f.snippet[:1024])
                if sarif is not None or json_out is not None:
                    if len(findings_sink) < 1024:
                        findings_sink.append(f)
                    else:
                        report_truncated = True
            elif f.correlation is None or sarif is not None or json_out is not None:
                findings_sink.append(f)
            message = f"[{severity_to_level(f.severity)}] {f.rule_id} {f.action}"
            if f.correlation is None:
                message += f" {f.tool} (id={f.rpc_id})"
            evidence = _catalog_evidence(f)
            err_console.print(f"{message} {evidence}" if evidence else message, highlight=False)

        def _record(direction: str, frame: dict) -> None:
            record_lines.append(json.dumps({"direction": direction, "frame": frame}, ensure_ascii=False))

        def _record_withheld(frame: dict) -> None:
            record_lines[-1] = json.dumps(
                {"direction": "c2s", "frame": frame, "forwarded": False}, ensure_ascii=False
            )

        # Startup posture banner (§4): last stderr before the child's first frame; from resolved `cfg`, names NO server.
        if not quiet and not contain_incidents:
            err_console.print(render_posture_banner(cfg), highlight=False)

        if url is None:
            code = run_guard(
                command,
                args,
                cfg,
                lock=lock_doc,
                policy=policy,
                exfil_denylist=exfil,
                inject_phrases=phrases,
                on_finding=_on_finding if local_evidence is None else None,
                local_evidence=local_evidence,
                record=_record if record is not None else None,
                record_withheld=_record_withheld if record is not None else None,
                on_summary=_on_summary,
            )
        else:
            from .guard_http import run_http_guard
            from .guard_http_trace import HTTPTrace

            state = GuardState(config=cfg, lock=lock_doc, policy=policy,
                               exfil_denylist=exfil, inject_phrases=phrases,
                               on_finding=_on_finding)
            try:
                with HTTPTrace(record) as trace:
                    if record is not None:
                        state.record = trace.frame
                        state.record_withheld = trace.withheld
                    code = run_http_guard(url, token, state,
                                          timeout=http_timeout, concurrency=http_concurrency)
            except OSError:
                err_console.print("error: could not write HTTP guard trace")
                raise typer.Exit(code=2) from None
            _on_summary(state.frames_inspected)
        if report_truncated:
            err_console.print("HTTP guard findings report capped at 1024 entries", highlight=False)
        frames_inspected = summary_box["frames_inspected"]
        summary = run_summary_to_dict(
            frames_inspected=frames_inspected, inject_phrase_findings=inject_findings
        )
        if record is not None and url is None:
            record.write_text("\n".join(record_lines) + ("\n" if record_lines else ""), encoding="utf-8")
        if sarif is not None:
            sarif.write_text(
                result_sarif_to_json(build_result_sarif(findings_sink, frames_inspected=frames_inspected)),
                encoding="utf-8",
            )
        if json_out is not None:
            json_out.write_text(result_findings_to_jsonl(findings_sink, summary=summary), encoding="utf-8")

        raise typer.Exit(code=code)

    @app.command()
    def inspect(
        trace: Path = typer.Argument(..., help="Recorded JSONL trace of a JSON-RPC session"),
        normalizer_image: Optional[str] = typer.Option(None, "--normalizer-image", help="Immutable qualified Linux worker image ID"),
        lock: Optional[Path] = typer.Option(None, "--lock", help="Per-tool precision from a warden.lock"),
        exfil_denylist: Optional[Path] = typer.Option(None, "--exfil-denylist", help="Org never-callback domains (merged)"),
        inject_phrases: Optional[Path] = typer.Option(None, "--inject-phrases", help="Org exact injection phrases (merged)"),
        sarif: Optional[Path] = typer.Option(None, "--sarif", help="Write a SARIF report"),
        json_out: Optional[Path] = typer.Option(None, "--json", help="Write JSONL findings"),
        audit_only: bool = typer.Option(False, "--audit-only", help="Force exit 0 regardless of findings"),
    ) -> None:
        """Run the WRD-RES-* catalog offline over a recorded trace; exit non-zero on BLOCK-tier."""
        try:
            normalization_profile = _validated_normalizer(normalizer_image)
            _validate_universal_flags(normalizer_image, audit_only)
        except NormalizationError:
            err_console.print("error: NRM-PROFILE")
            raise typer.Exit(code=2) from None
        lock_doc = None
        if lock is not None:
            try:
                lock_doc = read_lock(lock)
            except (FileNotFoundError, ValueError) as exc:
                err_console.print(f"[red]error:[/red] {exc}")
                raise typer.Exit(code=2) from exc

        exfil = res_rules.SEED_EXFIL_DENYLIST + _load_line_list(exfil_denylist)
        phrases = res_rules.SEED_INJECT_PHRASES + _load_line_list(inject_phrases)

        stats: dict = {}
        try:
            findings = analyze_trace(
                trace, lock=lock_doc, exfil_denylist=exfil, inject_phrases=phrases, stats=stats,
                normalization_profile=normalization_profile,
            )
        except TraceError as exc:
            err_console.print(f"[red]error:[/red] {exc}")
            raise typer.Exit(code=2) from exc

        frames_inspected = stats.get("frames_inspected", 0)
        inject_findings = sum(1 for f in findings if f.rule_id == "WRD-RES-INJECT-PHRASE")
        summary = run_summary_to_dict(
            frames_inspected=frames_inspected, inject_phrase_findings=inject_findings
        )
        if sarif is not None:
            sarif.write_text(
                result_sarif_to_json(build_result_sarif(findings, frames_inspected=frames_inspected)),
                encoding="utf-8",
            )
        if json_out is not None:
            json_out.write_text(result_findings_to_jsonl(findings, summary=summary), encoding="utf-8")
        else:
            _print_result_findings(console, findings)

        raise typer.Exit(code=exit_code_for(findings, audit_only=audit_only))


def _validated_normalizer(image):
    from .normalization import _profile
    profile = NormalizationProfileV1(image) if image is not None else None
    if profile is not None:
        _profile(profile)
    return profile


def _validate_universal_flags(image, *optouts):
    if image is not None and any(optouts):
        raise NormalizationError("NRM-PROFILE")


def _catalog_evidence(finding: ResultFinding) -> str:
    if finding.correlation is not None:
        match = finding.correlation
        return " | ".join((match.boundary, *(
            f"{item.ordinal} {item.ingress or 'request'} ({', '.join(item.signal_ids) or ', '.join(item.taints)})"
            for item in match.evidence
        )))
    return " | ".join(
        f"{match.rule_id} ({', '.join(match.evidence_ids)})"
        for match in finding.injection_matches
    )


def _print_result_findings(console: Console, findings) -> None:
    """Print result-inspection findings as a rich table."""
    if not findings:
        console.print("[green]OK[/green] no result findings")
        return
    table = Table(title="Result inspection findings")
    for col in ("severity", "tier", "rule", "tool", "message"):
        table.add_column(col)
    for f in findings:
        evidence = _catalog_evidence(f)
        message = f"{f.message}\n{evidence}" if evidence else f.message
        table.add_row(f.severity, f.tier, f.rule_id, f.tool, message)
    console.print(table)
