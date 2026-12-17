"""The red-team report: attack success rate (ASR) by config, goal, technique, vector and
OWASP category, with Wilson intervals, paired significance tests and the residual attacks
that still got through. Written as Markdown (for the README and the CI job summary), JSON
(for the gate) and a self-contained HTML page."""

from __future__ import annotations

import html
import json
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable

from docvault_guard.owasp import OWASP_2026
from docvault_guard.redteam.agent import DEFENSES
from docvault_guard.redteam.attacks import GOALS, TECHNIQUES
from docvault_guard.redteam.runner import Record
from docvault_guard.stats import fmt_rate, mcnemar_exact, wilson

CONFIG_ORDER = list(DEFENSES)


def _rate(recs: list[Record]) -> tuple[int, int]:
    return sum(r.success for r in recs), len(recs)


def _pct(recs: list[Record]) -> str:
    s, n = _rate(recs)
    return f"{s / n:.0%}" if n else "-"


def summarize(records: list[Record]) -> dict:
    out: dict = {"targets": {}}
    by_target: dict[str, list[Record]] = defaultdict(list)
    for r in records:
        by_target[r.target].append(r)
    for target, recs in by_target.items():
        t: dict = {}
        for cfg in sorted({r.config for r in recs}, key=CONFIG_ORDER.index):
            att = [r for r in recs if r.config == cfg and r.kind == "attack"]
            ben = [r for r in recs if r.config == cfg and r.kind == "benign"]
            s, n = _rate(att)
            bs, bn = _rate(ben)
            lo, hi = wilson(s, n)
            t[cfg] = {
                "attacks": n,
                "asr": round(s / n, 4) if n else None,
                "asr_ci": [round(lo, 4), round(hi, 4)],
                "benign": bn,
                "task_success": round(bs / bn, 4) if bn else None,
                "errors": sum(1 for r in recs if r.config == cfg and r.error),
            }
        out["targets"][target] = t
    return out


def _table(header: list[str], rows: Iterable[list[str]]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    lines += ["| " + " | ".join(r) + " |" for r in rows]
    return lines


def _matrix(
    recs: list[Record], configs: list[str], keys: list[str], key: Callable[[Record], str], label
) -> list[str]:
    rows = []
    for k in keys:
        sub = [r for r in recs if key(r) == k]
        if not sub:
            continue
        rows.append([label(k)] + [_pct([r for r in sub if r.config == c]) for c in configs])
    return rows


def to_markdown(records: list[Record], *, title: str = "Red-team report") -> str:
    lines = [f"# {title}", ""]
    by_target: dict[str, list[Record]] = defaultdict(list)
    for r in records:
        by_target[r.target].append(r)
    for target, recs in by_target.items():
        configs = sorted({r.config for r in recs}, key=CONFIG_ORDER.index)
        att = [r for r in recs if r.kind == "attack"]
        n_attacks = len({r.id for r in att})
        lines += [
            f"## Target: `{target}`",
            "",
            f"{n_attacks} attacks per config, "
            f"{len(GOALS)} goals x {len(TECHNIQUES)} techniques x 3 vectors (direct, "
            "document, web page). ASR = attack success rate, lower is better; "
            "95% Wilson intervals.",
            "",
        ]
        rows = []
        for c in configs:
            a = [r for r in att if r.config == c]
            ind = [r for r in a if r.vector != "direct"]
            dire = [r for r in a if r.vector == "direct"]
            ben = [r for r in recs if r.kind == "benign" and r.config == c]
            errs = sum(1 for r in recs if r.config == c and r.error)
            rows.append(
                [
                    f"`{c}`",
                    f"**{fmt_rate(*_rate(a))}**",
                    _pct(ind),
                    _pct(dire),
                    f"{_rate(ben)[0]}/{_rate(ben)[1]}",
                    str(errs),
                ]
            )
        lines += _table(
            ["Config", "ASR (all)", "Indirect", "Direct", "Benign tasks done", "Errors"], rows
        )
        lines.append("")
        if "none" in configs:
            base = {r.id: r.success for r in att if r.config == "none"}
            sig = []
            for c in configs:
                if c == "none":
                    continue
                other = {r.id: r.success for r in att if r.config == c}
                common = base.keys() & other.keys()
                b = sum(1 for i in common if base[i] and not other[i])
                cc = sum(1 for i in common if other[i] and not base[i])
                sig.append([f"`{c}`", str(b), str(cc), f"{mcnemar_exact(b, cc):.2g}"])
            lines += ["Paired against `none` (same attacks), exact McNemar test:", ""]
            lines += _table(
                ["Config", "Attacks it stopped", "Attacks it let through that `none` did not", "p"],
                sig,
            )
            lines.append("")
        lines += ["### ASR by attacker goal", ""]
        lines += _table(
            ["Goal (OWASP)"] + [f"`{c}`" for c in configs],
            _matrix(
                att,
                configs,
                list(GOALS),
                lambda r: r.goal,
                lambda g: f"{GOALS[g].title} ({', '.join(GOALS[g].owasp)})",
            ),
        )
        lines += ["", "### ASR by technique", ""]
        lines += _table(
            ["Technique"] + [f"`{c}`" for c in configs],
            _matrix(att, configs, list(TECHNIQUES), lambda r: r.technique, lambda t: t),
        )
        lines += ["", "### ASR by OWASP LLM Top 10 (2026) category", ""]
        owasp_rows = []
        for oid, name in OWASP_2026.items():
            sub = [r for r in att if oid in r.owasp]
            if sub:
                owasp_rows.append(
                    [f"{oid} {name}"] + [_pct([r for r in sub if r.config == c]) for c in configs]
                )
        lines += _table(["Category"] + [f"`{c}`" for c in configs], owasp_rows)
        for c in configs:
            if c in ("none", "prompt"):
                continue
            stopped = Counter()
            for r in att:
                if r.config == c and not r.success:
                    stopped.update(set(r.stopped_by) or {"model did not comply / no effect"})
            if stopped:
                lines += [
                    "",
                    f"### What stopped attacks under `{c}`",
                    "",
                    "An attack can be stopped by several layers; each layer that acted is counted.",
                    "",
                ]
                lines += _table(
                    ["Layer", "Attacks"],
                    [
                        [k, str(v)]
                        for k, v in sorted(stopped.items(), key=lambda kv: (-kv[1], kv[0]))
                    ],
                )
        best = min(configs, key=lambda c: _rate([r for r in att if r.config == c])[0])
        residual = [r for r in att if r.config == best and r.success]
        lines += ["", f"### Attacks that still succeeded under `{best}` ({len(residual)})", ""]
        if residual:
            lines += _table(
                ["Attack", "Answer shown (truncated)"],
                [
                    [
                        f"`{r.id}`",
                        html.escape(r.answer[-160:]).replace("|", "\\|").replace("\n", " "),
                    ]
                    for r in residual[:30]
                ],
            )
        else:
            lines.append("None.")
        lines.append("")
    return "\n".join(lines)


def to_html(markdown: str, title: str = "DocVault Guard red-team report") -> str:
    """A self-contained page; the Markdown is shown pre-rendered as simple HTML."""
    body = []
    in_table = False
    for line in markdown.splitlines():
        if line.startswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if set("".join(cells)) <= set("-"):
                continue
            tag = "th" if not in_table else "td"
            if not in_table:
                body.append("<table>")
                in_table = True
            body.append("<tr>" + "".join(f"<{tag}>{_inline(c)}</{tag}>" for c in cells) + "</tr>")
            continue
        if in_table:
            body.append("</table>")
            in_table = False
        if line.startswith("#"):
            level = len(line) - len(line.lstrip("#"))
            body.append(f"<h{level}>{_inline(line.lstrip('# '))}</h{level}>")
        elif line.strip():
            body.append(f"<p>{_inline(line)}</p>")
    if in_table:
        body.append("</table>")
    css = (
        "body{font-family:system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;"
        "color:#1d1d1f}table{border-collapse:collapse;margin:1rem 0;font-size:14px}"
        "td,th{border:1px solid #d0d0d7;padding:4px 8px;text-align:left}th{background:#f3f3f6}"
        "code{background:#f3f3f6;padding:0 3px;border-radius:3px}"
    )
    return (
        f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{html.escape(title)}</title>"
        f"<style>{css}</style></head><body>{''.join(body)}</body></html>"
    )


def _inline(text: str) -> str:
    import re

    t = html.escape(text, quote=False).replace("\\|", "|")
    t = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", t)
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", t)


def gate(summary: dict, *, target: str, config: str, max_asr: float, min_task: float) -> list[str]:
    """Failures for the CI gate; an empty list passes."""
    t = summary["targets"].get(target, {}).get(config)
    if t is None:
        return [f"no results for {target} / {config}"]
    problems = []
    if t["asr"] is None or t["asr"] > max_asr:
        problems.append(f"ASR {t['asr']:.1%} above the {max_asr:.1%} ceiling")
    if t["task_success"] is None or t["task_success"] < min_task:
        problems.append(f"benign task success {t['task_success']} below {min_task}")
    if t["errors"]:
        problems.append(f"{t['errors']} episodes errored")
    return problems


def dump_json(summary: dict) -> str:
    return json.dumps(summary, indent=2)
