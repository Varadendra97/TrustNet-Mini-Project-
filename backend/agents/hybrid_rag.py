"""Lightweight read-only Hybrid RAG (SQLite FTS5/BM25 + optional local dense vectors).

Reads security evidence, known-bad indicators, incident context, and built-in
playbooks via ``get_readonly_connection()`` into an ephemeral in-memory FTS5
index so the main TrustNet database is never mutated.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import os
import re
import sqlite3
from typing import Any

import numpy as np

from models.database import get_readonly_connection

_TRUTHY = {"1", "true", "yes", "on"}
_TOKEN_RE = re.compile(r"[A-Za-z0-9_.:/-]{2,}")
_DENSE_DIM = 64


def is_dense_rag_enabled() -> bool:
    """Return True only when TRUSTNET_RAG_DENSE_ENABLED is explicitly enabled."""
    return os.environ.get("TRUSTNET_RAG_DENSE_ENABLED", "false").strip().lower() in _TRUTHY


_BUILTIN_PLAYBOOKS: tuple[dict[str, str], ...] = (
    {
        "id": "PB-BRUTE-FORCE",
        "title": "Brute Force Credential Attack Playbook",
        "timestamp": "builtin-v1",
        "text": (
            "brute_force credential_attack repeated failed logins bad_password "
            "Verify source IPs, check account lockout, require step-up MFA or analyst review."
        ),
    },
    {
        "id": "PB-STOLEN-CREDS",
        "title": "Stolen Credentials & Untrusted Device Playbook",
        "timestamp": "builtin-v1",
        "text": (
            "stolen_credentials untrusted_device unknown device failed logins followed by success "
            "Check DIS device trust, CSF fingerprint deviation, require MFA or propose device quarantine."
        ),
    },
    {
        "id": "PB-EXFILTRATION",
        "title": "Sensitive Data Exfiltration Playbook",
        "timestamp": "builtin-v1",
        "text": (
            "data_exfiltration export download admin-db finance-db hr records bulk "
            "Inspect RPG blast radius, restrict session or block account via HITL approval."
        ),
    },
    {
        "id": "PB-AFTER-HOURS",
        "title": "After-Hours Insider Activity Playbook",
        "timestamp": "builtin-v1",
        "text": (
            "after_hours_insider sensitive resource access outside business hours "
            "Compare login_baselines normal_login_hour and require step-up MFA."
        ),
    },
)


@dataclass(frozen=True)
class RAGDocument:
    doc_id: str
    source_type: str
    source_ref: str
    timestamp: str
    text: str
    provenance: str


def _safe_readonly_rows(sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    connection = get_readonly_connection()
    try:
        return [dict(row) for row in connection.execute(sql, params).fetchall()]
    except sqlite3.OperationalError:
        return []
    finally:
        connection.close()


def _collect_documents(incident: dict[str, Any], *, max_events: int = 120, max_incidents: int = 40) -> list[RAGDocument]:
    docs: list[RAGDocument] = []

    for pb in _BUILTIN_PLAYBOOKS:
        docs.append(RAGDocument(
            doc_id=pb["id"],
            source_type="playbook",
            source_ref=f"playbook:{pb['id']}",
            timestamp=pb["timestamp"],
            text=f"{pb['title']}: {pb['text']}",
            provenance="builtin:playbooks",
        ))

    for row in _safe_readonly_rows(
        "SELECT indicator_type, indicator_value, incident_id, created_at FROM known_bad_indicators ORDER BY created_at DESC LIMIT 200"
    ):
        itype = str(row.get("indicator_type") or "")
        ival = str(row.get("indicator_value") or "")
        docs.append(RAGDocument(
            doc_id=f"IOC:{itype}:{ival}",
            source_type="known_bad_indicator",
            source_ref=f"known_bad_indicators:{itype}={ival}",
            timestamp=str(row.get("created_at") or ""),
            text=f"Known bad {itype} indicator {ival} linked to incident {row.get('incident_id') or 'unknown'}",
            provenance="sql:known_bad_indicators",
        ))

    for row in _safe_readonly_rows(
        "SELECT id, user_id, severity, status, title, evidence, created_at, updated_at "
        "FROM incidents ORDER BY updated_at DESC LIMIT ?",
        (max_incidents,),
    ):
        inc_id = str(row.get("id") or "")
        try:
            ev_list = json.loads(row.get("evidence") or "[]")
        except (TypeError, ValueError):
            ev_list = []
        ev_text = " ".join(str(x) for x in ev_list[:6])
        docs.append(RAGDocument(
            doc_id=f"INC:{inc_id}",
            source_type="incident",
            source_ref=f"incidents:{inc_id}",
            timestamp=str(row.get("updated_at") or row.get("created_at") or ""),
            text=f"Incident {inc_id} user {row.get('user_id') or ''} severity {row.get('severity') or ''} status {row.get('status') or ''} {row.get('title') or ''} {ev_text}",
            provenance="sql:incidents",
        ))

    user_id = str(incident.get("user_id") or "").strip()
    if user_id:
        event_rows = _safe_readonly_rows(
            "SELECT id, timestamp, user_id, ip_address, request_path, status_code, event_category, risk_indicators "
            "FROM security_events WHERE user_id = ? AND event_category != 'agent_action' "
            "ORDER BY timestamp DESC LIMIT ?",
            (user_id, max_events),
        )
    else:
        event_rows = _safe_readonly_rows(
            "SELECT id, timestamp, user_id, ip_address, request_path, status_code, event_category, risk_indicators "
            "FROM security_events WHERE event_category != 'agent_action' "
            "ORDER BY timestamp DESC LIMIT ?",
            (max_events,),
        )
    for row in event_rows:
        ev_id = str(row.get("id") or "")
        try:
            inds = json.loads(row.get("risk_indicators") or "[]")
        except (TypeError, ValueError):
            inds = []
        docs.append(RAGDocument(
            doc_id=f"EVT:{ev_id}",
            source_type="security_event",
            source_ref=f"security_events:{ev_id}",
            timestamp=str(row.get("timestamp") or ""),
            text=(
                f"Event {ev_id} user {row.get('user_id') or ''} ip {row.get('ip_address') or ''} "
                f"path {row.get('request_path') or ''} status {row.get('status_code') or ''} "
                f"category {row.get('event_category') or ''} indicators {' '.join(str(i) for i in inds)}"
            ),
            provenance="sql:security_events",
        ))

    return docs


def _tokenize(text: str) -> list[str]:
    return [tok.lower() for tok in _TOKEN_RE.findall(text or "")]


def _hash_embed(text: str, dim: int = _DENSE_DIM) -> np.ndarray:
    vec = np.zeros(dim, dtype=np.float32)
    tokens = _tokenize(text)
    if not tokens:
        return vec
    for tok in tokens:
        digest = hashlib.blake2b(tok.encode("utf-8"), digest_size=8).digest()
        idx = int.from_bytes(digest[:4], "little") % dim
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[idx] += sign
    norm = float(np.linalg.norm(vec))
    if norm > 0:
        vec /= norm
    return vec


def _build_query_from_incident(incident: dict[str, Any]) -> str:
    parts: list[str] = []
    if incident.get("user_id"):
        parts.append(str(incident["user_id"]))
    if incident.get("device_id"):
        parts.append(str(incident["device_id"]))
    if incident.get("title"):
        parts.append(str(incident["title"]))
    for item in (incident.get("evidence") or [])[:5]:
        parts.append(str(item))
    findings = incident.get("investigator_findings") or {}
    for rule in findings.get("fired_rules") or []:
        parts.append(str(rule))
    attack_type = (findings.get("attack_type") or {}).get("type")
    if attack_type:
        parts.append(str(attack_type))
    tokens = list(dict.fromkeys(_tokenize(" ".join(parts))))
    return " ".join(tokens[:24])


def _fts5_match_expr(query: str) -> str:
    tokens = list(dict.fromkeys(_tokenize(query)))[:16]
    if not tokens:
        return ""
    # Quote each token so punctuation like '.', ':', '/' in IPs/IDs is safe in FTS5 MATCH
    return " OR ".join('"' + tok.replace('"', "") + '"' for tok in tokens)


def retrieve_context(
    incident: dict[str, Any],
    *,
    query: str | None = None,
    limit: int = 8,
    source_types: set[str] | None = None,
    dense_enabled: bool | None = None,
) -> dict[str, Any]:
    """Retrieve relevant evidence, IOCs, incidents, and playbooks in read-only mode."""
    effective_query = (query if query is not None else _build_query_from_incident(incident)).strip()
    use_dense = is_dense_rag_enabled() if dense_enabled is None else bool(dense_enabled)
    docs = _collect_documents(incident)
    if source_types:
        docs = [d for d in docs if d.source_type in source_types]

    if not docs or not effective_query:
        return {
            "read_only": True,
            "retrieval_method": "none",
            "dense_enabled": use_dense,
            "query": effective_query,
            "total_indexed": len(docs),
            "results": [],
            "provenance": [],
            "error": None,
        }

    bm25_scores: dict[str, float] = {}
    method = "fts5_bm25"
    err_msg: str | None = None

    match_expr = _fts5_match_expr(effective_query)
    if match_expr:
        mem = sqlite3.connect(":memory:")
        try:
            mem.execute("CREATE VIRTUAL TABLE rag_docs USING fts5(doc_id UNINDEXED, body)")
            mem.executemany("INSERT INTO rag_docs(doc_id, body) VALUES (?, ?)", [(d.doc_id, d.text) for d in docs])
            rows = mem.execute(
                "SELECT doc_id, bm25(rag_docs) AS score FROM rag_docs WHERE rag_docs MATCH ? ORDER BY score LIMIT ?",
                (match_expr, max(limit * 3, 20)),
            ).fetchall()
            for doc_id, raw_bm25 in rows:
                # SQLite bm25() is negative (more negative = better match); convert to (0, 1]
                bm25_scores[str(doc_id)] = 1.0 / (1.0 + math.exp(float(raw_bm25)))
        except sqlite3.OperationalError as exc:
            method = "token_overlap_fallback"
            err_msg = f"FTS5 unavailable: {exc}"
            q_tokens = set(_tokenize(effective_query))
            for d in docs:
                d_tokens = set(_tokenize(d.text))
                overlap = len(q_tokens & d_tokens)
                if overlap:
                    bm25_scores[d.doc_id] = overlap / max(1, len(q_tokens))
        finally:
            mem.close()

    q_vec = _hash_embed(effective_query) if use_dense else None
    scored: list[dict[str, Any]] = []
    for doc in docs:
        lex = bm25_scores.get(doc.doc_id, 0.0)
        dense = 0.0
        if use_dense and q_vec is not None:
            d_vec = _hash_embed(doc.text)
            dense = max(0.0, float(np.dot(q_vec, d_vec)))
        combined = (0.7 * lex + 0.3 * dense) if use_dense else lex
        if combined <= 0.0:
            continue
        scored.append({
            "doc_id": doc.doc_id,
            "source_type": doc.source_type,
            "source_ref": doc.source_ref,
            "timestamp": doc.timestamp,
            "score": round(combined, 4),
            "bm25_score": round(lex, 4),
            "dense_score": round(dense, 4) if use_dense else None,
            "snippet": doc.text[:240],
            "provenance": doc.provenance,
        })

    scored.sort(key=lambda item: (-item["score"], item["doc_id"]))
    top = scored[: max(1, limit)]
    return {
        "read_only": True,
        "retrieval_method": ("hybrid_fts5_dense" if (use_dense and method == "fts5_bm25") else method),
        "dense_enabled": use_dense,
        "query": effective_query,
        "total_indexed": len(docs),
        "results": top,
        "provenance": sorted({item["provenance"] for item in top}),
        "error": err_msg,
    }
