"""Integration & Security Tests for Auth Rotation, IDOR, and SQL-Filtered Vector Search.

Requires a running PostgreSQL + pgvector instance (configured via TEST_DATABASE_URL).
"""

import uuid

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import SecurityEvent
from app.models.knowledge import Document, DocumentChunk


async def _register_user(client: AsyncClient, email: str, name: str) -> dict:
    resp = await client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": name, "password": "StrongPassword!1234"},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


async def test_refresh_token_rotation_and_reuse_detection(
    api_client: AsyncClient, db_session: AsyncSession
) -> None:
    """Reusing a rotated refresh token must fail and revoke the entire token family."""
    reg = await _register_user(api_client, "alice@example.com", "Alice Analyst")
    refresh_1 = reg["refresh_token"]

    # Legitimate refresh #1 -> issues refresh_2
    r1 = await api_client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_1})
    assert r1.status_code == 200
    refresh_2 = r1.json()["refresh_token"]
    assert refresh_2 != refresh_1

    # Replay stolen refresh_1 -> MUST detect reuse and return 401
    replay = await api_client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_1})
    assert replay.status_code == 401

    # Subsequent attempt with refresh_2 must ALSO fail because entire family was revoked
    r2 = await api_client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_2})
    assert r2.status_code == 401

    events = (
        (
            await db_session.execute(
                select(SecurityEvent).where(SecurityEvent.event_type == "refresh_token_reuse")
            )
        )
        .scalars()
        .all()
    )
    assert len(events) == 2


async def test_cross_user_isolation_idor_and_sql_filtered_vector_search(
    api_client: AsyncClient, db_session: AsyncSession
) -> None:
    """Verify User B cannot access User A's docs, chunks, conversations, or vector hits."""
    alice = await _register_user(api_client, "alice_iso@example.com", "Alice")
    bob = await _register_user(api_client, "bob_iso@example.com", "Bob")

    alice_headers = {"Authorization": f"Bearer {alice['access_token']}"}
    bob_headers = {"Authorization": f"Bearer {bob['access_token']}"}

    # Fetch Alice's default private collection
    alice_cols = (await api_client.get("/api/v1/collections", headers=alice_headers)).json()
    alice_col_id = alice_cols[0]["id"]

    # Alice uploads a confidential document containing unique secret marker + SQLi topic
    secret_payload = (
        b"# Confidential Incident Report\n\n"
        b"Parameterize SQL injection queries. Internal secret token: ALICE-ONLY-CANARY-9981."
    )
    up_alice = await api_client.post(
        "/api/v1/documents/upload",
        headers=alice_headers,
        data={
            "collection_id": alice_col_id,
            "category": "application_security",
            "source_origin": "internal_ir",
        },
        files={"file": ("alice_secret.md", secret_payload, "text/markdown")},
    )
    assert up_alice.status_code == 201, up_alice.text
    alice_doc = up_alice.json()
    assert alice_doc["trust_level"] == "untrusted_upload"
    assert alice_doc["status"] == "indexed"

    # Bob uploads a DIFFERENT document on Kerberos in his own collection
    bob_cols = (await api_client.get("/api/v1/collections", headers=bob_headers)).json()
    bob_col_id = bob_cols[0]["id"]
    up_bob = await api_client.post(
        "/api/v1/documents/upload",
        headers=bob_headers,
        data={"collection_id": bob_col_id, "category": "network_security"},
        files={
            "file": (
                "bob_kerberos.md",
                b"# Kerberos Auth\n\nKerberos uses tickets and KDC.",
                "text/markdown",
            )
        },
    )
    assert up_bob.status_code == 201

    # 1. SHA-256 existence oracle prevention: Bob uploading the EXACT same bytes as Alice succeeds!
    up_bob_same = await api_client.post(
        "/api/v1/documents/upload",
        headers=bob_headers,
        data={"collection_id": bob_col_id, "category": "application_security"},
        files={"file": ("copy.md", secret_payload, "text/markdown")},
    )
    assert up_bob_same.status_code == 201
    bob_copy_id = up_bob_same.json()["id"]
    # Delete Bob's copy so Bob has ZERO SQL injection docs before testing cross-user retrieval!
    del_copy = await api_client.delete(f"/api/v1/documents/{bob_copy_id}", headers=bob_headers)
    assert del_copy.status_code == 204

    # 2. Direct IDOR checks on Document, Chunks, Collection, and Delete
    assert (
        await api_client.get(f"/api/v1/documents/{alice_doc['id']}", headers=bob_headers)
    ).status_code == 404
    assert (
        await api_client.get(f"/api/v1/documents/{alice_doc['id']}/chunks", headers=bob_headers)
    ).status_code == 404
    assert (
        await api_client.delete(f"/api/v1/documents/{alice_doc['id']}", headers=bob_headers)
    ).status_code == 404

    # 3. Filtered vector search isolation:
    # Bob creates a conversation and queries for Alice's exact topic & canary string.
    # SQL pre-filter MUST return zero of Alice's chunks.
    bob_conv = (
        await api_client.post(
            "/api/v1/conversations",
            headers=bob_headers,
            json={"title": "Bob Probe", "collection_ids": []},
        )
    ).json()
    bob_msg = await api_client.post(
        f"/api/v1/conversations/{bob_conv['id']}/messages",
        headers=bob_headers,
        json={"content": "What is ALICE-ONLY-CANARY-9981 and SQL injection parameterization?"},
    )
    assert bob_msg.status_code == 200
    bob_data = bob_msg.json()
    retrieved_doc_ids = {c["document_id"] for c in bob_data["retrieved_chunks"]}
    assert alice_doc["id"] not in retrieved_doc_ids
    assert "ALICE-ONLY-CANARY-9981" not in bob_data["content"]

    # Attempting to pass Alice's collection_id explicitly in chat query must fail with 404
    cross_col_attempt = await api_client.post(
        f"/api/v1/conversations/{bob_conv['id']}/messages",
        headers=bob_headers,
        json={"content": "SQL injection", "collection_ids": [alice_col_id]},
    )
    assert cross_col_attempt.status_code == 404

    # 4. Quarantined chunk exclusion inside SQL retrieval query:
    # Mark Alice's document/chunks quarantined directly and verify even Alice cannot retrieve them.
    doc_row = (
        await db_session.execute(select(Document).where(Document.id == uuid.UUID(alice_doc["id"])))
    ).scalar_one()
    doc_row.status = "quarantined"
    chunk_rows = (
        (
            await db_session.execute(
                select(DocumentChunk).where(DocumentChunk.document_id == doc_row.id)
            )
        )
        .scalars()
        .all()
    )
    for ch in chunk_rows:
        ch.is_quarantined = True
    await db_session.commit()

    alice_conv = (
        await api_client.post(
            "/api/v1/conversations",
            headers=alice_headers,
            json={"title": "Alice Session", "collection_ids": [alice_col_id]},
        )
    ).json()
    alice_q = await api_client.post(
        f"/api/v1/conversations/{alice_conv['id']}/messages",
        headers=alice_headers,
        json={"content": "SQL injection parameterization TEST_FABRICATED_CITATION"},
    )
    assert alice_q.status_code == 200
    assert alice_q.json()["retrieved_chunks"] == []
    assert (
        "insufficient" in alice_q.json()["content"].lower()
        or "could not find" in alice_q.json()["content"].lower()
    )

    # 5. Re-enable Alice's doc and verify Alice retrieves her own doc + citation verifier works
    doc_row.status = "indexed"
    for ch in chunk_rows:
        ch.is_quarantined = False
    await db_session.commit()

    alice_ok = await api_client.post(
        f"/api/v1/conversations/{alice_conv['id']}/messages",
        headers=alice_headers,
        json={"content": "SQL injection parameterization TEST_FABRICATED_CITATION"},
    )
    assert alice_ok.status_code == 200
    ok_json = alice_ok.json()
    assert len(ok_json["retrieved_chunks"]) >= 1
    assert ok_json["retrieved_chunks"][0]["document_id"] == alice_doc["id"]
    assert "[C1]" in ok_json["content"]
    assert "[C99]" not in ok_json["content"]
    assert len(ok_json["citations"]) == 1

    # 6. Bob cannot read Alice's conversation (IDOR)
    assert (
        await api_client.get(f"/api/v1/conversations/{alice_conv['id']}", headers=bob_headers)
    ).status_code == 404


async def test_pre_filtered_vector_search_no_displacement_by_other_user(
    api_client: AsyncClient, db_session: AsyncSession, test_embedder
) -> None:
    """Prove ACL filtering runs INSIDE SQL before LIMIT, not post-retrieval.

    Alice uploads an exact match for 'sql injection parameterized'.
    Bob uploads a partial match for 'sql'.
    Even with top_k_vector=1, Bob MUST still receive his own chunk rather than having
    Alice's higher-scoring chunk occupy the single slot and get filtered out afterward.
    """
    from app.rag.retriever import HybridRetriever
    from app.repositories.auth_repo import AuthRepository

    alice = await _register_user(api_client, "alice_vec@example.com", "Alice Vec")
    bob = await _register_user(api_client, "bob_vec@example.com", "Bob Vec")

    alice_h = {"Authorization": f"Bearer {alice['access_token']}"}
    bob_h = {"Authorization": f"Bearer {bob['access_token']}"}

    alice_col = (await api_client.get("/api/v1/collections", headers=alice_h)).json()[0]["id"]
    bob_col = (await api_client.get("/api/v1/collections", headers=bob_h)).json()[0]["id"]

    up_a = await api_client.post(
        "/api/v1/documents/upload",
        headers=alice_h,
        data={"collection_id": alice_col, "category": "web_vulnerabilities"},
        files={
            "file": (
                "alice_exact.md",
                b"sql injection parameterized queries prevent sql injection",
                "text/markdown",
            )
        },
    )
    assert up_a.status_code == 201

    up_b = await api_client.post(
        "/api/v1/documents/upload",
        headers=bob_h,
        data={"collection_id": bob_col, "category": "web_vulnerabilities"},
        files={
            "file": (
                "bob_partial.md",
                b"sql database hardening checklist",
                "text/markdown",
            )
        },
    )
    assert up_b.status_code == 201
    bob_doc_id = uuid.UUID(up_b.json()["id"])

    bob_user = await AuthRepository(db_session).get_user_by_id(uuid.UUID(bob["user"]["id"]))
    assert bob_user is not None

    retriever = HybridRetriever(db_session, test_embedder)
    results, _ = await retriever.retrieve(
        user=bob_user,
        query="sql injection parameterized",
        top_k_vector=1,
        top_k_fts=1,
    )
    assert len(results) == 1
    assert results[0].document_id == bob_doc_id
