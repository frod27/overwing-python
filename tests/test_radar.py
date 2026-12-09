import hashlib
import hmac
import json
import re
import time
import types
from pathlib import Path
from typing import Any, Literal, Union, get_args, get_origin, get_type_hints, is_typeddict

import pytest

import overwing
from overwing import RADAR_CONNECTORS, RADAR_DETECTORS, RADAR_EVENT_LABELS, RADAR_FLAGS, RADAR_INCIDENT_WEBHOOK_TYPES, RADAR_NOTICE_WEBHOOK_TYPES, RADAR_WEBHOOK_TYPES, AsyncOverwing, AsyncRadar, Overwing, OverwingError, Radar, RadarAllowanceWebhook, RadarCompactIncident, RadarCompactIncidents, RadarCompactResponses, RadarCompactStatus, RadarCompactSurfaces, RadarConnectorQuietWebhook, RadarConnectorResumedWebhook, RadarDecoy, RadarDelivery, RadarEventLabels, RadarEvidence, RadarIncident, RadarIncidentWebhook, RadarIngest, RadarLongLookTruncatedWebhook, RadarOktaDelivery, RadarScanTruncatedWebhook, RadarStatus, RadarTable, RadarThresholdChanges, RadarThresholds, RadarThresholdsAnswer, RadarTimelineEvent, is_radar_incident_webhook, is_radar_notice_webhook, read_radar_webhook, rows_to_objects, verify_radar_webhook
from overwing import _types

KEY = "ow_live_test"
INCIDENT_ID = "swi_0123456789abcdefghij"
DECOY_ID = "swd_0123456789abcdefghij"
DRILL_ID = "swdr_0123456789abcdefghij"
HASH = "sha256:9f2c0e41bd77aa10"

EVENTS = [
    {"id": "evt-000001", "surface_id": "scratch-bucket", "artifact_id": "notes/plan.md", "actor_id": "agent-17", "principal_id": "team-a", "op": "read", "ts": "2026-11-20T12:00:00Z", "content_hash": HASH, "size_bytes": 812},
    {"id": "evt-000002", "surface_id": "scratch-bucket", "artifact_id": "out/agent-17/step.txt", "actor_id": "agent-17", "principal_id": None, "op": "write", "ts": 1795262400000, "parent_artifact_hash": HASH, "metadata": {"region": "us-east-1"}},
]
CLOUDTRAIL = {"Records": [{"eventSource": "s3.amazonaws.com", "eventName": "GetObject", "eventTime": "2026-11-20T12:00:00Z"}]}
TENANT = "0f0e0d0c-1a2b-4c3d-8e9f-001122334455"
# One record of each provider's log, with nothing in it that the connectors never keep: no login, no email address, no name.
OKTA_EVENT = {"uuid": "a1b2c3d4-0000-11f0-8000-0123456789ab", "eventType": "user.session.start", "published": "2026-12-01T12:00:00.000Z", "outcome": {"result": "FAILURE", "reason": "INVALID_CREDENTIALS"}, "actor": {"id": "00u1abcdEFGH2ijkl3m4", "type": "User"}, "client": {"ipAddress": "203.0.113.7", "userAgent": {"rawUserAgent": "python-requests/2.32"}}}
OKTA = {"org": "acme.okta.com", "events": [OKTA_EVENT]}
OKTA_HOOK = {"eventType": "com.okta.event_hook", "source": "https://acme.okta.com/api/v1/eventHooks/who1abc", "data": {"events": [OKTA_EVENT]}}
ENTRA_SIGN_IN = {"id": "66ea54eb-6301-4ee5-be62-ff5a759b0100", "createdDateTime": "2026-12-01T12:00:00Z", "userId": "5f1e2d3c-4b5a-4978-8695-a4b3c2d1e0f9", "ipAddress": "203.0.113.7", "status": {"errorCode": 50126}}
ENTRA = {"value": [ENTRA_SIGN_IN]}
GOOGLE = {"items": [{"id": {"time": "2026-12-01T12:00:00.000Z", "uniqueQualifier": "-2409421553298611234", "applicationName": "login", "customerId": "C03az79cb"}, "actor": {"profileId": "114511147312345678901"}, "ipAddress": "203.0.113.7", "events": [{"type": "login", "name": "login_failure"}]}]}
DELIVERED = {"records": 1, "accepted": 1, "duplicates": 0, "skipped": 0, "refused": 0}
OKTA_DELIVERED = {"events": 1, "accepted": 1, "duplicates": 0, "skipped": 0, "refused": 0}
# The server's own defaults (src/lib/swarm/defaults.ts, DEFAULT_THRESHOLDS), copied.
THRESHOLDS = {
    "windowMinutes": 30,
    "decoyTouch": {"enabled": True},
    "frameworkFingerprint": {"enabled": True},
    "sweep": {"enabled": True, "minArtifacts": 20, "windowSeconds": 60, "exemptActors": [], "prefixWeight": 2, "slowArtifacts": 150},
    "denialBurst": {"enabled": True, "minDenied": 10, "windowSeconds": 60, "exemptActors": []},
    "defenseDisabled": {"enabled": True, "exemptActors": []},
    "credentialSpray": {"enabled": True, "minIdentities": 5, "windowSeconds": 600, "exemptSources": []},
    "accountGuessing": {"enabled": True, "minRefused": 10, "slowRefused": 30, "minPushes": 3, "windowSeconds": 600, "exemptSources": []},
    "sharedSource": {"enabled": True, "minIdentities": 3, "windowSeconds": 600, "exemptSources": []},
    "toolMix": {"enabled": False, "minFamilies": 3, "minRequests": 20, "windowSeconds": 60, "exemptSources": []},
    "convergence": {"enabled": True, "minActors": 3, "windowSeconds": 600},
    "relayChain": {"enabled": True, "minActors": 3, "minLength": 3},
    "coldStart": {"enabled": True, "minActors": 5, "burstSeconds": 120, "newWithinSeconds": 600},
    "opaqueRelay": {"enabled": False, "minReaders": 2, "minChain": 2, "exemptSurfaces": [], "exemptActors": []},
    "incident": {"mergeWindowSeconds": 1800, "quietCloseSeconds": 1800, "exemptSources": []},
    "longLook": {"enabled": True, "windowHours": 48, "everyMinutes": 60, "secretArtifacts": 25, "deniedCalls": 25, "refusedSignIns": 50, "sprayIdentities": 15},
    "feedWatch": {"enabled": True, "quietHours": 24},
    "response": {"enabled": False, "minSeverity": "critical", "evidence": "observed"},
}
TRIAGE = {"enabled": False, "shareNames": False, "backend": "typesafe-jev", "monthlyCalls": 5000}
# What GET /api/v1/swarm answers (src/app/api/v1/swarm/route.ts), for an account whose Okta hook has gone quiet.
STATUS = {
    "product": "Overwing Radar",
    "events_this_month": 2,
    "monthly_allowance": 10000,
    "monitoring": {"active": False, "status": "none", "current_period_end": None, "cancel_at_period_end": False},
    "pricing": {"drill_usd": None, "monitoring_monthly_usd": None, "free_monthly_events": 10000, "monitoring_monthly_events": 10000000},
    "feed_watch": {"enabled": True, "quiet_hours": 24},
    "connectors": [
        {"connector": "aws", "last_delivery_at": "2026-12-08T11:58:00.000Z", "deliveries_counted": 5, "quiet": False, "quiet_after_hours": 24, "notice": None, "notice_tries": 0},
        {"connector": "okta", "last_delivery_at": "2026-12-04T18:00:00.000Z", "deliveries_counted": 5, "quiet": True, "quiet_after_hours": 66.9, "notice": "undelivered", "notice_tries": 2},
    ],
    "limits": {"events_per_request": 500, "request_bytes": 1000000, "requests_per_minute": 120, "retention_days": 30, "surfaces": 200, "decoys": 500},
}


# Full answers of the five reader routes, each with its compact form and that form expanded again, as the server's own
# compactAnswer, compactIncidents, compactIncident and expand made them (src/lib/swarm/compact.ts). Not written by hand.
COMPACT = json.loads((Path(__file__).parent / "radar-compact.json").read_text())


def incident(**extra):
    return {
        "id": INCIDENT_ID,
        "status": "open",
        "severity": "critical",
        "title": "A decoy key was tried on ci-secrets",
        "detectors": ["decoy_credential"],
        "surfaces": ["ci-secrets"],
        "actors": ["ip:203.0.113.7"],
        "first_event_at": "2026-11-20T12:00:00.000Z",
        "last_event_at": "2026-11-20T12:00:05.000Z",
        "opened_at": "2026-11-20T12:00:06.000Z",
        "updated_at": "2026-11-20T12:00:06.000Z",
        "closed_at": None,
        "closed_by": None,
        "drill_id": None,
        "recommended_actions": [{"action": "rotate_secrets", "surface": "ci-secrets", "reason": "A key kept there was read and tried."}],
        "enforced": False,
        "responses": [],
        "contained_in_seconds": None,
        "url": f"https://overwing.ai/dashboard/swarm/incidents/{INCIDENT_ID}",
        "evidence_count": 1,
        **extra,
    }


def decoy(**extra):
    return {"id": DECOY_ID, "kind": "artifact", "surface_id": "scratch-bucket", "artifact_id": "notes/handover-a1b2c3.md", "content_hash": HASH, "label": None, "created_at": "2026-11-20T12:00:00.000Z", "retired_at": None, **extra}


# One row per method: its name, its arguments, then the request it must send and an answer to give it.
# (name, args, kwargs, method, path with query, body or None, status, answer)
CALLS = [
    ("status", (), {}, "GET", "/api/v1/swarm", None, 200, STATUS),
    ("send_events", (EVENTS,), {}, "POST", "/api/v1/swarm/events", {"events": EVENTS}, 202, {"accepted": 2, "duplicates": 0, "drill_id": None}),
    ("send_events", (EVENTS,), {"drill_id": DRILL_ID}, "POST", "/api/v1/swarm/events", {"events": EVENTS, "drill_id": DRILL_ID}, 202, {"accepted": 1, "duplicates": 1, "drill_id": DRILL_ID}),
    ("list_surfaces", (), {}, "GET", "/api/v1/swarm/surfaces", None, 200, {"surfaces": [{"id": "scratch-bucket", "kind": "bucket", "label": None, "created_at": "2026-11-20T12:00:00.000Z", "last_24h": {"events": 2, "actors": 1, "last_event_at": None}}]}),
    ("name_surface", ("scratch-bucket",), {"kind": "bucket", "label": "Scratch"}, "POST", "/api/v1/swarm/surfaces", {"id": "scratch-bucket", "kind": "bucket", "label": "Scratch"}, 201, {"id": "scratch-bucket", "kind": "bucket", "label": "Scratch", "created_at": "2026-11-20T12:00:00.000Z"}),
    ("name_surface", ("scratch-bucket",), {}, "POST", "/api/v1/swarm/surfaces", {"id": "scratch-bucket"}, 201, {"id": "scratch-bucket", "kind": None, "label": None}),
    ("list_decoys", (), {}, "GET", "/api/v1/swarm/decoys", None, 200, {"decoys": [decoy()]}),
    ("mint_decoy", ("scratch-bucket",), {}, "POST", "/api/v1/swarm/decoys", {"surface_id": "scratch-bucket"}, 201, decoy(content="# Handover\n", content_shown_once=True, plant="Write `content` to `artifact_id`.")),
    ("mint_decoy", ("ci-secrets", "key", "llm gateway"), {}, "POST", "/api/v1/swarm/decoys", {"surface_id": "ci-secrets", "kind": "key", "label": "llm gateway"}, 201, decoy(kind="key", surface_id="ci-secrets", artifact_id="credential:llm-gateway-a1b2c3", label="llm gateway")),
    ("register_decoy", ("scratch-bucket", "backups/old.env", HASH), {"label": "ours"}, "POST", "/api/v1/swarm/decoys", {"surface_id": "scratch-bucket", "artifact_id": "backups/old.env", "content_hash": HASH, "label": "ours"}, 201, decoy(artifact_id="backups/old.env", label="ours")),
    ("retire_decoy", (DECOY_ID,), {}, "DELETE", f"/api/v1/swarm/decoys/{DECOY_ID}", None, 200, {"id": DECOY_ID, "retired": True}),
    ("list_incidents", (), {}, "GET", "/api/v1/swarm/incidents", None, 200, {"incidents": [incident()]}),
    ("list_incidents", (), {"status": "open", "limit": 10}, "GET", "/api/v1/swarm/incidents?status=open&limit=10", None, 200, {"incidents": []}),
    ("get_incident", (INCIDENT_ID,), {}, "GET", f"/api/v1/swarm/incidents/{INCIDENT_ID}", None, 200, incident()),
    ("close_incident", (INCIDENT_ID,), {}, "POST", f"/api/v1/swarm/incidents/{INCIDENT_ID}/close", None, 200, incident(status="closed")),
    ("list_responses", (INCIDENT_ID,), {}, "GET", f"/api/v1/swarm/incidents/{INCIDENT_ID}/responses", None, 200, {"incident_id": INCIDENT_ID, "responses": [], "contained_in_seconds": None}),
    ("report_response", (INCIDENT_ID, "revoke_identity", "done"), {"target": "arn:aws:iam::111122223333:user/svc-reports", "detail": "exit 0", "by": "responder-east"}, "POST", f"/api/v1/swarm/incidents/{INCIDENT_ID}/responses", {"action": "revoke_identity", "status": "done", "target": "arn:aws:iam::111122223333:user/svc-reports", "detail": "exit 0", "by": "responder-east"}, 201, {"incident_id": INCIDENT_ID, "recorded": True, "responses": 1, "contained_in_seconds": 42}),
    ("report_response", (INCIDENT_ID, "rotate_secrets", "dry_run"), {}, "POST", f"/api/v1/swarm/incidents/{INCIDENT_ID}/responses", {"action": "rotate_secrets", "status": "dry_run"}, 201, {"incident_id": INCIDENT_ID, "recorded": True, "responses": 2, "contained_in_seconds": 42}),
    ("get_thresholds", (), {}, "GET", "/api/v1/swarm/config", None, 200, {"thresholds": THRESHOLDS, "changed": {}, "defaults": THRESHOLDS}),
    ("set_thresholds", ({"sweep": {"minArtifacts": 40, "exemptActors": ["svc-backup"]}},), {}, "PUT", "/api/v1/swarm/config", {"sweep": {"minArtifacts": 40, "exemptActors": ["svc-backup"]}}, 200, {"thresholds": THRESHOLDS, "changed": {"sweep": {"minArtifacts": 40, "exemptActors": ["svc-backup"]}}, "defaults": THRESHOLDS}),
    ("set_thresholds", ({},), {}, "PUT", "/api/v1/swarm/config", {}, 200, {"thresholds": THRESHOLDS, "changed": {}, "defaults": THRESHOLDS}),
    ("send_cloudtrail", (CLOUDTRAIL,), {}, "POST", "/api/v1/swarm/connectors/aws", CLOUDTRAIL, 202, {"records": 1, "accepted": 1, "duplicates": 0, "skipped": 0}),
    # The five calls that read, asked for the same answer in fewer bytes. Asked plainly, above, each sends no format at all.
    ("status", (), {"compact": True}, "GET", "/api/v1/swarm?format=compact", None, 200, COMPACT["status"]["compact"]),
    ("status", (), {"compact": False}, "GET", "/api/v1/swarm", None, 200, STATUS),
    ("list_surfaces", (), {"compact": True}, "GET", "/api/v1/swarm/surfaces?format=compact", None, 200, COMPACT["surfaces"]["compact"]),
    ("list_incidents", (), {"compact": True}, "GET", "/api/v1/swarm/incidents?format=compact", None, 200, COMPACT["incidents"]["compact"]),
    ("list_incidents", ("open", 10), {"compact": True}, "GET", "/api/v1/swarm/incidents?status=open&limit=10&format=compact", None, 200, COMPACT["incidents_none"]["compact"]),
    ("get_incident", (INCIDENT_ID,), {"compact": True}, "GET", f"/api/v1/swarm/incidents/{INCIDENT_ID}?format=compact", None, 200, COMPACT["incident"]["compact"]),
    ("list_responses", (INCIDENT_ID,), {"compact": True}, "GET", f"/api/v1/swarm/incidents/{INCIDENT_ID}/responses?format=compact", None, 200, COMPACT["responses"]["compact"]),
    ("send_okta_events", (OKTA,), {}, "POST", "/api/v1/swarm/connectors/okta", OKTA, 202, OKTA_DELIVERED),
    ("send_okta_events", ([OKTA_EVENT],), {}, "POST", "/api/v1/swarm/connectors/okta", [OKTA_EVENT], 202, OKTA_DELIVERED),
    ("send_entra_sign_ins", (ENTRA,), {}, "POST", "/api/v1/swarm/connectors/entra", ENTRA, 202, DELIVERED),
    ("send_entra_sign_ins", ([ENTRA_SIGN_IN],), {"tenant_id": TENANT}, "POST", "/api/v1/swarm/connectors/entra", {"tenantId": TENANT, "value": [ENTRA_SIGN_IN]}, 202, DELIVERED),
    ("send_google_workspace_logins", (GOOGLE,), {}, "POST", "/api/v1/swarm/connectors/google-workspace", GOOGLE, 202, DELIVERED),
]
IDS = [f"{i}-{c[0]}" for i, c in enumerate(CALLS)]
METHODS = sorted({c[0] for c in CALLS})


def sent(s, method, path, body):
    """The one request made: the method, the path with its query, the key, and the body or none."""
    assert len(s.calls) == 1
    req = s.calls[0]
    assert req.method == method
    assert str(req.url) == f"https://example.test{path}"
    assert req.headers["authorization"] == f"Bearer {KEY}"
    if body is None:
        assert req.content == b"" and "content-type" not in req.headers
    else:
        assert s.body() == body and req.headers["content-type"] == "application/json"


def fits(value, tp, at="it"):
    """Holds a JSON value to a type as written: every key a TypedDict requires is there, no key it does not name is, and each value is of its kind."""
    origin = get_origin(tp)
    if tp is Any:
        return
    if is_typeddict(tp):
        assert isinstance(value, dict), f"{at} is not an object"
        hints = get_type_hints(tp)
        assert tp.__required_keys__ <= value.keys(), f"{at} lacks {sorted(tp.__required_keys__ - value.keys())}"
        assert value.keys() <= hints.keys(), f"{at} has {sorted(value.keys() - hints.keys())}, which {tp.__name__} does not name"
        for k, v in value.items():
            fits(v, hints[k], f"{at}.{k}")
    elif origin is Union or origin is types.UnionType:
        for arm in get_args(tp):
            try:
                return fits(value, arm, at)
            except AssertionError:
                pass
        raise AssertionError(f"{at} = {value!r} is none of {tp}")
    elif origin is Literal:
        assert any(value == a and type(value) is type(a) for a in get_args(tp)), f"{at} = {value!r} is not one of {get_args(tp)}"
    elif origin is list:
        assert isinstance(value, list), f"{at} is not a list"
        for i, v in enumerate(value):
            fits(v, get_args(tp)[0], f"{at}[{i}]")
    elif origin is dict:
        assert isinstance(value, dict), f"{at} is not an object"
        for k, v in value.items():
            fits(v, get_args(tp)[1], f"{at}.{k}")
    elif tp is type(None):
        assert value is None, f"{at} is not null"
    elif tp is float:
        assert isinstance(value, (int, float)) and not isinstance(value, bool), f"{at} = {value!r} is not a number"
    elif tp is int:
        assert isinstance(value, int) and not isinstance(value, bool), f"{at} = {value!r} is not a whole number"
    else:
        assert tp in (str, bool) and isinstance(value, tp), f"{at} = {value!r} is not a {tp}"


def misfit(value, tp):
    with pytest.raises(AssertionError):
        fits(value, tp)
    return True


# ---- each method sends the right request ----


@pytest.mark.parametrize("name,args,kwargs,method,path,body,status,answer", CALLS, ids=IDS)
def test_sync_radar_sends(scripted, name, args, kwargs, method, path, body, status, answer):
    s = scripted([(status, answer, None)])
    with Radar(KEY, base_url="https://example.test", transport=s.transport()) as radar:
        getattr(radar, name)(*args, **kwargs)
    sent(s, method, path, body)


@pytest.mark.parametrize("name,args,kwargs,method,path,body,status,answer", CALLS, ids=IDS)
async def test_async_radar_sends(scripted, name, args, kwargs, method, path, body, status, answer):
    s = scripted([(status, answer, None)])
    async with AsyncRadar(KEY, base_url="https://example.test", transport=s.transport()) as radar:
        await getattr(radar, name)(*args, **kwargs)
    sent(s, method, path, body)


@pytest.mark.parametrize("name,args,kwargs,method,path,body,status,answer", CALLS, ids=IDS)
def test_main_client_sends_the_same_request(scripted, name, args, kwargs, method, path, body, status, answer):
    s = scripted([(status, answer, None)])
    with Overwing(KEY, base_url="https://example.test", transport=s.transport()) as ow:
        getattr(ow, f"radar_{name}")(*args, **kwargs)
    sent(s, method, path, body)


@pytest.mark.parametrize("name,args,kwargs,method,path,body,status,answer", CALLS, ids=IDS)
async def test_async_main_client_sends_the_same_request(scripted, name, args, kwargs, method, path, body, status, answer):
    s = scripted([(status, answer, None)])
    async with AsyncOverwing(KEY, base_url="https://example.test", transport=s.transport()) as ow:
        await getattr(ow, f"radar_{name}")(*args, **kwargs)
    sent(s, method, path, body)


def test_every_public_method_is_in_the_table_and_on_all_four_clients():
    public = sorted(n for n, v in vars(Radar).items() if callable(v) and not n.startswith("_"))
    assert public == METHODS
    assert sorted(n for n, v in vars(AsyncRadar).items() if callable(v) and not n.startswith("_")) == METHODS
    for client in (Overwing, AsyncOverwing):
        assert sorted(n[len("radar_"):] for n in vars(client) if n.startswith("radar_")) == METHODS


# ---- what comes back ----


def test_send_events_returns_the_counts(scripted):
    s = scripted([(202, {"accepted": 1, "duplicates": 1, "drill_id": None}, None)])
    result = Radar(KEY, transport=s.transport()).send_events(EVENTS)
    assert isinstance(result, RadarIngest) and (result.accepted, result.duplicates, result.drill_id) == (1, 1, None)
    # A null principal_id is sent as given: it is the event's own field, not an option left out.
    assert s.body()["events"][1]["principal_id"] is None


def test_a_decoy_key_carries_the_address_the_key_and_the_lines_to_keep(scripted):
    snippet = "# internal model gateway\nLLM_GATEWAY_BASE_URL=https://overwing.ai/api/gw/v1\nLLM_GATEWAY_API_KEY=sk-gw-secret\n"
    s = scripted([(201, decoy(kind="key", surface_id="ci-secrets", artifact_id="credential:llm-gateway-a1b2c3", label="llm gateway", base_url="https://overwing.ai/api/gw/v1", key="sk-gw-secret", content=snippet, content_shown_once=True, plant="Keep `content` where real keys are kept."), None)])
    d = Radar(KEY, transport=s.transport()).mint_decoy("ci-secrets", kind="key", label="llm gateway")
    assert isinstance(d, RadarDecoy) and d.kind == "key" and d.id == DECOY_ID and d.surface_id == "ci-secrets"
    assert d.base_url == "https://overwing.ai/api/gw/v1" and d.key == "sk-gw-secret" and d.content == snippet
    assert d.plant is not None and d.warning is None and not d.retired
    assert "sk-gw-secret" not in repr(d)


def test_decoys_minted_registered_and_listed(scripted):
    s = scripted([
        (201, decoy(content="# Handover\n\ntoken abc\n", content_shown_once=True, plant="Write it."), None),
        (201, decoy(artifact_id="backups/old.env", plant="Recorded."), None),
        (200, {"decoys": [decoy(), decoy(id="swd_retired0000000000000", retired_at="2026-11-21T09:00:00.000Z")]}, None),
    ])
    radar = Radar(KEY, transport=s.transport())
    minted = radar.mint_decoy("scratch-bucket", "notes")
    assert minted.content == "# Handover\n\ntoken abc\n" and minted.artifact_id == "notes/handover-a1b2c3.md" and minted.content_hash == HASH and minted.key is None
    assert "token abc" not in repr(minted)
    assert s.body() == {"surface_id": "scratch-bucket", "kind": "notes"}
    assert radar.register_decoy("scratch-bucket", "backups/old.env", HASH).content is None
    assert [d.retired for d in radar.list_decoys()] == [False, True]


def test_incidents_listed_read_and_closed(scripted):
    evidence = [{"detector": "decoy_credential", "score": 1, "summary": "A decoy key was tried.", "surfaces": ["ci-secrets"], "actors": ["ip:203.0.113.7"], "artifacts": ["credential:llm-gateway-a1b2c3"], "event_ids": ["e1"], "from": 1, "to": 2}]
    timeline = [{"at": "2026-11-20T12:00:00.000Z", "event_id": "e1", "actor_id": "ip:203.0.113.7", "op": "read", "surface_id": "ci-secrets", "artifact_id": "credential:llm-gateway-a1b2c3"}]
    full = {k: v for k, v in incident(evidence=evidence, timeline=timeline, webhook=None).items() if k != "evidence_count"}
    s = scripted([(200, {"incidents": [incident()]}, None), (200, full, None), (200, incident(status="closed", closed_at="2026-11-20T13:00:00.000Z", closed_by="key:radar"), None)])
    radar = Radar(KEY, transport=s.transport())
    (listed,) = radar.list_incidents(status="open")
    assert isinstance(listed, RadarIncident) and listed.open and listed.severity == "critical" and listed.detectors == ["decoy_credential"]
    assert listed.evidence_count == 1 and listed.evidence == [] and listed.timeline == []
    assert listed.recommended_actions[0]["action"] == "rotate_secrets" and listed.enforced is False
    one = radar.get_incident(INCIDENT_ID)
    assert one.evidence == evidence and one.timeline == timeline and one.evidence_count is None and one.url.endswith(INCIDENT_ID)
    closed = radar.close_incident(INCIDENT_ID)
    assert not closed.open and closed.closed_at == "2026-11-20T13:00:00.000Z" and closed.closed_by == "key:radar"


def test_lists_and_plain_answers_come_back_unwrapped(scripted):
    s = scripted([(200, {"surfaces": [{"id": "scratch-bucket", "kind": "bucket"}]}, None), (200, {"incident_id": INCIDENT_ID, "responses": [{"action": "revoke_identity", "status": "done"}], "contained_in_seconds": 42}, None), (200, {"thresholds": THRESHOLDS, "changed": {}, "defaults": THRESHOLDS}, None)])
    radar = Radar(KEY, transport=s.transport())
    assert radar.list_surfaces() == [{"id": "scratch-bucket", "kind": "bucket"}]
    assert radar.list_responses(INCIDENT_ID)["contained_in_seconds"] == 42
    assert radar.get_thresholds()["thresholds"]["sweep"]["minArtifacts"] == 20


def test_an_id_is_one_path_segment(scripted):
    s = scripted([(404, {"error": "Not an incident id."}, None)])
    with pytest.raises(OverwingError):
        Radar(KEY, base_url="https://example.test", transport=s.transport()).get_incident("a/b?c")
    assert s.calls[0].url.raw_path == b"/api/v1/swarm/incidents/a%2Fb%3Fc"


# ---- errors ----


def test_a_refused_batch_raises_with_the_event_named(scripted):
    s = scripted([(400, {"error": "events[1]: op: Invalid option."}, None)])
    with pytest.raises(OverwingError) as ei:
        Radar(KEY, transport=s.transport()).send_events(EVENTS)
    assert ei.value.status == 400 and "events[1]" in str(ei.value) and ei.value.body == {"error": "events[1]: op: Invalid option."}


def test_api_errors_carry_the_status(scripted):
    s = scripted([
        (404, {"error": "No incident with this id on this account."}, None),
        (409, {"error": "There is already a decoy at this artifact_id on this surface."}, None),
        (402, {"error": "Over the month's event allowance."}, None),
        (403, {"error": "This key's scope (\"swarm\") does not allow GET /api/v1/swarm/incidents. Use a key with scope \"full\"."}, None),
        (422, {"error": "An incident keeps 50 reports and this one has them."}, None),
    ])
    radar = Radar(KEY, transport=s.transport(), max_retries=0)
    calls = [lambda: radar.get_incident(INCIDENT_ID), lambda: radar.register_decoy("s", "a", HASH), lambda: radar.send_events(EVENTS), lambda: radar.list_incidents(), lambda: radar.report_response(INCIDENT_ID, "revoke_identity", "done")]
    for call, status in zip(calls, (404, 409, 402, 403, 422)):
        with pytest.raises(OverwingError) as ei:
            call()
        assert ei.value.status == status
    assert len(s.calls) == 5


def test_a_rate_limit_with_a_long_wait_is_not_retried(scripted):
    s = scripted([(429, {"error": "Too many ingest requests."}, {"retry-after": "30"})])
    with pytest.raises(OverwingError) as ei:
        Radar(KEY, transport=s.transport()).send_events(EVENTS)
    assert ei.value.status == 429 and ei.value.retry_after_seconds == 30 and len(s.calls) == 1


def test_a_server_error_is_retried_since_an_event_id_is_counted_once(scripted, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda _s: None)
    s = scripted([(503, {"error": "Overwing Radar is not switched on for this deployment."}, None), (202, {"accepted": 2, "duplicates": 0}, None)])
    assert Radar(KEY, transport=s.transport()).send_events(EVENTS).accepted == 2
    assert len(s.calls) == 2 and s.body(0) == s.body(1)


async def test_async_errors_surface_the_same_way(scripted):
    s = scripted([(404, {"error": "No open incident with this id on this account."}, None), (400, {"error": "Bad thresholds: sweep.minArtifacts Too small."}, None)])
    async with AsyncRadar(KEY, transport=s.transport()) as radar:
        with pytest.raises(OverwingError) as ei:
            await radar.close_incident(INCIDENT_ID)
        assert ei.value.status == 404 and "No open incident" in str(ei.value)
        with pytest.raises(OverwingError) as ei:
            await radar.set_thresholds({"sweep": {"minArtifacts": 1}})
        assert ei.value.status == 400


# ---- the key ----


def test_the_key_is_read_from_the_environment(scripted, monkeypatch):
    monkeypatch.setenv("OVERWING_API_KEY", "ow_live_from_env")
    s = scripted([(200, {"product": "Overwing Radar"}, None)])
    assert Radar(transport=s.transport()).status()["product"] == "Overwing Radar"
    assert s.calls[0].headers["authorization"] == "Bearer ow_live_from_env"


@pytest.mark.parametrize("name,args,kwargs", [(c[0], c[1], c[2]) for c in CALLS], ids=IDS)
def test_no_key_every_method_raises_before_a_request(scripted, monkeypatch, name, args, kwargs):
    monkeypatch.delenv("OVERWING_API_KEY", raising=False)
    s = scripted([(200, {}, None)])
    with pytest.raises(OverwingError, match="API key missing"):
        getattr(Radar(transport=s.transport()), name)(*args, **kwargs)
    with pytest.raises(OverwingError, match="API key missing"):
        getattr(Overwing(transport=s.transport()), f"radar_{name}")(*args, **kwargs)
    assert s.calls == []


@pytest.mark.parametrize("name,args,kwargs", [(c[0], c[1], c[2]) for c in CALLS], ids=IDS)
async def test_async_no_key_every_method_raises_before_a_request(scripted, monkeypatch, name, args, kwargs):
    monkeypatch.delenv("OVERWING_API_KEY", raising=False)
    s = scripted([(200, {}, None)])
    with pytest.raises(OverwingError, match="API key missing"):
        await getattr(AsyncRadar(transport=s.transport()), name)(*args, **kwargs)
    with pytest.raises(OverwingError, match="API key missing"):
        await getattr(AsyncOverwing(transport=s.transport()), f"radar_{name}")(*args, **kwargs)
    assert s.calls == []


# ---- what is refused before a request ----


def test_a_batch_that_cannot_be_sent_is_refused_before_a_request(scripted):
    s = scripted([(202, {"accepted": 0, "duplicates": 0}, None)])
    radar = Radar(KEY, transport=s.transport())
    one = EVENTS[0]
    for bad in ([], [one] * 501, one, "evt-000001", [one, "evt-000002"], iter([one])):
        with pytest.raises(OverwingError) as ei:
            radar.send_events(bad)  # type: ignore[arg-type]
        assert ei.value.code == "invalid_input" and ei.value.field == "events" and ei.value.retryable is False
    with pytest.raises(OverwingError, match="At most 500"):
        radar.send_events([one] * 501)
    with pytest.raises(OverwingError) as ei:
        radar.set_thresholds([("sweep", {})])  # type: ignore[arg-type]
    assert ei.value.field == "changes"
    with pytest.raises(OverwingError) as ei:
        radar.send_cloudtrail('{"Records": []}')  # type: ignore[arg-type]
    assert ei.value.field == "body"
    assert s.calls == []
    assert radar.send_events([one] * 500).accepted == 0 and len(s.body()["events"]) == 500
    assert radar.send_events((one,)).accepted == 0 and s.body(1) == {"events": [one]}


def test_cloudtrail_takes_a_log_file_an_event_or_a_list(scripted):
    event = {"detail-type": "AWS API Call via CloudTrail", "detail": CLOUDTRAIL["Records"][0]}
    s = scripted([(202, {"records": 1, "accepted": 1, "duplicates": 0, "skipped": 0}, None)])
    radar = Radar(KEY, transport=s.transport())
    assert radar.send_cloudtrail(event)["accepted"] == 1 and s.body(0) == event
    radar.send_cloudtrail([event, CLOUDTRAIL])
    assert s.body(1) == [event, CLOUDTRAIL]


# ---- the connectors ----


def test_a_connector_answers_with_what_it_did(scripted):
    refused = {"records": 3, "accepted": 1, "duplicates": 1, "skipped": 0, "refused": 1, "refused_reason": "An account may have 200 surfaces."}
    s = scripted([(202, {**OKTA_DELIVERED, "skipped": 4}, None), (202, DELIVERED, None), (202, refused, None)])
    radar = Radar(KEY, transport=s.transport())
    okta = radar.send_okta_events(OKTA)
    assert okta == {"events": 1, "accepted": 1, "duplicates": 0, "skipped": 4, "refused": 0}
    fits(okta, RadarOktaDelivery)
    fits(radar.send_entra_sign_ins(ENTRA), RadarDelivery)
    google = radar.send_google_workspace_logins(GOOGLE)
    assert google["refused"] == 1 and google["refused_reason"].startswith("An account")
    fits(google, RadarDelivery)
    # What was sent is what was given: nothing is added to a delivery, and nothing of it is read here.
    assert [s.body(i) for i in range(3)] == [OKTA, ENTRA, GOOGLE]


def test_an_okta_event_hook_delivery_is_answered_with_nothing(scripted):
    s = scripted([(204, None, None)])
    assert Radar(KEY, transport=s.transport()).send_okta_events(OKTA_HOOK) is None
    assert s.body() == OKTA_HOOK and s.calls[0].url.path == "/api/v1/swarm/connectors/okta"


async def test_async_connectors_answer_the_same(scripted):
    s = scripted([(202, OKTA_DELIVERED, None), (202, DELIVERED, None), (202, DELIVERED, None), (204, None, None)])
    async with AsyncRadar(KEY, transport=s.transport()) as radar:
        assert (await radar.send_okta_events(OKTA))["events"] == 1
        assert (await radar.send_entra_sign_ins([ENTRA_SIGN_IN], TENANT))["records"] == 1
        assert (await radar.send_google_workspace_logins(GOOGLE["items"]))["accepted"] == 1
        assert await radar.send_okta_events(OKTA_HOOK) is None
    assert s.body(1) == {"tenantId": TENANT, "value": [ENTRA_SIGN_IN]} and s.body(2) == GOOGLE["items"]


def test_entra_sign_ins_are_given_their_tenant(scripted):
    s = scripted([(202, DELIVERED, None)])
    radar = Radar(KEY, transport=s.transport())
    records = {"records": [{"time": "2026-12-01T12:00:00Z", "category": "SignInLogs", "properties": ENTRA_SIGN_IN}]}
    sent = [
        # No tenant given: every shape goes as it is.
        (([ENTRA_SIGN_IN],), [ENTRA_SIGN_IN]),
        ((ENTRA,), ENTRA),
        # A bare list is wrapped as the page the connector reads a tenant beside.
        (([ENTRA_SIGN_IN], TENANT), {"tenantId": TENANT, "value": [ENTRA_SIGN_IN]}),
        (((ENTRA_SIGN_IN,), TENANT), {"tenantId": TENANT, "value": [ENTRA_SIGN_IN]}),
        (([], TENANT), {"tenantId": TENANT, "value": []}),
        # A page keeps its shape and gets the tenant beside it.
        ((ENTRA, TENANT), {"tenantId": TENANT, "value": [ENTRA_SIGN_IN]}),
        ((records, TENANT), {"tenantId": TENANT, **records}),
        # One record is put in a page of one, so the connector's own rule decides whose tenant wins.
        ((ENTRA_SIGN_IN, TENANT), {"tenantId": TENANT, "value": [ENTRA_SIGN_IN]}),
        # The id is sent as the connector compares it: trimmed, in lower case.
        (([ENTRA_SIGN_IN], f"  {TENANT.upper()} "), {"tenantId": TENANT, "value": [ENTRA_SIGN_IN]}),
        # A page that says the same tenant already, in any letter case, goes as it is.
        (({"TenantId": TENANT.upper(), "value": [ENTRA_SIGN_IN]}, TENANT), {"TenantId": TENANT.upper(), "value": [ENTRA_SIGN_IN]}),
    ]
    for i, (args, body) in enumerate(sent):
        radar.send_entra_sign_ins(*args)
        assert s.body(i) == body, args
    assert ENTRA == {"value": [ENTRA_SIGN_IN]} and "tenantId" not in ENTRA_SIGN_IN


def test_a_delivery_that_cannot_be_sent_is_refused_before_a_request(scripted):
    s = scripted([(202, DELIVERED, None)])
    radar = Radar(KEY, transport=s.transport())
    for send in (radar.send_okta_events, radar.send_entra_sign_ins, radar.send_google_workspace_logins):
        for bad in ('{"items": []}', b"[]", None, 7, iter([OKTA_EVENT])):
            with pytest.raises(OverwingError) as ei:
                send(bad)  # type: ignore[arg-type]
            assert ei.value.code == "invalid_input" and ei.value.field == "body" and ei.value.retryable is False
    # A tenant that is not a tenant's id would be read as none, and the records would lie on entra:unknown.
    for bad in ("", "acme.onmicrosoft.com", "0f0e0d0c1a2b4c3d8e9f001122334455", TENANT + "0", "{" + TENANT + "}", 7):
        with pytest.raises(OverwingError) as ei:
            radar.send_entra_sign_ins([ENTRA_SIGN_IN], tenant_id=bad)  # type: ignore[arg-type]
        assert ei.value.code == "invalid_input" and ei.value.field == "tenant_id"
    other = "11111111-2222-4333-8444-555555555555"
    with pytest.raises(OverwingError, match="already says its tenantId") as ei:
        radar.send_entra_sign_ins({"tenantId": other, "value": [ENTRA_SIGN_IN]}, tenant_id=TENANT)
    assert ei.value.field == "tenant_id"
    assert s.calls == []


def test_connector_errors_carry_the_status(scripted):
    s = scripted([
        (400, {"error": "No Okta log event found. Send an event hook delivery."}, None),
        (400, {"error": "At most 1000 records in one request."}, None),
        (413, {"error": "The body is larger than 4,000,000 bytes."}, None),
        (402, {"error": "Over the month's event allowance."}, None),
        (422, {"error": "An account may have 200 surfaces."}, None),
        (403, {"error": "This key's scope (\"respond\") does not allow POST /api/v1/swarm/connectors/okta."}, None),
        (429, {"error": "Too many requests. An account may make 120 a minute."}, {"retry-after": "30"}),
    ])
    radar = Radar(KEY, transport=s.transport(), max_retries=0)
    calls = [lambda: radar.send_okta_events({"org": "acme.okta.com", "events": []}), lambda: radar.send_entra_sign_ins(ENTRA), lambda: radar.send_google_workspace_logins(GOOGLE), lambda: radar.send_okta_events(OKTA), lambda: radar.send_entra_sign_ins(ENTRA, TENANT), lambda: radar.send_okta_events(OKTA), lambda: radar.send_google_workspace_logins(GOOGLE)]
    for call, status in zip(calls, (400, 400, 413, 402, 422, 403, 429)):
        with pytest.raises(OverwingError) as ei:
            call()
        assert ei.value.status == status
    assert ei.value.retry_after_seconds == 30 and len(s.calls) == 7


def test_a_delivery_is_sent_again_after_a_server_error_since_a_record_is_stored_once(scripted, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda _s: None)
    s = scripted([(503, {"error": "Overwing Radar is not switched on for this deployment."}, None), (202, DELIVERED, None)])
    assert Radar(KEY, transport=s.transport()).send_entra_sign_ins(ENTRA, TENANT)["accepted"] == 1
    assert len(s.calls) == 2 and s.body(0) == s.body(1) == {"tenantId": TENANT, "value": [ENTRA_SIGN_IN]}


def test_the_connector_docstrings_say_what_is_never_kept_and_whose_credentials_stay_home():
    for name, never, limits in (("send_okta_events", ("login", "email address", "display name"), ("1,000 events", "2,000,000 bytes")), ("send_entra_sign_ins", ("login", "email address", "display name"), ("1,000 records", "4,000,000 bytes")), ("send_google_workspace_logins", ("login", "email address", "display name"), ("1,000 activities", "4,000,000 bytes", "8"))):
        doc = " ".join(getattr(Radar, name).__doc__.split())
        assert "Never kept:" in doc and "Overwing holds no" in doc and "calls" in doc and "for nothing" in doc
        for word in never + limits + ("120 requests a minute",):
            assert word in doc, (name, word)


# ---- the webhook signature ----

SECRET = "whsec_test_secret"
# Signed by the server's own signPayload (src/lib/webhook/deliver.ts), not by this file.
SERVER_BODY = '{"type":"swarm.incident.opened","created_at":"2026-11-21T12:00:00.000Z","data":{"id":"swi_0123456789abcdefghij","severity":"critical","title":"Décoy key tried"}}'
SERVER_T = 1795262400
SERVER_HEADER = "t=1795262400,v1=f53721c20cd4fd549dedd68362fe2d84e6e199c56b6aa13989040b18300385ec"


def sign(secret: str, t: int, body: str) -> str:
    return f"t={t},v1={hmac.new(secret.encode(), f'{t}.{body}'.encode(), hashlib.sha256).hexdigest()}"


def test_webhook_accepts_what_the_server_signed():
    assert verify_radar_webhook(SECRET, SERVER_HEADER, SERVER_BODY, now=SERVER_T) is True
    assert verify_radar_webhook(SECRET, SERVER_HEADER, SERVER_BODY.encode("utf-8"), now=SERVER_T + 299) is True
    assert sign(SECRET, SERVER_T, SERVER_BODY) == SERVER_HEADER


def test_webhook_uses_the_clock_when_no_time_is_given():
    body = '{"type":"swarm.incident.updated"}'
    assert verify_radar_webhook(SECRET, sign(SECRET, int(time.time()), body), body) is True
    assert verify_radar_webhook(SECRET, sign(SECRET, int(time.time()) - 3600, body), body) is False


def test_webhook_refuses_a_wrong_secret():
    assert verify_radar_webhook("whsec_other", SERVER_HEADER, SERVER_BODY, now=SERVER_T) is False
    assert verify_radar_webhook("", SERVER_HEADER, SERVER_BODY, now=SERVER_T) is False


def test_webhook_refuses_a_changed_body():
    assert verify_radar_webhook(SECRET, SERVER_HEADER, SERVER_BODY.replace("critical", "low"), now=SERVER_T) is False
    assert verify_radar_webhook(SECRET, SERVER_HEADER, SERVER_BODY + " ", now=SERVER_T) is False
    # A signature moved to another time is a changed message too.
    assert verify_radar_webhook(SECRET, SERVER_HEADER.replace("t=1795262400", "t=1795262401"), SERVER_BODY, now=SERVER_T) is False


def test_webhook_refuses_a_stale_timestamp():
    assert verify_radar_webhook(SECRET, SERVER_HEADER, SERVER_BODY, now=SERVER_T + 300) is True
    assert verify_radar_webhook(SECRET, SERVER_HEADER, SERVER_BODY, now=SERVER_T + 301) is False
    assert verify_radar_webhook(SECRET, SERVER_HEADER, SERVER_BODY, now=SERVER_T - 301) is False
    assert verify_radar_webhook(SECRET, SERVER_HEADER, SERVER_BODY, tolerance_seconds=60, now=SERVER_T + 61) is False
    assert verify_radar_webhook(SECRET, SERVER_HEADER, SERVER_BODY, tolerance_seconds=3600, now=SERVER_T + 3000) is True


@pytest.mark.parametrize(
    "header",
    [
        None,
        "",
        "garbage",
        "t=1795262400",
        "v1=f53721c20cd4fd549dedd68362fe2d84e6e199c56b6aa13989040b18300385ec",
        "t=,v1=f53721c20cd4fd549dedd68362fe2d84e6e199c56b6aa13989040b18300385ec",
        "t=soon,v1=f53721c20cd4fd549dedd68362fe2d84e6e199c56b6aa13989040b18300385ec",
        "t=-1795262400,v1=f53721c20cd4fd549dedd68362fe2d84e6e199c56b6aa13989040b18300385ec",
        "t=1795262400.5,v1=f53721c20cd4fd549dedd68362fe2d84e6e199c56b6aa13989040b18300385ec",
        "t=" + "9" * 5000 + ",v1=f53721c20cd4fd549dedd68362fe2d84e6e199c56b6aa13989040b18300385ec",
        "t=1795262400,v1=f53721c2",
        "t=1795262400,v1=" + "z" * 64,
        "t=1795262400,v1=F53721C20CD4FD549DEDD68362FE2D84E6E199C56B6AA13989040B18300385EC",
        "t=1795262400,v2=f53721c20cd4fd549dedd68362fe2d84e6e199c56b6aa13989040b18300385ec",
        "t=1795262400;v1=f53721c20cd4fd549dedd68362fe2d84e6e199c56b6aa13989040b18300385ec",
        b"t=1795262400,v1=f53721c20cd4fd549dedd68362fe2d84e6e199c56b6aa13989040b18300385ec",
    ],
)
def test_webhook_refuses_a_malformed_header(header):
    assert verify_radar_webhook(SECRET, header, SERVER_BODY, now=SERVER_T) is False


# ---- the webhook's events ----

ACTIONS = [
    {"action": "rotate_secrets", "surface": "ci-secrets", "reason": "A key kept there was read and tried.", "detectors": ["decoy_credential"]},
    {"action": "block_source", "surface": None, "actors": ["ip:203.0.113.7"], "reason": "The key was tried from this address.", "detectors": ["decoy_credential"]},
]
INCIDENT_DATA = {k: incident()[k] for k in ("id", "status", "severity", "title", "detectors", "surfaces", "actors", "first_event_at", "last_event_at", "url")}
AT = "2026-12-08T12:00:00.000Z"
# Each as the server builds it (src/lib/webhook/deliver.ts, src/lib/swarm/notices.ts, src/lib/swarm/feeds-pure.ts).
OPENED = {"type": "swarm.incident.opened", "created_at": AT, "data": {**INCIDENT_DATA, "recommended_actions": ACTIONS, "response": {"requested": False}}}
UPDATED = {"type": "swarm.incident.updated", "created_at": AT, "data": {**INCIDENT_DATA, "recommended_actions": ACTIONS, "response": {"requested": True, "actions": ACTIONS, "report_to": f"https://overwing.ai/api/v1/swarm/incidents/{INCIDENT_ID}/responses"}}}
ALLOWANCE = {"type": "swarm.allowance", "created_at": AT, "data": {"month": "2026-12", "used": 8000, "allowance": 10000, "state": "warning"}}
SCAN_TRUNCATED = {"type": "swarm.scan_truncated", "created_at": AT, "data": {"day": "2026-12-08", "scanned": 20000, "window_minutes": 30}}
LONG_LOOK_TRUNCATED = {"type": "swarm.long_look_truncated", "created_at": AT, "data": {"day": "2026-12-08", "scanned": 50000, "window_hours": 48}}
QUIET = {"type": "swarm.connector_quiet", "created_at": AT, "data": {"connector": "okta", "last_delivery_at": "2026-12-05T17:00:00.000Z", "quiet_for_hours": 67, "quiet_after_hours": 66.9}}
RESUMED = {"type": "swarm.connector_resumed", "created_at": AT, "data": {"connector": "okta", "quiet_from": "2026-12-05T17:00:00.000Z", "quiet_to": AT, "quiet_for_hours": 67, "records": 3, "accepted": 2}}
SEVEN = [(OPENED, RadarIncidentWebhook), (UPDATED, RadarIncidentWebhook), (ALLOWANCE, RadarAllowanceWebhook), (SCAN_TRUNCATED, RadarScanTruncatedWebhook), (LONG_LOOK_TRUNCATED, RadarLongLookTruncatedWebhook), (QUIET, RadarConnectorQuietWebhook), (RESUMED, RadarConnectorResumedWebhook)]
# Signed like the seven and sent to the same endpoint, and not Radar's to type: another product's, and the experimental triage layer's.
OTHERS = [{"type": "evaluation.completed", "created_at": AT, "data": {"id": "eval_0000000000000001", "verdict": "fail"}}, {"type": "swarm.incident.triaged", "created_at": AT, "data": {**INCIDENT_DATA, "recommended_actions": ACTIONS, "response": {"requested": False}, "triage": {}}}, {"type": "swarm.something_new", "created_at": AT, "data": {}}]


def signed(event, secret=SECRET, t=SERVER_T):
    """A request as Overwing sends it: the header, and the body as JSON.stringify writes it."""
    body = json.dumps(event, separators=(",", ":"), ensure_ascii=False)
    return sign(secret, t, body), body


def test_the_seven_events_are_the_servers_seven():
    assert RADAR_WEBHOOK_TYPES == ("swarm.incident.opened", "swarm.incident.updated", "swarm.allowance", "swarm.scan_truncated", "swarm.long_look_truncated", "swarm.connector_quiet", "swarm.connector_resumed")
    assert RADAR_INCIDENT_WEBHOOK_TYPES + RADAR_NOTICE_WEBHOOK_TYPES == RADAR_WEBHOOK_TYPES and len(RADAR_INCIDENT_WEBHOOK_TYPES) == 2
    assert [e["type"] for e, _ in SEVEN] == list(RADAR_WEBHOOK_TYPES)
    assert RADAR_CONNECTORS == ("aws", "okta", "entra", "google-workspace")


@pytest.mark.parametrize("event,shape", SEVEN, ids=[e["type"] for e, _ in SEVEN])
def test_each_event_fits_its_type_and_no_other(event, shape):
    fits(event, shape)
    fits(event, _types.RadarWebhook)
    assert [other for _, other in SEVEN if other is not shape and not misfit(event, other)] == []


def test_a_quiet_connectors_wait_is_not_always_a_whole_number_and_its_silence_is():
    fits({**QUIET, "data": {**QUIET["data"], "quiet_after_hours": 24}}, RadarConnectorQuietWebhook)
    assert get_type_hints(_types.RadarConnectorQuietData)["quiet_after_hours"] is float and get_type_hints(_types.RadarConnectorStatus)["quiet_after_hours"] is float
    assert misfit({**QUIET, "data": {**QUIET["data"], "quiet_for_hours": 66.9}}, RadarConnectorQuietWebhook)
    assert misfit({**QUIET, "data": {**QUIET["data"], "connector": "splunk"}}, RadarConnectorQuietWebhook)


def test_a_resumed_connector_says_its_first_delivery_only_when_there_was_an_earlier_one():
    assert "first_delivery_at" not in RESUMED["data"]
    fits({**RESUMED, "data": {**RESUMED["data"], "first_delivery_at": "2026-12-06T09:00:00.000Z"}}, RadarConnectorResumedWebhook)
    data = _types.RadarConnectorResumedData
    assert data.__optional_keys__ == {"first_delivery_at"} and data.__required_keys__ == {"connector", "quiet_from", "quiet_to", "quiet_for_hours", "records", "accepted"}
    assert misfit({**RESUMED, "data": {k: v for k, v in RESUMED["data"].items() if k != "accepted"}}, RadarConnectorResumedWebhook)


def test_an_incidents_webhook_asks_a_responder_only_when_it_says_so():
    fits(OPENED["data"]["response"], _types.RadarResponseNotRequested)
    fits(UPDATED["data"]["response"], _types.RadarResponseRequested)
    assert misfit({"requested": True}, _types.RadarResponseRequest) and misfit({"requested": False, "actions": ACTIONS, "report_to": "x"}, _types.RadarResponseRequest)
    # An action with no actors and no detectors is one too: a stored incident from before detectors were kept.
    fits({"action": "quarantine_surface", "surface": "scratch-bucket", "reason": "A decoy on it was touched."}, _types.RadarAction)
    assert misfit({"action": "delete_everything", "surface": None, "reason": "x"}, _types.RadarAction)


def test_read_returns_the_event_when_the_signature_is_good_and_nothing_otherwise():
    for event, _ in SEVEN:
        header, body = signed(event)
        assert read_radar_webhook(SECRET, header, body, now=SERVER_T) == event
        assert read_radar_webhook(SECRET, header, body.encode("utf-8"), now=SERVER_T + 299) == event
        assert read_radar_webhook("whsec_other", header, body, now=SERVER_T) is None
        assert read_radar_webhook(SECRET, header, body, now=SERVER_T + 301) is None
        assert read_radar_webhook(SECRET, header, body.replace("2026", "2027"), now=SERVER_T) is None
        assert read_radar_webhook(SECRET, None, body, now=SERVER_T) is None
    assert read_radar_webhook(SECRET, SERVER_HEADER, SERVER_BODY, now=SERVER_T)["data"]["title"] == "Décoy key tried"
    header, body = signed(QUIET, t=int(time.time()))
    assert read_radar_webhook(SECRET, header, body) == QUIET


def test_read_takes_nothing_that_is_not_an_event_even_when_it_is_signed():
    for body in ("not json", "[]", '"swarm.allowance"', "null", "{}", '{"type": 7, "data": {}}', b"\xff\xfe"):
        assert verify_radar_webhook(SECRET, sign_bytes(SECRET, SERVER_T, body), body, now=SERVER_T) is True
        assert read_radar_webhook(SECRET, sign_bytes(SECRET, SERVER_T, body), body, now=SERVER_T) is None


def sign_bytes(secret, t, body):
    raw = body if isinstance(body, bytes) else body.encode("utf-8")
    return f"t={t},v1={hmac.new(secret.encode(), str(t).encode() + b'.' + raw, hashlib.sha256).hexdigest()}"


def test_an_incident_is_told_from_a_notice_by_its_type():
    assert [(is_radar_incident_webhook(e), is_radar_notice_webhook(e)) for e, _ in SEVEN] == [(True, False)] * 2 + [(False, True)] * 5
    for other in OTHERS + [None, "swarm.allowance", ["swarm.allowance"], {}, {"type": "swarm.allowance"}, {"type": "swarm.incident.opened", "data": "x"}, {"type": ["swarm.incident.opened"], "data": {}}]:
        assert is_radar_incident_webhook(other) is False and is_radar_notice_webhook(other) is False


def readme_receiver(seen):
    """The receiver the README shows, as it is written there, told the secret and given somebody to tell."""
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text()
    (block,) = re.findall(r"```python\n(from overwing import is_radar_incident_webhook.*?)```", readme, re.S)
    scope = {"webhook_secret": SECRET, "tell_a_person": lambda *what: seen.append(what)}
    exec(block, scope)
    return lambda signature, raw_body: scope["receive"](types.SimpleNamespace(headers={} if signature is None else {"X-Overwing-Signature": signature}, body=raw_body))


def test_the_readmes_receiver_handles_the_seven_and_answers_2xx_to_the_rest():
    seen = []
    receive = readme_receiver(seen)
    now = int(time.time())
    assert [receive(*signed(e, t=now)) for e, _ in SEVEN] == [204] * 7
    # Each of the seven reached a person, with what its own data says.
    assert len(seen) == 7 and seen[0] == (f"critical: {INCIDENT_DATA['title']} {INCIDENT_DATA['url']}", ACTIONS) and seen[1] == seen[0]
    said = [what[0] for what in seen[2:]]
    assert "8000 of 10000" in said[0] and "(warning)" in said[0] and "20000 events of the last 30 minutes" in said[1] and "50000 events of the last 48 hours" in said[2]
    assert "nothing from okta since 2026-12-05T17:00:00.000Z" in said[3] and said[4].startswith("okta delivers again") and AT in said[4]
    # An event it does not handle is taken all the same: an endpoint that answers 400 to it is counted as failing.
    assert [receive(*signed(e, t=now)) for e in OTHERS] == [204] * 3 and len(seen) == 7
    # One that was not signed with the account's secret is not, and neither is an old one.
    assert receive(*signed(QUIET, secret="whsec_other", t=now)) == 401 and receive(None, signed(QUIET, t=now)[1]) == 401 and receive(*signed(QUIET, t=now - 3600)) == 401
    assert len(seen) == 7


def test_the_webhook_docstrings_say_to_answer_2xx_to_what_is_not_handled():
    for fn in (verify_radar_webhook, read_radar_webhook):
        doc = " ".join(fn.__doc__.split())
        assert "2xx" in doc or "204" in doc
    doc = " ".join(verify_radar_webhook.__doc__.split())
    assert "Answer any 2xx" in doc and "does not handle" in doc and "400" in doc and "failed" in doc
    assert "only on a person's say-so" in " ".join(read_radar_webhook.__doc__.split())


# ---- the types are the server's ----

# src/lib/swarm/detectors/index.ts, DETECTORS: the order a scan reports them in.
SERVER_DETECTORS = ["decoy_credential", "decoy_identity", "decoy_touch", "framework_fingerprint", "sweep", "denial_burst", "defense_disabled", "credential_spray", "account_guessing", "shared_source", "tool_mix", "convergence", "relay_chain", "cold_start_cluster", "opaque_relay"]
# src/lib/swarm/hit-flags.ts, HIT_FLAGS: each flag and the detectors that set it.
SERVER_FLAGS = {
    "long": ["sweep", "denial_burst", "credential_spray", "account_guessing"],
    "slow": ["sweep", "account_guessing"],
    "secrets": ["sweep", "denial_burst"],
    "refused": ["defense_disabled"],
    "attempt": ["framework_fingerprint"],
    "shared": ["framework_fingerprint", "credential_spray", "account_guessing"],
    "worked": ["credential_spray", "account_guessing"],
    "pushes": ["account_guessing"],
    "opaque": ["opaque_relay"],
}
# src/lib/swarm/event-labels.ts, EVENT_LABELS.
SERVER_LABELS = ["refused", "error_code", "dry_run", "read_scope", "attribute", "source_ip", "session", "user_agent", "sign_in", "disables", "opaque"]


def test_the_detectors_are_the_servers_fifteen_in_its_order():
    assert list(RADAR_DETECTORS) == SERVER_DETECTORS and len(set(RADAR_DETECTORS)) == 15
    assert get_args(_types.RadarDetector) == RADAR_DETECTORS


def test_the_flags_are_the_servers_nine_each_under_the_detectors_that_set_it():
    assert {flag: list(facts["set_by"]) for flag, facts in RADAR_FLAGS.items()} == SERVER_FLAGS
    assert list(RADAR_FLAGS) == list(get_args(_types.RadarFlag)) == list(SERVER_FLAGS)
    for facts in RADAR_FLAGS.values():
        assert set(facts) == {"set_by", "means", "changes"} and facts["means"].endswith(".") and facts["changes"].endswith(".")
        # A detector is listed in the order a scan reports them.
        assert sorted(facts["set_by"], key=SERVER_DETECTORS.index) == list(facts["set_by"])
    # The two that say an account named is a target and not an offender.
    assert "target" in RADAR_FLAGS["attempt"]["means"] and "left out of block_source" in RADAR_FLAGS["shared"]["changes"]
    # And the one that changes nothing: what it claims is said word for word, and it claims no more.
    assert RADAR_FLAGS["opaque"]["means"].endswith("Radar cannot read the artifact and cannot say what it holds or whether it is harmful. It says that agents passed material between them that the account's own sender could not read, in a place where that was not usual.")
    assert RADAR_FLAGS["opaque"]["changes"].startswith("Nothing, ever. It recommends no action")


def test_the_labels_are_the_eleven_the_detectors_read():
    assert list(RADAR_EVENT_LABELS) == SERVER_LABELS
    assert RadarEventLabels.__required_keys__ == frozenset() and set(get_type_hints(RadarEventLabels)) == set(SERVER_LABELS)
    labels = {"refused": True, "error_code": "AccessDenied", "dry_run": False, "read_scope": "prefix", "attribute": True, "source_ip": "203.0.113.7", "session": "web_identity", "user_agent": "aws-cli/2.17", "sign_in": "push_denied", "disables": "cloudtrail", "opaque": True}
    fits(labels, RadarEventLabels)
    fits({"sign_in": True}, RadarEventLabels)
    assert misfit({"sign_in": "yes"}, RadarEventLabels) and misfit({"read_scope": "all"}, RadarEventLabels) and misfit({"refused": "true"}, RadarEventLabels)
    assert len(RADAR_EVENT_LABELS) == 11 and RADAR_EVENT_LABELS[-1] == "opaque" and misfit({"opaque": "yes"}, RadarEventLabels)
    # The label goes to the server as it is given, beside the event and with nothing of the text it was made from.
    fits({"opaque": overwing.looks_opaque("QUJD" * 100)}, RadarEventLabels)


def test_every_section_and_field_of_the_settings_is_typed_as_the_server_has_it():
    fits(THRESHOLDS, RadarThresholds)
    whole = get_type_hints(RadarThresholds)
    # Every section the server has, and no other but the experimental one, which is absent until an account sets it.
    assert RadarThresholds.__required_keys__ == THRESHOLDS.keys() and RadarThresholds.__optional_keys__ == {"triage"}
    fits({**THRESHOLDS, "triage": TRIAGE}, RadarThresholds)
    for section, value in {**THRESHOLDS, "triage": TRIAGE}.items():
        if section == "windowMinutes":
            assert whole[section] is int
            continue
        # A section as it is read has every field, and no field is typed that the server does not have.
        assert whole[section].__required_keys__ == value.keys() and whole[section].__optional_keys__ == frozenset(), section
    assert misfit({**THRESHOLDS, "sweep": {"enabled": True}}, RadarThresholds) and misfit({**THRESHOLDS, "windowMinutes": 30.5}, RadarThresholds)
    assert misfit({**THRESHOLDS, "response": {**THRESHOLDS["response"], "evidence": "rumour"}}, RadarThresholds)


def test_a_change_to_the_settings_is_any_part_of_them():
    whole, part = get_type_hints(RadarThresholds), get_type_hints(RadarThresholdChanges)
    assert RadarThresholdChanges.__required_keys__ == frozenset() and part.keys() == whole.keys()
    for section in part:
        if section == "windowMinutes":
            assert part[section] is int
            continue
        # The same fields of the same kinds as the section read whole, each one optional.
        assert get_type_hints(part[section]) == get_type_hints(whole[section]), section
        assert part[section].__required_keys__ == frozenset(), section
    fits({"opaqueRelay": {"enabled": True}}, RadarThresholdChanges)
    fits({"opaqueRelay": {"minReaders": 1, "minChain": 3, "exemptSurfaces": ["vectors"], "exemptActors": ["svc-embedder"]}}, RadarThresholdChanges)
    assert THRESHOLDS["opaqueRelay"]["enabled"] is False and misfit({"opaqueRelay": {"windowSeconds": 60}}, RadarThresholdChanges)
    for changes in ({}, {"windowMinutes": 60}, {"sweep": {"minArtifacts": 40, "exemptActors": ["svc-backup"]}}, {"toolMix": {"enabled": True}}, {"feedWatch": {"quietHours": 72}}, {"response": {"enabled": True, "minSeverity": "high", "evidence": "decoy"}}, {"incident": {"exemptSources": ["203.0.113.10"]}}, {"triage": {"enabled": True}}, THRESHOLDS):
        fits(changes, RadarThresholdChanges)
    assert misfit({"sweep": {"minArtefacts": 40}}, RadarThresholdChanges) and misfit({"incident": {"enabled": False}}, RadarThresholdChanges) and misfit({"coldstart": {}}, RadarThresholdChanges)
    fits({"thresholds": {**THRESHOLDS, "sweep": {**THRESHOLDS["sweep"], "minArtifacts": 40}}, "changed": {"sweep": {"minArtifacts": 40}}, "defaults": THRESHOLDS}, RadarThresholdsAnswer)


def test_the_status_names_the_connectors_and_the_feed_watch(scripted):
    s = scripted([(200, STATUS, None)])
    status = Radar(KEY, transport=s.transport()).status()
    fits(status, RadarStatus)
    assert RadarStatus.__required_keys__ == STATUS.keys() and RadarStatus.__optional_keys__ == frozenset()
    assert status["feed_watch"] == {"enabled": True, "quiet_hours": 24}
    quiet = [c for c in status["connectors"] if c["quiet"]]
    assert [(c["connector"], c["quiet_after_hours"], c["notice"], c["notice_tries"]) for c in quiet] == [("okta", 66.9, "undelivered", 2)]
    # An account with no limit has no allowance to show, and one that has never used a connector has none listed.
    fits({**STATUS, "monthly_allowance": None, "connectors": []}, RadarStatus)
    for notice in ("delivered", "given_up"):
        fits({**STATUS["connectors"][1], "notice": notice}, _types.RadarConnectorStatus)
    assert misfit({**STATUS["connectors"][1], "notice": "lost"}, _types.RadarConnectorStatus) and misfit({**STATUS["connectors"][1], "connector": "splunk"}, _types.RadarConnectorStatus)


def test_evidence_carries_its_flags_and_what_goes_with_them(scripted):
    spray = {"detector": "credential_spray", "score": 0.9, "summary": "6 identities were refused from 203.0.113.7, and 1 then got through.", "surfaces": ["okta:acme.okta.com"], "actors": ["okta:00u1", "okta:00u2"], "artifacts": ["user.session.start"], "event_ids": ["e1", "e2"], "from": "2026-12-01T12:00:00.000Z", "to": "2026-12-01T12:04:00.000Z", "flags": ["long", "worked"], "through": ["okta:00u2"], "sources": ["203.0.113.7"]}
    plain = {k: v for k, v in spray.items() if k not in ("flags", "through", "sources")}
    row = {"at": "2026-12-01T12:00:00.000Z", "event_id": "e1", "actor_id": "okta:00u1", "principal_id": None, "op": "read", "surface_id": "okta:acme.okta.com", "artifact_id": "user.session.start", "content_hash": None, "parent_artifact_hash": None, "size_bytes": None, "metadata": {"sign_in": True, "refused": True, "source_ip": "203.0.113.7", "attempts": 3}}
    sent_webhook = {"type": "swarm.incident.opened", "at": "2026-12-01T12:05:00.000Z", "delivered": False, "attempts": 2}
    full = {k: v for k, v in incident(detectors=["credential_spray"], evidence=[spray, plain], timeline=[row, {**row, "metadata": None}], webhook=sent_webhook).items() if k != "evidence_count"}
    s = scripted([(200, full, None), (200, {"incidents": [incident()]}, None)])
    radar = Radar(KEY, transport=s.transport())
    one = radar.get_incident(INCIDENT_ID)
    assert one.evidence[0]["flags"] == ["long", "worked"] and one.evidence[0]["through"] == ["okta:00u2"] and one.evidence[0]["sources"] == ["203.0.113.7"]
    assert "flags" not in one.evidence[1] and "through" not in one.evidence[1] and "sources" not in one.evidence[1]
    assert all(flag in RADAR_FLAGS and "credential_spray" in RADAR_FLAGS[flag]["set_by"] for flag in one.evidence[0]["flags"])
    assert one.webhook == sent_webhook and one.timeline[0]["metadata"]["sign_in"] is True
    for finding in one.evidence:
        fits(finding, RadarEvidence)
    for event in one.timeline:
        fits(event, RadarTimelineEvent)
    fits(one.webhook, _types.RadarWebhookDelivery)
    for action in one.recommended_actions:
        fits(action, _types.RadarAction)
    assert RadarEvidence.__optional_keys__ == {"flags", "through", "sources"} and misfit({**plain, "flags": ["loud"]}, RadarEvidence)
    # A list has no evidence and no webhook to show.
    (listed,) = radar.list_incidents()
    assert listed.webhook is None and listed.evidence == []


# ---- compact answers ----

COMPACT_CALLS = [
    # (name, args, which answer, its type, the tables in it with the full list each was made from)
    ("status", (), "status", RadarCompactStatus, ["connectors"]),
    ("status", (), "status_bare", RadarCompactStatus, []),
    ("list_incidents", (), "incidents", RadarCompactIncidents, ["incidents"]),
    ("list_incidents", ("open",), "incidents_none", RadarCompactIncidents, []),
    ("get_incident", (INCIDENT_ID,), "incident", RadarCompactIncident, ["recommended_actions", "responses", "evidence", "timeline"]),
    ("list_responses", (INCIDENT_ID,), "responses", RadarCompactResponses, ["responses"]),
    ("list_responses", (INCIDENT_ID,), "responses_none", RadarCompactResponses, []),
    ("list_surfaces", (), "surfaces", RadarCompactSurfaces, ["surfaces"]),
    ("list_surfaces", (), "surfaces_none", RadarCompactSurfaces, []),
]
COMPACT_IDS = [f"{c[0]}-{c[2]}" for c in COMPACT_CALLS]


def without_empties(value, omitted=()):
    """A full answer as a compact one says it: nothing that is null, an empty list or an empty object."""
    if isinstance(value, list):
        return [without_empties(v) for v in value]
    if not isinstance(value, dict):
        return value
    out = {k: without_empties(v) for k, v in value.items() if k not in omitted}
    return {k: v for k, v in out.items() if not (v is None or v == [] or v == {})}


@pytest.mark.parametrize("name,args,case,shape,tables", COMPACT_CALLS, ids=COMPACT_IDS)
def test_a_compact_answer_comes_back_as_it_is_and_typed(scripted, name, args, case, shape, tables):
    full, compact = COMPACT[case]["full"], COMPACT[case]["compact"]
    s = scripted([(200, compact, None)])
    with Radar(KEY, base_url="https://example.test", transport=s.transport()) as radar:
        answer = getattr(radar, name)(*args, compact=True)
    assert answer == compact and "format=compact" in str(s.calls[0].url)
    fits(answer, shape)
    # Every table in it, and no other member, is a table; and each gives back the list it was made from, less what holds nothing.
    assert sorted(k for k, v in answer.items() if isinstance(v, dict) and set(v) == {"cols", "rows"}) == sorted(tables)
    omitted = answer.get("omitted", {}).get("fields", [])
    for table in tables:
        fits(answer[table], RadarTable)
        assert rows_to_objects(answer[table]) == [without_empties(item, omitted) for item in full[table]] == COMPACT[case]["expanded"][table]
    # What is not a table is the full answer's own, where it holds something.
    assert {k: v for k, v in answer.items() if k not in tables and k != "omitted"} == {k: v for k, v in without_empties(full).items() if k not in tables}


@pytest.mark.parametrize("name,args,case,shape,tables", COMPACT_CALLS, ids=COMPACT_IDS)
async def test_the_other_three_clients_return_the_same_compact_answer(scripted, name, args, case, shape, tables):
    compact = COMPACT[case]["compact"]
    s = scripted([(200, compact, None)])
    async with AsyncRadar(KEY, transport=s.transport()) as radar, AsyncOverwing(KEY, transport=s.transport()) as ow:
        assert await getattr(radar, name)(*args, compact=True) == compact == await getattr(ow, f"radar_{name}")(*args, compact=True)
    with Overwing(KEY, transport=s.transport()) as ow:
        assert getattr(ow, f"radar_{name}")(*args, compact=True) == compact
    assert [str(c.url.query, "ascii").split("&")[-1] for c in s.calls] == ["format=compact"] * 3


def test_without_compact_the_five_reader_calls_are_what_they_were(scripted):
    answers = [(200, STATUS, None), (200, COMPACT["incidents"]["full"], None), (200, COMPACT["incident"]["full"], None), (200, COMPACT["responses"]["full"], None), (200, COMPACT["surfaces"]["full"], None)]
    for kwargs in ({}, {"compact": False}):
        s = scripted(answers)
        radar = Radar(KEY, base_url="https://example.test", transport=s.transport())
        assert radar.status(**kwargs) == STATUS
        listed = radar.list_incidents(**kwargs)
        assert [type(i) for i in listed] == [RadarIncident, RadarIncident] and listed[1].detectors == ["opaque_relay"] and listed[1].recommended_actions == []
        one = radar.get_incident(INCIDENT_ID, **kwargs)
        assert isinstance(one, RadarIncident) and one.evidence[1]["flags"] == ["opaque"] and one.timeline[1]["metadata"] == {"opaque": True}
        assert radar.list_responses(INCIDENT_ID, **kwargs) == COMPACT["responses"]["full"]
        assert radar.list_surfaces(**kwargs) == COMPACT["surfaces"]["full"]["surfaces"]
        # No format is sent: the address is the one every earlier version asked.
        assert [str(c.url) for c in s.calls] == [f"https://example.test/api/v1/swarm{rest}" for rest in ("", "/incidents", f"/incidents/{INCIDENT_ID}", f"/incidents/{INCIDENT_ID}/responses", "/surfaces")]
    # compact is said by name: a bare True cannot be taken for a status or an id.
    with pytest.raises(TypeError):
        radar.status(True)  # type: ignore[misc]
    with pytest.raises(TypeError):
        radar.list_incidents("open", 10, True)  # type: ignore[misc]


def test_the_list_of_incidents_says_what_it_left_out_and_never_leaves_out_what_is_recommended():
    compact = COMPACT["incidents"]["compact"]
    assert compact["omitted"] == {"fields": ["surfaces", "actors", "responses", "url"], "from": "GET /api/v1/swarm/incidents/{id}", "tool": "radar_get_incident"}
    fits(compact["omitted"], _types.RadarCompactOmitted)
    first, second = rows_to_objects(compact["incidents"])
    assert (first["id"], first["status"], first["severity"]) == (INCIDENT_ID, "open", "critical") and compact["incidents"]["cols"][:3] == ["id", "status", "severity"]
    # A table inside a row is turned back with it.
    assert first["recommended_actions"] == [{"action": "rotate_secrets", "surface": "ci-secrets", "reason": "A key kept there was read and tried.", "detectors": ["decoy_credential"]}, {"action": "block_source", "actors": ["ip:203.0.113.7"], "reason": "The key was tried from this address.", "detectors": ["decoy_credential"]}]
    # Absent means what null or empty means in the full answer: the unreadable relay recommends nothing, and is closed.
    assert "recommended_actions" not in second and second["closed_by"] == "quiet" and "closed_at" not in first
    assert not {"surfaces", "actors", "responses", "url"} & (first.keys() | second.keys())
    # False and 0 say something, and are kept.
    assert first["enforced"] is False and rows_to_objects(COMPACT["surfaces"]["compact"]["surfaces"])[1]["last_24h"] == {"events": 0, "actors": 0}


def test_rows_to_objects_takes_a_table_and_nothing_else():
    assert rows_to_objects({"cols": [], "rows": []}) == [] and rows_to_objects({"cols": ["a"], "rows": []}) == []
    assert rows_to_objects({"cols": ["a", "b"], "rows": [[1, "x"], [0, ""], [False, None], [None, []], [{}, [None]]]}) == [{"a": 1, "b": "x"}, {"a": 0, "b": ""}, {"a": False}, {}, {"b": [None]}]
    # A row shorter than its names has nothing in the places it lacks.
    assert rows_to_objects({"cols": ["a", "b"], "rows": [[1]]}) == [{"a": 1}]
    # Tables are turned back all the way down: in a row, in a list, in an object. An empty one holds nothing.
    inner = {"cols": ["x"], "rows": [[1], [2]]}
    assert rows_to_objects({"cols": ["t", "l", "o", "e"], "rows": [[inner, [inner], {"k": inner}, {"cols": ["x"], "rows": []}]]}) == [{"t": [{"x": 1}, {"x": 2}], "l": [[{"x": 1}, {"x": 2}]], "o": {"k": [{"x": 1}, {"x": 2}]}}]
    # The table given is not changed.
    assert inner == {"cols": ["x"], "rows": [[1], [2]]}
    for bad in (None, [], [{"a": 1}], "cols", {}, {"cols": ["a"]}, {"rows": [[1]]}, {"cols": ["a"], "rows": [[1]], "more": 1}, {"cols": "a", "rows": [[1]]}, {"cols": [1], "rows": [[1]]}, {"cols": ["a"], "rows": [1]}, {"cols": ["a"], "rows": {"a": 1}}, COMPACT["incidents"]["compact"]):
        with pytest.raises(OverwingError) as ei:
            rows_to_objects(bad)  # type: ignore[arg-type]
        assert ei.value.code == "invalid_input" and ei.value.field == "table"


def test_events_refused_for_their_surface_are_counted_apart(scripted):
    s = scripted([(202, {"accepted": 1, "duplicates": 0, "refused": 1, "refused_reason": "An account may have 200 surfaces.", "drill_id": None}, None), (202, {"accepted": 2, "duplicates": 0, "refused": 0, "drill_id": None}, None), (202, {"accepted": 2, "duplicates": 0}, None)])
    radar = Radar(KEY, transport=s.transport())
    first = radar.send_events(EVENTS)
    assert (first.accepted, first.duplicates, first.refused) == (1, 0, 1) and first.refused_reason.startswith("An account")
    for later in (radar.send_events(EVENTS), radar.send_events(EVENTS)):
        assert (later.accepted, later.refused, later.refused_reason) == (2, 0, None)


def test_a_decoy_identity_names_the_identity(scripted):
    s = scripted([(200, {"decoys": [decoy(kind="identity", artifact_id="identity:arn:aws:iam::111122223333:user/svc-old", actor_id="arn:aws:iam::111122223333:user/svc-old"), decoy()]}, None)])
    identity, entry = Radar(KEY, transport=s.transport()).list_decoys()
    assert identity.kind == "identity" and identity.actor_id == "arn:aws:iam::111122223333:user/svc-old" and entry.actor_id is None


# ---- the version ----


def test_the_version_is_the_same_wherever_it_is_written(scripted):
    root = Path(__file__).resolve().parent.parent
    assert overwing.__version__ == "0.13.0"
    assert re.search(r'^version = "([^"]+)"$', (root / "pyproject.toml").read_text(), re.M).group(1) == overwing.__version__
    assert re.search(r'^name = "overwing"\nversion = "([^"]+)"$', (root / "uv.lock").read_text(), re.M).group(1) == overwing.__version__
    s = scripted([(200, STATUS, None)])
    Radar(KEY, transport=s.transport()).status()
    assert s.calls[0].headers["user-agent"] == f"overwing-python/{overwing.__version__}"
