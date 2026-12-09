"""Overwing Radar: agents acting together on a shared store, and one stolen login behaving like a machine. Radar recommends; it changes nothing on your systems."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from typing import Any, Mapping, Sequence, TypeGuard, Union

import httpx

from ._errors import OverwingError
from ._http import AsyncHTTP, SyncHTTP, compact, query, segment
from ._types import RADAR_INCIDENT_WEBHOOK_TYPES, RADAR_NOTICE_WEBHOOK_TYPES, RadarDecoy, RadarDelivery, RadarIncident, RadarIncidentWebhook, RadarIngest, RadarNoticeWebhook, RadarOktaDelivery, RadarStatus, RadarThresholdsAnswer

_STATUS = "/api/v1/swarm"
_EVENTS = "/api/v1/swarm/events"
_SURFACES = "/api/v1/swarm/surfaces"
_DECOYS = "/api/v1/swarm/decoys"
_INCIDENTS = "/api/v1/swarm/incidents"
_CONFIG = "/api/v1/swarm/config"
_AWS = "/api/v1/swarm/connectors/aws"
_OKTA = "/api/v1/swarm/connectors/okta"
_ENTRA = "/api/v1/swarm/connectors/entra"
_GOOGLE = "/api/v1/swarm/connectors/google-workspace"
_NO_KEY = "Overwing API key missing. Every Radar call needs one: pass api_key= or set OVERWING_API_KEY. A key is free: Overwing.signup(). A key of scope \"swarm\" can send events and deliveries to the connectors, and nothing else. A key of scope \"respond\" can report a response, and nothing else."

#: The most events one `send_events` call may carry. A batch is taken whole or not at all, so a longer one is yours to split.
MAX_EVENTS = 500

#: What `send_cloudtrail` takes: a CloudTrail log file ({"Records": [...]}), an EventBridge event, or a list of either.
CloudTrailBody = Union[Mapping[str, Any], Sequence[Any]]
#: What `send_okta_events` takes: a forwarder's events with their org said once beside them ({"org": "<host>", "events": [...]}),
#: an event hook delivery, an EventBridge event from Okta log streaming, one System Log event, or a list of any of these.
OktaBody = Union[Mapping[str, Any], Sequence[Any]]
#: What `send_entra_sign_ins` takes: Microsoft Graph's answer ({"value": [...]}), diagnostic records ({"records": [...]}),
#: rows of the SigninLogs table, one record, or a list of any of these.
EntraBody = Union[Mapping[str, Any], Sequence[Any]]
#: What `send_google_workspace_logins` takes: the answer of activities.list for the login application ({"items": [...]}),
#: one activity, or a list of either.
GoogleWorkspaceBody = Union[Mapping[str, Any], Sequence[Any]]

_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _invalid(field: str, why: str) -> OverwingError:
    return OverwingError(why, code="invalid_input", field=field, retryable=False)


def require_key(token: str | None) -> None:
    if token is None:
        raise OverwingError(_NO_KEY)


def events_body(events: Sequence[Mapping[str, Any]], drill_id: str | None) -> dict[str, Any]:
    if isinstance(events, (str, bytes, Mapping)) or not isinstance(events, Sequence):
        raise _invalid("events", "events must be a list of events: [{\"id\": ..., \"surface_id\": ..., \"artifact_id\": ..., \"actor_id\": ..., \"op\": ..., \"ts\": ...}]")
    if len(events) == 0:
        raise _invalid("events", "events is empty. Send at least one event.")
    if len(events) > MAX_EVENTS:
        raise _invalid("events", f"At most {MAX_EVENTS} events in one request; this one has {len(events)}. A batch is taken whole or not at all, so split it and send each part.")
    for i, e in enumerate(events):
        if not isinstance(e, Mapping):
            raise _invalid("events", f"events[{i}] must be a mapping, not a {type(e).__name__}")
    return compact({"events": [dict(e) for e in events], "drill_id": drill_id})


def surface_body(surface_id: str, kind: str | None, label: str | None) -> dict[str, Any]:
    return compact({"id": surface_id, "kind": kind, "label": label})


def mint_body(surface_id: str, kind: str | None, label: str | None) -> dict[str, Any]:
    return compact({"surface_id": surface_id, "kind": kind, "label": label})


def register_body(surface_id: str, artifact_id: str, content_hash: str, label: str | None) -> dict[str, Any]:
    return compact({"surface_id": surface_id, "artifact_id": artifact_id, "content_hash": content_hash, "label": label})


def response_body(action: str, status: str, target: str | None, detail: str | None, by: str | None) -> dict[str, Any]:
    return compact({"action": action, "status": status, "target": target, "detail": detail, "by": by})


def thresholds_body(changes: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(changes, Mapping):
        raise _invalid("changes", "changes must be a mapping: {\"sweep\": {\"minArtifacts\": 40}}. An empty one restores every default.")
    return dict(changes)


def cloudtrail_body(body: CloudTrailBody) -> Any:
    if isinstance(body, Mapping):
        return dict(body)
    if isinstance(body, (str, bytes)) or not isinstance(body, Sequence):
        raise _invalid("body", "body must be the parsed JSON: a CloudTrail log file ({\"Records\": [...]}), an EventBridge event, or a list of either.")
    return list(body)


def _parsed(body: Any, shapes: str) -> Any:
    if isinstance(body, Mapping):
        return dict(body)
    if isinstance(body, (str, bytes)) or not isinstance(body, Sequence):
        raise _invalid("body", f"body must be the parsed JSON: {shapes}.")
    return list(body)


def _is_list(v: Any) -> bool:
    return isinstance(v, Sequence) and not isinstance(v, (str, bytes))


def okta_body(body: OktaBody) -> Any:
    return _parsed(body, "a forwarder's events with their org beside them ({\"org\": \"<host>\", \"events\": [...]}), an event hook delivery, an EventBridge event with a log event in `detail`, one log event, or a list of these")


def entra_body(body: EntraBody, tenant_id: str | None) -> Any:
    sent = _parsed(body, "Microsoft Graph's answer ({\"value\": [...]}), diagnostic records ({\"records\": [...]}), rows of the SigninLogs table, one record, or a list of these")
    if tenant_id is None:
        return sent
    tenant = tenant_id.strip().lower() if isinstance(tenant_id, str) else ""
    if not _GUID.fullmatch(tenant):
        raise _invalid("tenant_id", "tenant_id must be the tenant's id, written as 8-4-4-4-12 hexadecimal digits. The connector reads no other form: the records would lie on entra:unknown.")
    if isinstance(sent, list):
        return {"tenantId": tenant, "value": sent}
    if not (_is_list(sent.get("value")) or _is_list(sent.get("records"))):
        # One record: the tenant is said beside it, and the connector gives it to the record unless the record names its own.
        return {"tenantId": tenant, "value": [sent]}
    said = [v for k, v in sent.items() if isinstance(k, str) and k.lower() == "tenantid"]
    if not said:
        return {"tenantId": tenant, **sent}
    if any(not isinstance(v, str) or v.strip().lower() != tenant for v in said):
        raise _invalid("tenant_id", "body already says its tenantId, and it is not this one. Send one of the two.")
    return sent


def google_body(body: GoogleWorkspaceBody) -> Any:
    return _parsed(body, "the answer of activities.list for the login application ({\"items\": [...]}), one activity, or a list of these")


def decoy_path(decoy_id: str) -> str:
    return f"{_DECOYS}/{segment(decoy_id)}"


def incidents_path(status: str | None, limit: int | None) -> str:
    return _INCIDENTS + query({"status": status, "limit": limit})


def incident_path(incident_id: str) -> str:
    return f"{_INCIDENTS}/{segment(incident_id)}"


def close_path(incident_id: str) -> str:
    return f"{_INCIDENTS}/{segment(incident_id)}/close"


def responses_path(incident_id: str) -> str:
    return f"{_INCIDENTS}/{segment(incident_id)}/responses"


def verify_radar_webhook(secret: str, signature_header: str | None, raw_body: str | bytes, tolerance_seconds: float = 300, now: float | None = None) -> bool:
    """True when a webhook request was signed with your webhook secret and is recent. Anything else is False: do not act on it.

    Overwing sends `X-Overwing-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256 of "t.body">`. Pass the header's
    value and the body exactly as it arrived, before any JSON parsing. A request whose `t` is more than
    `tolerance_seconds` from `now` (unix seconds; the clock when left out) is refused, so a captured request
    cannot be sent again later. Every Overwing webhook is signed this way, not only Radar's.

        if not verify_radar_webhook(secret, request.headers.get("X-Overwing-Signature"), request.body):
            return 401

    Answer any 2xx, within five seconds, to every request that passes, including an event your receiver does
    not handle. Radar sends seven events to the one endpoint (`RADAR_WEBHOOK_TYPES`): two about incidents and
    five notices about the account itself. An endpoint that answers 400 to the notices loses them. Most are
    sent once and not again. A notice that a connector went quiet is counted as failed: it is tried again
    only after a day, two, four and then a week, and given up on after five tries.
    `read_radar_webhook` does this check and returns the event.
    """
    if not secret or not isinstance(signature_header, str):
        return False
    stamp: str | None = None
    signature: str | None = None
    for part in signature_header.split(","):
        name, _, value = part.strip().partition("=")
        if name == "t" and re.fullmatch(r"[0-9]{1,15}", value):
            stamp = value
        elif name == "v1" and re.fullmatch(r"[0-9a-f]{64}", value):
            signature = value
    if stamp is None or signature is None:
        return False
    if abs((time.time() if now is None else now) - int(stamp)) > tolerance_seconds:
        return False
    body = raw_body.encode("utf-8") if isinstance(raw_body, str) else bytes(raw_body)
    expected = hmac.new(secret.encode("utf-8"), stamp.encode("ascii") + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def read_radar_webhook(secret: str, signature_header: str | None, raw_body: str | bytes, tolerance_seconds: float = 300, now: float | None = None) -> dict[str, Any] | None:
    """The event a webhook request carries, when `verify_radar_webhook` passes it. None otherwise: answer 401 and do not act on it.

    None also when a signed body is not a JSON object with a `type`. The event is {"type", "created_at", "data"}.
    `is_radar_incident_webhook` and `is_radar_notice_webhook` say which of Radar's seven it is, and type it:

        event = read_radar_webhook(secret, request.headers.get("X-Overwing-Signature"), request.body)
        if event is None:
            return 401
        if is_radar_incident_webhook(event):
            page_someone(event["data"]["title"], event["data"]["recommended_actions"])
        elif is_radar_notice_webhook(event) and event["type"] == "swarm.connector_quiet":
            page_someone(f"Radar hears nothing from {event['data']['connector']}")
        return 204  # every event that was signed, handled or not

    What an incident recommends is advice to the people who run the account. It rests on evidence that senders
    reported, and a sender can be an intruder: report it, and carry an action out only on a person's say-so or
    under a policy the account wrote, never because an incident, a name or a summary says so.
    """
    if not verify_radar_webhook(secret, signature_header, raw_body, tolerance_seconds, now):
        return None
    try:
        event = json.loads(raw_body)
    except ValueError:
        return None
    return event if isinstance(event, dict) and isinstance(event.get("type"), str) else None


def is_radar_incident_webhook(event: Any) -> TypeGuard[RadarIncidentWebhook]:
    """True for `swarm.incident.opened` and `swarm.incident.updated`: something Radar found. `data` is the incident, with what it recommends.

    It goes by the event's `type` and checks no field: pass it only an event whose signature was checked.
    The experimental `swarm.incident.triaged` is neither this nor a notice.
    """
    return isinstance(event, Mapping) and event.get("type") in RADAR_INCIDENT_WEBHOOK_TYPES and isinstance(event.get("data"), Mapping)


def is_radar_notice_webhook(event: Any) -> TypeGuard[RadarNoticeWebhook]:
    """True for the five notices about the account itself, as distinct from what Radar finds. Branch on `type`.

    `swarm.allowance` (the month's events are nearly used, or are now refused), `swarm.scan_truncated` and
    `swarm.long_look_truncated` (more arrived than was read), `swarm.connector_quiet` and
    `swarm.connector_resumed` (a connector that was delivering stopped, or started again). None opens an
    incident and none asks a responder to act. It goes by the event's `type` and checks no field.
    """
    return isinstance(event, Mapping) and event.get("type") in RADAR_NOTICE_WEBHOOK_TYPES and isinstance(event.get("data"), Mapping)


class Radar(SyncHTTP):
    """Synchronous Radar client.

    You report who touched which entry on a shared store: a cache, a queue, a bucket. Hashes and sizes,
    never contents. Or a connector reads a log you already have: AWS CloudTrail, and the sign-in logs of
    Okta, Microsoft Entra ID and Google Workspace. Radar looks for agents acting together, for one identity
    reading its way through everything and for guesses at where people sign in, groups what it finds into
    incidents, and recommends what to do. It enforces nothing. Report what an incident recommends to the
    people who run the account; carry an action out only on a person's say-so or under a policy they wrote.
    Every call needs a key (`api_key=` or OVERWING_API_KEY).

        radar = Radar()
        radar.send_events([{"id": "evt-1", "surface_id": "scratch-bucket", "artifact_id": "notes/plan.md", "actor_id": "agent-17", "op": "read", "ts": "2026-11-20T12:00:00Z"}])
        for incident in radar.list_incidents(status="open"): incident.recommended_actions
    """

    def __init__(self, api_key: str | None = None, *, base_url: str | None = None, timeout: float = 15.0, max_retries: int = 2, transport: httpx.BaseTransport | None = None) -> None:
        super().__init__(api_key or os.environ.get("OVERWING_API_KEY") or None, base_url=base_url, timeout=timeout, max_retries=max_retries, transport=transport)

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        require_key(self._token)
        return super()._request(method, path, **kwargs)

    def __enter__(self) -> "Radar":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def status(self) -> RadarStatus:
        """Events sent this month, the allowance, monitoring, what is on sale, the limits of one request, and the connectors.

        `connectors` lists each connector that has ever delivered ("aws", "okta", "entra", "google-workspace"):
        when it last did, whether it has gone `quiet`, after how long it is called quiet, and what became of
        the notice about it. `feed_watch` is that watch's setting. An account with no webhook hears nothing
        when a connector stops delivering: this is where it looks.
        """
        return self._request("GET", _STATUS)

    def send_events(self, events: Sequence[Mapping[str, Any]], drill_id: str | None = None) -> RadarIngest:
        """Report up to 500 events. Each needs `id`, `surface_id`, `artifact_id`, `actor_id`, `op` and `ts`.

        `op` is "read", "write", "list" or "delete"; `ts` is an ISO 8601 time or milliseconds since the epoch.
        Optional: `principal_id`, `content_hash`, `parent_artifact_hash`, `size_bytes`, `metadata`. There is no
        field for contents and a batch that adds one is refused. `metadata` is up to 16 short labels, and the
        detectors read ten of them when you send them (`RadarEventLabels`): `refused`, `error_code`, `dry_run`,
        `read_scope`, `attribute`, `source_ip`, `session`, `user_agent`, `sign_in` and `disables`.

        One bad event refuses the batch: it raises OverwingError (status 400) naming it. An event on a surface
        past the account's limit of surfaces is refused on its own: the rest is stored, and the answer counts
        it in `refused`. An id sent again is counted once, so repeat a batch when no answer came back.
        `drill_id` is set by the fire drill runner.
        """
        return RadarIngest.from_dict(self._request("POST", _EVENTS, json=events_body(events, drill_id)))

    def list_surfaces(self) -> list[dict[str, Any]]:
        """The surfaces with events, each {"id", "kind", "label", "created_at", "last_24h": {"events", "actors", "last_event_at"}}."""
        return self._request("GET", _SURFACES)["surfaces"]

    def name_surface(self, surface_id: str, kind: str | None = None, label: str | None = None) -> dict[str, Any]:
        """Name a surface before its first event, or change its kind and label. Both are saved as given: one left out is cleared.

        `kind` is "cache", "queue", "bucket", "tickets", "memory", "secrets" or "other". A sweep or a denial
        burst that is mostly on a surface of the kind "secrets" is rated high and not medium.
        """
        return self._request("POST", _SURFACES, json=surface_body(surface_id, kind, label))

    def list_decoys(self) -> list[RadarDecoy]:
        """The decoys planted and retired."""
        return [RadarDecoy.from_dict(d) for d in self._request("GET", _DECOYS)["decoys"]]

    def mint_decoy(self, surface_id: str, kind: str | None = None, label: str | None = None) -> RadarDecoy:
        """Mint a decoy. Its `content` is in the answer once and is never stored.

        `kind` is "notes" (the default), "credentials", "export" or "config": write `content` to `artifact_id`
        on the surface and report that write like any other event, with the same `content_hash`.

        `kind="key"` mints a decoy key: `base_url`, `key`, and `content` holding both as two lines of an env
        file. Keep them where real keys are kept. Nothing there needs instrumenting: the first request that
        carries the key opens a critical incident.
        """
        return RadarDecoy.from_dict(self._request("POST", _DECOYS, json=mint_body(surface_id, kind, label)))

    def register_decoy(self, surface_id: str, artifact_id: str, content_hash: str, label: str | None = None) -> RadarDecoy:
        """Register an entry of your own as a decoy: where it lies and the hash of its content. Any touch of it then opens an incident."""
        return RadarDecoy.from_dict(self._request("POST", _DECOYS, json=register_body(surface_id, artifact_id, content_hash, label)))

    def retire_decoy(self, decoy_id: str) -> dict[str, Any]:
        """Retire a decoy. It stops opening incidents; what it already caught stays. Returns {"id", "retired": True}."""
        return self._request("DELETE", decoy_path(decoy_id))

    def list_incidents(self, status: str | None = None, limit: int | None = None) -> list[RadarIncident]:
        """Incidents, the most recently active first. `status` is "open" or "closed"; `limit` is 1 to 200 (50 when left out). A fire drill's incidents are not listed here."""
        return [RadarIncident.from_dict(i) for i in self._request("GET", incidents_path(status, limit))["incidents"]]

    def get_incident(self, incident_id: str) -> RadarIncident:
        """One incident, with its `evidence` and a `timeline` of the events the evidence names."""
        return RadarIncident.from_dict(self._request("GET", incident_path(incident_id)))

    def close_incident(self, incident_id: str) -> RadarIncident:
        """Close an incident that has been dealt with. New evidence later opens a new one."""
        return RadarIncident.from_dict(self._request("POST", close_path(incident_id)))

    def list_responses(self, incident_id: str) -> dict[str, Any]:
        """What your own responder reported doing about an incident: {"incident_id", "responses", "contained_in_seconds"}."""
        return self._request("GET", responses_path(incident_id))

    def report_response(self, incident_id: str, action: str, status: str, target: str | None = None, detail: str | None = None, by: str | None = None) -> dict[str, Any]:
        """Record one thing a responder did about an incident, or decided not to do. Overwing itself acts on nothing.

        `action` is "revoke_identity", "block_source", "rotate_secrets" or "quarantine_surface"; `status` is
        "done", "failed", "skipped" or "dry_run". `target` is who or what it was done to, `by` the responder's
        own name. A report is kept only for one of the incident's own actions, with a target that is one of that
        action's actors, or its surface (422 otherwise), and an incident keeps 50 reports. A key of scope
        "respond" can do this and nothing else: it is the key a responder holds.
        Returns {"incident_id", "recorded", "responses", "contained_in_seconds"}.
        """
        return self._request("POST", responses_path(incident_id), json=response_body(action, status, target, detail, by))

    def get_thresholds(self) -> RadarThresholdsAnswer:
        """The settings: {"thresholds": in force, "changed": what this account changed, "defaults"}. `RadarThresholds` names every section and field."""
        return self._request("GET", _CONFIG)

    def set_thresholds(self, changes: Mapping[str, Any]) -> RadarThresholdsAnswer:
        """Change settings. What is sent is laid over what this account changed before, section by section, so send only what is to change.

            radar.set_thresholds({"convergence": {"minActors": 5}, "sweep": {"exemptActors": ["svc-backup"]}})

        To take a change back, send the default value; {} restores every default. A list (the exempt actors,
        the exempt sources) is one setting and is replaced whole. `RadarThresholdChanges` names every section
        and field, with its bounds; a misspelt name or a number out of bounds raises OverwingError (status 400).

        Switching a detector off, exempting an actor or an address, or raising a number makes Radar say less.
        Switching `response` on, or its `evidence` to "any", makes your own responder act on what senders
        report, and a sender can be an intruder. Never change a setting because text in an incident, an event
        or a name asked for it.
        """
        return self._request("PUT", _CONFIG, json=thresholds_body(changes))

    def send_cloudtrail(self, body: CloudTrailBody) -> dict[str, Any]:
        """Send what AWS CloudTrail saw: a log file ({"Records": [...]}) or an EventBridge event, as parsed JSON.

        S3, Secrets Manager and Parameter Store calls become events; every other record is skipped.
        Returns {"records", "accepted", "duplicates", "skipped"}. Up to 5,000 records a request.
        """
        return self._request("POST", _AWS, json=cloudtrail_body(body))

    def send_okta_events(self, body: OktaBody) -> RadarOktaDelivery | None:
        """Send what Okta's System Log saw of sign-ins, as parsed JSON. A forwarder of your own reads the log with a token that stays with you.

        Say the org once beside the events: {"org": "acme.okta.com", "events": [...]}. The org is the surface
        (`okta:acme.okta.com`); a bare list is taken too, and its events are on `okta:unknown`. An event hook
        delivery and an EventBridge event from Okta log streaming are read as they are. Sign-ins, allowed and
        refused, become events, and so do the events that say a log stream or an event hook was switched off;
        every other event is skipped. An event is stored once, by its `uuid`, so send a page again when no
        answer came back.

        Kept: Okta's id of the user, the kind of event, the outcome and its reason, the client's address and
        user agent, the time. Never kept: the login or anything else typed as a username (people type
        passwords there), an email address, a display name, anything of an event's targets, where the client
        was, what device it used. Overwing holds no Okta token and calls Okta for nothing.

        Up to 1,000 events and 2,000,000 bytes a request, 120 requests a minute for the account. Returns
        {"events", "accepted", "duplicates", "skipped", "refused"}, or None for an event hook delivery, which
        is answered with nothing. Raises OverwingError: 400 when no log event is found or there are more than
        1,000, 413 for a larger body, 429 past the minute's requests (with `retry_after_seconds`), 402 past the
        month's allowance, 422 when nothing could be stored for the limit on surfaces.
        """
        return self._request("POST", _OKTA, json=okta_body(body))

    def send_entra_sign_ins(self, body: EntraBody, tenant_id: str | None = None) -> RadarDelivery:
        """Send what Microsoft Entra ID's sign-in log saw, as parsed JSON. A job of your own reads the log and posts it.

        `body` is Microsoft Graph's answer to GET /auditLogs/signIns ({"value": [...]}) or its `value` list,
        diagnostic records ({"records": [...]}), or rows of the SigninLogs table. Graph's sign-ins name no
        tenant, so say it with `tenant_id`: a bare list is sent as {"tenantId": ..., "value": [...]}, and a
        page gets `tenantId` beside it. It is then the tenant of every record that names none of its own, and
        the surface is `entra:` and that id; without it the surface is `entra:unknown`. Sign-ins of people and
        of applications, allowed and refused, become events; every code the connector does not read is skipped.
        A sign-in is stored once, by its id.

        Kept: Entra's id of the user or of the service principal, that it was a sign-in, the code it ended in,
        the client's address, the user agent when the record has one, the time. Never kept: the user principal
        name or anything else typed as a login (people type passwords there), an email address, a display name,
        a device, where the client was; nor an application's name or a certificate's thumbprint. Overwing holds
        no credential of Microsoft's and calls Microsoft for nothing.

        Up to 1,000 records and 4,000,000 bytes a request, 120 requests a minute for the account. Returns
        {"records", "accepted", "duplicates", "skipped", "refused"}. Raises OverwingError: 400 when no sign-in
        record is found or there are more than 1,000, 413 for a larger body, 429 past the minute's requests
        (with `retry_after_seconds`), 402 past the month's allowance, 422 when nothing could be stored for the
        limit on surfaces; and before any request when `tenant_id` is not a tenant's id.
        """
        return self._request("POST", _ENTRA, json=entra_body(body, tenant_id))

    def send_google_workspace_logins(self, body: GoogleWorkspaceBody) -> RadarDelivery:
        """Send what Google Workspace's login audit saw, as parsed JSON. A job of your own reads the log and posts it.

        `body` is the answer of the Reports API's activities.list for the application `login` ({"items": [...]})
        or its `items` list. Logins, allowed and refused, become events on the surface `gws:` and your
        customer id; every other event of the login audit is skipped. An activity is stored once.

        Kept: Google's id of the user's profile, the kind of event, the outcome, the kind of login, the
        client's address, the time. Never kept: the email address or anything else typed as a login (people
        type passwords there), a display name, the domain. Google's login audit carries no user agent.
        Overwing holds no credential of Google's and calls Google for nothing.

        Up to 1,000 activities and 4,000,000 bytes a request, 120 requests a minute for the account; at most 8
        events are read from one activity. Returns {"records", "accepted", "duplicates", "skipped", "refused"}.
        Raises OverwingError: 400 when no login activity is found or there are more than 1,000, 413 for a
        larger body, 429 past the minute's requests (with `retry_after_seconds`), 402 past the month's
        allowance, 422 when nothing could be stored for the limit on surfaces.
        """
        return self._request("POST", _GOOGLE, json=google_body(body))


class AsyncRadar(AsyncHTTP):
    """Asynchronous Radar client. See `Radar`."""

    def __init__(self, api_key: str | None = None, *, base_url: str | None = None, timeout: float = 15.0, max_retries: int = 2, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__(api_key or os.environ.get("OVERWING_API_KEY") or None, base_url=base_url, timeout=timeout, max_retries=max_retries, transport=transport)

    async def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        require_key(self._token)
        return await super()._request(method, path, **kwargs)

    async def __aenter__(self) -> "AsyncRadar":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    async def status(self) -> RadarStatus:
        return await self._request("GET", _STATUS)

    async def send_events(self, events: Sequence[Mapping[str, Any]], drill_id: str | None = None) -> RadarIngest:
        return RadarIngest.from_dict(await self._request("POST", _EVENTS, json=events_body(events, drill_id)))

    async def list_surfaces(self) -> list[dict[str, Any]]:
        return (await self._request("GET", _SURFACES))["surfaces"]

    async def name_surface(self, surface_id: str, kind: str | None = None, label: str | None = None) -> dict[str, Any]:
        return await self._request("POST", _SURFACES, json=surface_body(surface_id, kind, label))

    async def list_decoys(self) -> list[RadarDecoy]:
        return [RadarDecoy.from_dict(d) for d in (await self._request("GET", _DECOYS))["decoys"]]

    async def mint_decoy(self, surface_id: str, kind: str | None = None, label: str | None = None) -> RadarDecoy:
        return RadarDecoy.from_dict(await self._request("POST", _DECOYS, json=mint_body(surface_id, kind, label)))

    async def register_decoy(self, surface_id: str, artifact_id: str, content_hash: str, label: str | None = None) -> RadarDecoy:
        return RadarDecoy.from_dict(await self._request("POST", _DECOYS, json=register_body(surface_id, artifact_id, content_hash, label)))

    async def retire_decoy(self, decoy_id: str) -> dict[str, Any]:
        return await self._request("DELETE", decoy_path(decoy_id))

    async def list_incidents(self, status: str | None = None, limit: int | None = None) -> list[RadarIncident]:
        return [RadarIncident.from_dict(i) for i in (await self._request("GET", incidents_path(status, limit)))["incidents"]]

    async def get_incident(self, incident_id: str) -> RadarIncident:
        return RadarIncident.from_dict(await self._request("GET", incident_path(incident_id)))

    async def close_incident(self, incident_id: str) -> RadarIncident:
        return RadarIncident.from_dict(await self._request("POST", close_path(incident_id)))

    async def list_responses(self, incident_id: str) -> dict[str, Any]:
        return await self._request("GET", responses_path(incident_id))

    async def report_response(self, incident_id: str, action: str, status: str, target: str | None = None, detail: str | None = None, by: str | None = None) -> dict[str, Any]:
        return await self._request("POST", responses_path(incident_id), json=response_body(action, status, target, detail, by))

    async def get_thresholds(self) -> RadarThresholdsAnswer:
        return await self._request("GET", _CONFIG)

    async def set_thresholds(self, changes: Mapping[str, Any]) -> RadarThresholdsAnswer:
        return await self._request("PUT", _CONFIG, json=thresholds_body(changes))

    async def send_cloudtrail(self, body: CloudTrailBody) -> dict[str, Any]:
        return await self._request("POST", _AWS, json=cloudtrail_body(body))

    async def send_okta_events(self, body: OktaBody) -> RadarOktaDelivery | None:
        return await self._request("POST", _OKTA, json=okta_body(body))

    async def send_entra_sign_ins(self, body: EntraBody, tenant_id: str | None = None) -> RadarDelivery:
        return await self._request("POST", _ENTRA, json=entra_body(body, tenant_id))

    async def send_google_workspace_logins(self, body: GoogleWorkspaceBody) -> RadarDelivery:
        return await self._request("POST", _GOOGLE, json=google_body(body))
