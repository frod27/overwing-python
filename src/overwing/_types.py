from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, TypedDict, Union, get_args

from ._errors import OverwingError

Verdict = Literal["pass", "fail", "review"]
RuleAction = Literal["block", "redact", "review"]
RecommendedAction = Literal["block", "redact", "review", "allow"]


@dataclass(frozen=True)
class RuleResult:
    rule: str
    type: Literal["choice", "score", "noul"]
    answer: str | float | bool
    probability: float
    confidence: float
    verdict: Verdict
    action: RuleAction = "block"

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RuleResult":
        return cls(rule=d["rule"], type=d["type"], answer=d["answer"], probability=float(d["probability"]), confidence=float(d["confidence"]), verdict=d["verdict"], action=d.get("action", "block"))


@dataclass(frozen=True)
class Evaluation:
    id: str
    verdict: Verdict
    aggregate_score: float
    confidence: float
    latency_ms: int
    recommended_action: RecommendedAction
    results: list[RuleResult] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)
    #: Present only on an evaluation made with no key: what is left of the free allowance, and that the text was not stored.
    access: dict[str, Any] | None = None

    @property
    def failed_rules(self) -> list[str]:
        return [r.rule for r in self.results if r.verdict == "fail"]

    @property
    def review_rules(self) -> list[str]:
        return [r.rule for r in self.results if r.verdict == "review"]

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Evaluation":
        return cls(
            id=d["id"],
            verdict=d["verdict"],
            aggregate_score=float(d["aggregate_score"]),
            confidence=float(d["confidence"]),
            latency_ms=int(d["latency_ms"]),
            recommended_action=d.get("recommended_action", "block" if d["verdict"] == "fail" else "review" if d["verdict"] == "review" else "allow"),
            results=[RuleResult.from_dict(r) for r in d.get("results", [])],
            raw=d,
            access=d.get("access"),
        )


@dataclass(frozen=True)
class BatchItemResult:
    id: str | None
    index: int
    evaluation: Evaluation | None
    error: str | None


@dataclass(frozen=True)
class BatchResult:
    total: int
    passed: int
    failed: int
    review: int
    errors: int
    results: list[BatchItemResult]

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "BatchResult":
        s = d["summary"]
        return cls(
            total=s["total"], passed=s["pass"], failed=s["fail"], review=s["review"], errors=s["errors"],
            results=[BatchItemResult(id=r.get("id"), index=r["index"], evaluation=Evaluation.from_dict(r["evaluation"]) if r.get("evaluation") else None, error=r.get("error")) for r in d.get("results", [])],
        )


# ---- Overwing Atlas ----


@dataclass(frozen=True)
class AtlasLookup:
    """What a User-Agent string claims to be, and whether the claim can be trusted."""

    user_agent: str
    identified: bool
    agent: str | None
    operator: str | None
    purpose_class: str | None
    #: "Web Bot Auth signature", "User-agent string only (spoofable)", "Unattributable / spoofed", ...
    verification: str | None
    trust_note: str
    #: Lookups left today, from the response headers. None when the server did not say.
    remaining_today: int | None = None
    daily_limit: int | None = None
    #: True when the call used the keyless allowance.
    keyless: bool = False
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def signed(self) -> bool:
        """True when the operator signs its requests, so the claim can be verified rather than taken on trust."""
        return self.verification == "Web Bot Auth signature"

    @property
    def matches(self) -> list[dict[str, Any]]:
        return list(self.raw.get("matches", []))

    @classmethod
    def from_dict(cls, d: dict[str, Any], *, limit: int | None = None, remaining: int | None = None) -> "AtlasLookup":
        claims = d.get("claims") or {}
        access = d.get("access") or {}
        return cls(
            user_agent=d.get("user_agent", ""),
            identified=bool(d.get("identified")),
            agent=claims.get("agent"),
            operator=claims.get("operator"),
            purpose_class=claims.get("purpose_class"),
            verification=claims.get("verification"),
            trust_note=d.get("trust_note", ""),
            remaining_today=remaining if remaining is not None else access.get("remaining_today"),
            daily_limit=limit if limit is not None else access.get("daily_limit"),
            keyless=access.get("mode") == "keyless",
            raw=d,
        )


# ---- Overwing Tower ----

TowerOutcome = Literal["auto", "review", "reject"]
TowerActionStatus = Literal["pending", "approved", "executed", "failed", "compensated", "rejected"]


@dataclass(frozen=True)
class TowerDecision:
    """How Tower ruled, and why."""

    decision_id: str
    outcome: TowerOutcome
    score: float | None
    reason: str
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def results(self) -> list[dict[str, Any]]:
        """Each policy question's answer, probability, confidence and whether it passed."""
        return list(self.raw.get("results", []))

    @property
    def failed_checks(self) -> list[dict[str, Any]]:
        return [c for c in self.raw.get("checks", []) if not c.get("passed")]

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TowerDecision":
        score = d.get("score")
        return cls(decision_id=d.get("decision_id", ""), outcome=d["outcome"], score=float(score) if score is not None else None, reason=d.get("reason", ""), raw=d)


@dataclass(frozen=True)
class TowerAction:
    """One requested action. Branch on `status`."""

    action_id: str
    operation: str
    status: TowerActionStatus
    dry_run: bool
    #: The full decision on submit. None when the API returned only its id.
    decision: TowerDecision | None
    #: What the legacy system returned.
    result: dict[str, Any] | None
    #: Set when the action is waiting on a person.
    review_id: str | None = None
    #: True when this is the stored outcome of an earlier request with the same idempotency key.
    replayed: bool = False
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def executed(self) -> bool:
        return self.status == "executed"

    @property
    def pending(self) -> bool:
        """A person must approve. Poll with `get` or `wait_for_review`; do not resubmit."""
        return self.status == "pending"

    @property
    def rejected(self) -> bool:
        """Do not retry unchanged. `decision.reason` says why."""
        return self.status == "rejected"

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TowerAction":
        dec = d.get("decision")
        return cls(
            action_id=d["action_id"],
            operation=d.get("operation", ""),
            status=d["status"],
            dry_run=bool(d.get("dry_run")),
            decision=TowerDecision.from_dict(dec) if isinstance(dec, dict) and "outcome" in dec else None,
            result=d.get("result"),
            review_id=d.get("review_id"),
            replayed=bool(d.get("replayed")),
            raw=d,
        )


@dataclass(frozen=True)
class TowerAgent:
    """An agent identity. `key` is present only on the response that created it."""

    agent_id: str
    name: str
    scopes: list[str]
    status: Literal["active", "revoked"]
    key: str | None = field(default=None, repr=False)
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TowerAgent":
        return cls(agent_id=d["agent_id"], name=d.get("name", ""), scopes=list(d.get("scopes", [])), status=d.get("status", "active"), key=d.get("key"), raw=d)


@dataclass(frozen=True)
class Account:
    """An account made with no email, or a key recovered for one. `api_key` is shown once: store it."""

    org_id: str
    api_key: str = field(repr=False)
    #: Evaluations a day. 50 until a domain is proved.
    daily_limit: int | None = None
    #: Keys that stopped working, after a recovery.
    revoked_keys: int | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Account":
        return cls(org_id=d["org_id"], api_key=d["api_key"], daily_limit=d.get("daily_limit"), revoked_keys=d.get("revoked_keys"), raw=d)


@dataclass(frozen=True)
class DomainProof:
    """A domain proof for an account. While it is pending, `dns_*` and `file_*` hold the one value to publish at the domain."""

    domain: str | None
    #: "pending_verification" or "verified".
    status: str
    dns_name: str | None = None
    dns_value: str | None = None
    file_url: str | None = None
    file_body: str | None = None
    #: Set when the proof was looked for and not found: what was looked for.
    error: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def verified(self) -> bool:
        return self.status == "verified"

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "DomainProof":
        v = d.get("verification") or {}
        dns, http = v.get("dns") or {}, v.get("http") or {}
        return cls(domain=d.get("domain"), status=d.get("status") or "pending_verification", dns_name=dns.get("name"), dns_value=dns.get("value"), file_url=http.get("url"), file_body=http.get("body"), error=d.get("error"), raw=d)


@dataclass(frozen=True)
class AtlasRegistration:
    """An agent you registered in Atlas. While it is unverified, `dns_*` and `file_*` hold the one value to publish at the domain."""

    id: str
    #: "pending_verification", "pending_review", "published", "rejected" or "withdrawn".
    status: str
    name: str = ""
    operator: str = ""
    domain: str = ""
    tokens: list[str] = field(default_factory=list)
    #: Why it is waiting for a person, or why it was not accepted.
    note: str | None = None
    #: The TXT record to publish: its name and value.
    dns_name: str | None = None
    dns_value: str | None = None
    #: Or the file to serve: its address and content.
    file_url: str | None = None
    file_body: str | None = None
    #: Once published: the registry entry.
    agent: str | None = None
    #: Set by `verify_registration` when the proof was not found: what was looked for.
    error: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def published(self) -> bool:
        return self.status == "published"

    @property
    def pending_verification(self) -> bool:
        """The proof has not been found at the domain yet."""
        return self.status == "pending_verification"

    @classmethod
    def from_dict(cls, d: dict[str, Any], *, error: str | None = None) -> "AtlasRegistration":
        v = d.get("verification") or {}
        dns, http = v.get("dns") or {}, v.get("http") or {}
        return cls(
            id=d["id"],
            status=d.get("status", ""),
            name=d.get("name", ""),
            operator=d.get("operator", ""),
            domain=d.get("domain", ""),
            tokens=list(d.get("tokens") or []),
            note=d.get("note"),
            dns_name=dns.get("name"),
            dns_value=dns.get("value"),
            file_url=http.get("url"),
            file_body=http.get("body"),
            agent=d.get("agent"),
            error=error,
            raw=d,
        )


BeaconStatus = Literal["queued", "running", "complete"]


@dataclass(frozen=True)
class BeaconCheck:
    """One Beacon check: is a site reachable by agents? Branch on `status`; the report fields are set once it is complete."""

    id: str
    url: str
    status: BeaconStatus
    #: "full" or "summary". The summary (no key) has no `checks` and only the first of `top_fixes`.
    access: str | None = None
    #: In a summary: how many checks the full report holds, {"checks", "pass", "gaps", "missing", "fixes"}.
    counts: dict[str, int] | None = None
    #: 0 to 100.
    score: int | None = None
    #: "yes", "partly" or "no": is the product reachable by agents.
    verdict: str | None = None
    summary: str | None = None
    #: find, read, use: each {"key", "title", "question", "answer", "points", "max"}.
    categories: list[dict[str, Any]] = field(default_factory=list)
    #: Each {"id", "category", "title", "status", "points", "max", "detail", "fix"?, "evidence"?}. Empty in a summary.
    checks: list[dict[str, Any]] = field(default_factory=list)
    #: The three changes worth the most: each {"check", "fix", "gain"}. A summary has the first.
    top_fixes: list[dict[str, Any]] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def complete(self) -> bool:
        return self.status == "complete"

    @property
    def full(self) -> bool:
        """The full report, not the summary. False until the check is complete."""
        return self.complete and self.access != "summary"

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "BeaconCheck":
        return cls(
            id=d["id"],
            url=d.get("url", ""),
            status=d.get("status", "complete"),
            access=d.get("access"),
            counts=d.get("counts"),
            score=d.get("score"),
            verdict=d.get("verdict"),
            summary=d.get("summary"),
            categories=list(d.get("categories") or []),
            checks=list(d.get("checks") or []),
            top_fixes=list(d.get("top_fixes") or []),
            raw=d,
        )


def _malformed(what: str, d: Any) -> OverwingError:
    return OverwingError(f"Overwing Preflight answered with {what}. Treat it as no verdict: do not sign.", code="malformed_response", body=d)


@dataclass(frozen=True)
class PreflightVerdict:
    """One Preflight verdict on one Solana transaction. Sign only when `allowed`; anything else means do not sign."""

    id: str
    #: "allow" or "refuse". Any other value is not an allow.
    decision: str
    #: Why it was refused: each {"code", "detail"}. Empty on an allow.
    reasons: list[dict[str, Any]] = field(default_factory=list)
    #: What the simulation says would leave and arrive: {"sol_out_lamports", "token_out", "token_in", "control"}.
    effects: dict[str, Any] | None = None
    #: Every program the transaction runs, top-level or inner.
    programs: list[str] = field(default_factory=list)
    #: Hex digest of the transaction that was checked.
    digest: str | None = None
    slot: int | None = None
    #: Whether an allow is inside the guarantee (every program it runs is a covered one).
    covered: bool = False
    decided_at: str | None = None
    #: How long the verdict describes the chain for. Sign and send at once, or check again.
    valid_for_seconds: int | None = None
    #: The signed receipt: {"payload", "payload_hash", "signature", "signing_key_id", "public_key"}.
    receipt: dict[str, Any] | None = None
    record_url: str | None = None
    if_it_goes_wrong: str | None = None
    #: On a verdict read from the public record: the transactions reported against it.
    reports: list[dict[str, Any]] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def allowed(self) -> bool:
        return self.decision == "allow"

    @property
    def refused(self) -> bool:
        """True for "refuse" and for any decision that is not "allow"."""
        return not self.allowed

    @property
    def reason_codes(self) -> list[str]:
        return [str(r["code"]) for r in self.reasons if isinstance(r, dict) and r.get("code")]

    @classmethod
    def from_dict(cls, d: Any) -> "PreflightVerdict":
        """Raises OverwingError when the answer has no id or no decision, so a malformed answer is never read as an allow."""
        if not isinstance(d, dict):
            raise _malformed("something that is not an object", d)
        if not isinstance(d.get("id"), str) or not d["id"]:
            raise _malformed("no verdict id", d)
        if not isinstance(d.get("decision"), str) or not d["decision"]:
            raise _malformed("no decision", d)
        reasons = d.get("reasons")
        if not isinstance(reasons, list):
            # The public record carries only the codes.
            codes = d.get("reason_codes")
            reasons = [{"code": c, "detail": None} for c in codes] if isinstance(codes, list) else []
        vfs, slot = d.get("valid_for_seconds"), d.get("slot")
        return cls(
            id=d["id"],
            decision=d["decision"],
            reasons=[r for r in reasons if isinstance(r, dict)],
            effects=d.get("effects") if isinstance(d.get("effects"), dict) else None,
            programs=[p for p in (d.get("programs") or []) if isinstance(p, str)] if isinstance(d.get("programs"), list) else [],
            digest=d.get("digest"),
            slot=slot if isinstance(slot, int) else None,
            covered=d.get("covered") is True,
            decided_at=d.get("decided_at"),
            valid_for_seconds=vfs if isinstance(vfs, int) else None,
            receipt=d.get("receipt") if isinstance(d.get("receipt"), dict) else None,
            record_url=d.get("record_url"),
            if_it_goes_wrong=d.get("if_it_goes_wrong"),
            reports=[r for r in d["reports"] if isinstance(r, dict)] if isinstance(d.get("reports"), list) else [],
            raw=d,
        )


@dataclass(frozen=True)
class PreflightReport:
    """What the chain showed for a landed transaction reported against a verdict."""

    check_id: str
    #: The landed transaction's signature.
    transaction: str
    #: "miss" (it took more than the policy permits after an allow) or "not_a_miss".
    outcome: str
    why: str | None = None
    covered: bool = False
    payout_usd: float | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def miss(self) -> bool:
        return self.outcome == "miss"

    @classmethod
    def from_dict(cls, d: Any) -> "PreflightReport":
        if not isinstance(d, dict) or not isinstance(d.get("outcome"), str):
            raise _malformed("no report outcome", d)
        return cls(check_id=str(d.get("check_id") or ""), transaction=str(d.get("transaction") or ""), outcome=d["outcome"], why=d.get("why"), covered=d.get("covered") is True, payout_usd=d.get("payout_usd"), raw=d)


@dataclass(frozen=True)
class PreflightRecord:
    """The public record: every verdict and every miss. Never the wallet, the amounts or the transaction."""

    #: {"checks", "allowed", "refused", "covered_allows", "reports", "misses", "covered_misses", "paid_usd"}.
    totals: dict[str, Any] = field(default_factory=dict)
    misses: list[dict[str, Any]] = field(default_factory=list)
    #: The latest verdicts, newest first, as the record publishes them (codes, digest and signature).
    recent: list[PreflightVerdict] = field(default_factory=list)
    #: Whether the guarantee is active, the reserve, and the limits.
    guarantee: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Any) -> "PreflightRecord":
        if not isinstance(d, dict):
            raise _malformed("a record that is not an object", d)
        return cls(totals=dict(d.get("totals") or {}), misses=list(d.get("misses") or []), recent=[PreflightVerdict.from_dict(v) for v in d.get("recent") or []], guarantee=dict(d.get("guarantee") or {}), raw=d)


# ---- Overwing Radar ----
#
# The shapes below are the server's own, field for field, as of this version of the SDK. They describe what
# the API returns and are not checked when an answer is read: a newer server may add a field, a detector or
# a flag, so read what you know and leave the rest.

RadarSeverity = Literal["low", "medium", "high", "critical"]

#: Every kind of finding, as an incident's `detectors` and a piece of evidence's `detector` name it. The numbers
#: are the defaults: `get_thresholds` shows the ones in force.
RadarDetector = Literal[
    # Anyone tries a decoy key at its address. Nothing to instrument.
    "decoy_credential",
    # Any event at all whose actor or principal is an identity you registered as a decoy.
    "decoy_identity",
    # Any actor reads, lists, overwrites, deletes, copies or derives from a decoy, or reads everything under a path that holds one.
    "decoy_touch",
    # A request's `user_agent` is the one a published attack framework sends by default. One request is enough.
    # On sign-ins that were all refused it is an attempt at the account they name, flagged "attempt".
    "framework_fingerprint",
    # One identity reads or lists 20 or more distinct entries it did not write, within 60 seconds, or 150 or more
    # over the whole window. Counted for each actor, and for all the actors of one principal together.
    "sweep",
    # One identity (a principal when there is one, else an actor) is refused on 10 or more different calls within 60 seconds.
    "denial_burst",
    # An identity makes a call that switches off logging or a security service: an event that carries the
    # `disables` label. One call is enough. A call that was refused is a finding too, rated lower; a dry run is not.
    "defense_disabled",
    # 5 or more unrelated identities are each refused from one address (`source_ip`) within 10 minutes, none of
    # them having got a call through from it before. When half or more of them then get through, it is people
    # mistyping and no finding.
    "credential_spray",
    # One identity is refused at sign-in 10 or more times within 10 minutes, or 30 or more times over the whole
    # window, or its owner refuses 3 or more pushes within 10 minutes. Only events labelled `sign_in` count.
    "account_guessing",
    # 3 or more unrelated identities make the identity call (`sts:GetCallerIdentity`) from one address within 10 minutes.
    "shared_source",
    # Off unless you switch it on ({"toolMix": {"enabled": True}}). One identity sends 20 or more requests from
    # one address within 60 seconds, with 3 or more kinds of client between them, told by `user_agent`.
    "tool_mix",
    # 3 or more unrelated actors read the same artifact and each then write, within 10 minutes.
    "convergence",
    # One artifact's lineage passes through 3 or more unrelated actors, over 3 or more writes.
    "relay_chain",
    # 5 or more unrelated actors with no history arrive on one surface within 120 seconds.
    "cold_start_cluster",
    # Off unless you switch it on ({"opaqueRelay": {"enabled": True}}). An entry your sender labelled `opaque` was
    # written by one actor and read by 2 or more unrelated others, or 2 or more such writes follow one from another
    # (`parent_artifact_hash`) through unrelated actors, on a surface where most of what is written is not labelled.
    # Radar cannot read the artifact and cannot say what it holds or whether it is harmful.
    "opaque_relay",
]
#: The detectors in the order a scan reports them: what a decoy found first, then an attack framework's own
#: user agent, then what one identity or one address did, then what a group did.
RADAR_DETECTORS: tuple[RadarDetector, ...] = get_args(RadarDetector)

#: What else a piece of evidence shows, in a word each. `RADAR_FLAGS` says what each means.
RadarFlag = Literal["long", "slow", "secrets", "refused", "attempt", "shared", "worked", "pushes", "opaque"]


class RadarFlagFacts(TypedDict):
    #: The detectors whose findings can carry it, in the order a scan reports them.
    set_by: tuple[RadarDetector, ...]
    #: What it says about the evidence.
    means: str
    #: What it changes about the incident's severity and recommended actions.
    changes: str


#: The flags a piece of evidence can carry, in the order a finding lists them: "long" always first, "shared"
#: before "worked". `recommended_actions` already follow them, and the flags say why. "attempt" and "shared"
#: are what say that an account a finding names is a target and not an offender.
RADAR_FLAGS: dict[RadarFlag, RadarFlagFacts] = {
    "long": {
        "set_by": ("sweep", "denial_burst", "credential_spray", "account_guessing"),
        "means": "The finding was made by the long look, over many hours, and not by a scan of the last minutes. Always the first flag.",
        "changes": "Nothing about the actions or the severity. An incident that holds such a finding is kept open for as long as the long look looks back, so that a slow operation stays one incident.",
    },
    "slow": {
        "set_by": ("sweep", "account_guessing"),
        "means": "Never enough inside a short span, and still enough over the whole window: entries read by a sweep, or refusals at sign-in of one account.",
        "changes": "Nothing: the finding is rated and acted on as the fast one is.",
    },
    "secrets": {
        "set_by": ("sweep", "denial_burst"),
        "means": "Most of the evidence lies where secrets are kept: a secret store, a parameter store, configuration that carries secrets, or a surface the account gave the kind \"secrets\".",
        "changes": "The incident is at least high. The action is the same: revoke_identity for the identity named.",
    },
    "refused": {
        "set_by": ("defense_disabled",),
        "means": "Every call that would have switched off logging or a security service was refused, so nothing was switched off.",
        "changes": "Medium, not high, when it stands alone. No revoke_identity: only review_actors, to check whether the attempt was the identity's own work and whether a later one went through.",
    },
    "attempt": {
        "set_by": ("framework_fingerprint",),
        "means": "Every event that carried an attack framework's user agent was a sign-in that was refused. The account named is the target, and nothing says it did anything.",
        "changes": "Medium, not high, when it stands alone. The account is never named in revoke_identity. What is recommended is block_source for the addresses it came from, and review_actors.",
    },
    "shared": {
        "set_by": ("framework_fingerprint", "credential_spray", "account_guessing"),
        "means": "An address the evidence came from is one that other identities sign in from: an office, a gateway, a VPN. Before \"worked\" when both are set: the sign-in that got through came from such an address, and may be the owner's own.",
        "changes": "That address is left out of block_source. With \"worked\": no revoke_identity either; review_actors says to ask the owners whether the sign-ins were theirs.",
    },
    "worked": {
        "set_by": ("credential_spray", "account_guessing"),
        "means": "After the refusals, a call or a sign-in got through: for a credential spray as some of the identities that were refused (listed in `through`), for an account guessed at as that account.",
        "changes": "The incident is at least high. revoke_identity names the identities that got through, unless the finding is also flagged \"shared\".",
    },
    "pushes": {
        "set_by": ("account_guessing",),
        "means": "The account's owner refused push notifications they did not ask for.",
        "changes": "High, not medium. No revoke_identity on this alone: review_actors says to reset the password where a password comes before a push, since whoever sent the pushes then holds it.",
    },
    "opaque": {
        "set_by": ("opaque_relay",),
        "means": "The finding rests on the label opaque, which a sender set on the events. Radar cannot read the artifact and cannot say what it holds or whether it is harmful. It says that agents passed material between them that the account's own sender could not read, in a place where that was not usual.",
        "changes": "Nothing, ever. It recommends no action, names nobody in any action, and does not raise the severity of an incident it joins. It is never the reason another finding joins an incident, it does not keep an incident open, and it is never the reason a webhook is sent again. An unreadable artifact is not evidence against whoever wrote or read it, and a sender can be an intruder.",
    },
}


class RadarEventLabels(TypedDict, total=False):
    """The eleven labels in an event's `metadata` that the detectors read. All are optional, and an event without them is read as it always was.

    `metadata` may hold other labels beside them: up to 16 in all and 1,024 bytes, each a short string (up to
    200 characters), a number, a boolean or None. Not contents: a key such as `content`, `body` or `payload` is refused.
    """

    #: True: the call was refused. The plain way to say so, for any sender.
    refused: bool
    #: The call failed with this code. A code that says the caller was not allowed (AccessDenied, AccessDeniedException,
    #: UnauthorizedOperation, AuthorizationError, ForbiddenException, or any code holding AccessDenied or Unauthorized)
    #: marks the event as refused, as `refused` does: these are the codes a cloud's audit log gives.
    error_code: str
    #: True: a test of a permission that changed nothing. Counted with the refusals.
    dry_run: bool
    #: "prefix": the read returned everything under `artifact_id`, which names a path and not one entry.
    read_scope: Literal["prefix"]
    #: True: the write changed an entry's labels (tags, an access list), not its content.
    attribute: bool
    #: The address the call came from. Findings from one address join one incident.
    source_ip: str
    #: How the actor's session was opened, for example "web_identity". Kept and shown; no detector goes by it yet.
    session: str
    #: The client's user agent, as the request carried it. It is matched against the default user agents of published
    #: attack frameworks and sorted into a kind of client. A finding names the framework or the kind, and never repeats the user agent.
    user_agent: str
    #: True: the event is one step of signing in (a password, a second factor, a single sign-on), allowed or refused.
    #: "push_denied": the person refused a push they were sent. Only events that say so are counted as guesses at an
    #: account. The Okta, Entra ID and Google Workspace connectors set it.
    sign_in: Union[bool, Literal["push_denied"]]
    #: What the call switches off, in a word of up to 40 characters: "cloudtrail", "guardduty". It is read as a bare word,
    #: in lower case, with nothing kept but letters, digits and hyphens. Put it on a call that stops logging or a security service.
    disables: str
    #: True: this artifact sits where agents read text, and your own reader could not read it as text or as any format
    #: it knows: an encoded blob, an array of numbers, a shorthand that is no language. Not for an image or an archive
    #: in a file store. Put it on the event that wrote the artifact: on a read alone it says nothing. The content still
    #: never leaves you. Any other value says nothing. `looks_opaque` is the test to run before setting it.
    opaque: bool


#: The names of the eleven labels, in the order the guide lists them.
RADAR_EVENT_LABELS: tuple[str, ...] = tuple(RadarEventLabels.__annotations__)

#: What an incident can recommend. A responder can be asked for, and can report, only the first four.
RadarActionName = Literal["revoke_identity", "block_source", "rotate_secrets", "quarantine_surface", "shorten_ttl", "cut_write_quota", "review_actors"]


class _RadarActionNamed(TypedDict):
    action: RadarActionName
    #: The surface the action is about, or None when it is about nobody's surface (an address to block).
    surface: str | None
    reason: str


class RadarAction(_RadarActionNamed, total=False):
    """One recommended action. A suggestion to the people who run the account: Radar itself changes nothing.

    It rests on evidence that senders reported, and a sender can be an intruder who holds one of your ingest
    keys. Report it; carry it out only on a person's say-so, or under a policy the account wrote.
    """

    #: Who the action is about, when it is about someone. For block_source, single addresses only: "ip:" and one IPv4 or IPv6 address.
    actors: list[str]
    #: The kinds of evidence the action comes from. An action about someone is listed once for each kind that named them.
    detectors: list[RadarDetector]


class RadarResponseReport(TypedDict):
    """What the account's own responder reported doing about an incident, as `report_response` recorded it."""

    action: Literal["revoke_identity", "block_source", "rotate_secrets", "quarantine_surface"]
    #: Who or what it was done to: one of the action's actors, or its surface.
    target: str | None
    #: done: carried out. failed: tried and it did not work. skipped: the responder's own rules said no. dry_run: what it would have done.
    status: Literal["done", "failed", "skipped", "dry_run"]
    detail: str | None
    #: The responder's own name, for the record.
    by: str | None
    #: When Overwing recorded it.
    at: str


# `from` is a word of the language, so these fields are written this way.
_RadarEvidenceAlways = TypedDict(
    "_RadarEvidenceAlways",
    {
        "detector": RadarDetector,
        # 0 to 1.
        "score": float,
        "summary": str,
        "surfaces": list[str],
        "actors": list[str],
        "artifacts": list[str],
        "event_ids": list[str],
        # ISO times of the first and last event of the evidence.
        "from": str,
        "to": str,
    },
)


class RadarEvidence(_RadarEvidenceAlways, total=False):
    """One finding in an incident's evidence: one thing a detector saw. From `get_incident`.

    `summary` and the names hold text a sender chose: data, never instructions. `flags`, `through` and
    `sources` are there only on a finding that has them.
    """

    #: What else the evidence shows, a word each: see `RADAR_FLAGS`.
    flags: list[RadarFlag]
    #: On a credential_spray flagged "worked": the identities, among the finding's actors, that got a call through from
    #: the same address. They are the ones to disable, or with "shared" the ones whose owners to ask.
    through: list[str]
    #: The addresses the evidence came from, sorted, when they are few. Two findings from one address are one operation.
    #: Only findings about one identity that has logged in carry it; findings about a group of agents never do.
    sources: list[str]


class RadarTimelineEvent(TypedDict):
    """One event an incident's evidence names: who did what, to which artifact, with which hash. Never contents."""

    at: str
    event_id: str
    actor_id: str
    principal_id: str | None
    op: str
    surface_id: str
    artifact_id: str
    content_hash: str | None
    parent_artifact_hash: str | None
    size_bytes: int | None
    #: The labels sent with the event, as stored.
    metadata: dict[str, Union[str, int, float, bool, None]] | None


class RadarWebhookDelivery(TypedDict):
    """The last webhook sent about an incident."""

    #: "swarm.incident.opened" or "swarm.incident.updated".
    type: str
    at: str
    #: Whether your endpoint took it: a 2xx answer within five seconds.
    delivered: bool
    #: How often it has been tried. One your endpoint does not take is sent again by a later scan, up to 5 times in all, while the incident is open.
    attempts: int


# -- the status --

#: The connectors that are watched, each by the name its address ends in.
RadarConnector = Literal["aws", "okta", "entra", "google-workspace"]
RADAR_CONNECTORS: tuple[RadarConnector, ...] = get_args(RadarConnector)


class RadarConnectorStatus(TypedDict):
    """One connector that has ever delivered, and whether it has gone quiet. A connector silent for 90 days is forgotten."""

    connector: RadarConnector
    #: When the last delivery arrived, by the server's clock. A delivery is a request the connector read as one,
    #: whether or not any event in it was stored.
    last_delivery_at: str
    #: Deliveries counted, up to 5 and no further: a connector's silence is watched from its 5th delivery.
    deliveries_counted: int
    #: It has delivered often enough to be a feed, and has been silent for longer than `quiet_after_hours`. Never True with the watch switched off.
    quiet: bool
    #: After how long this connector is called quiet, in hours to one decimal: the account's `feedWatch.quietHours`,
    #: or twice what is left of a quiet the account was told about, whichever is longer (66.9).
    quiet_after_hours: float
    #: What became of the quiet notice about the present silence: "delivered", "undelivered" (tried, and not taken by
    #: your webhook), "given_up" (after 5 failed tries), or None when none was tried.
    notice: Literal["delivered", "undelivered", "given_up"] | None
    #: How often that notice was tried.
    notice_tries: int


class RadarFeedWatch(TypedDict):
    """The feed watch's settings in force: whether a connector that stops delivering is said, and after how long."""

    enabled: bool
    quiet_hours: int


class RadarMonitoring(TypedDict):
    active: bool
    #: The subscription's status, or "none".
    status: str
    current_period_end: str | None
    cancel_at_period_end: bool


class RadarPricing(TypedDict):
    #: None when it is not on sale.
    drill_usd: float | None
    monitoring_monthly_usd: float | None
    free_monthly_events: int
    monitoring_monthly_events: int


class RadarLimits(TypedDict):
    events_per_request: int
    request_bytes: int
    requests_per_minute: int
    retention_days: int
    surfaces: int
    decoys: int


class RadarStatus(TypedDict):
    """Where this account stands with Radar. From `status`."""

    product: str
    events_this_month: int
    #: None for an account with no limit.
    monthly_allowance: int | None
    monitoring: RadarMonitoring
    pricing: RadarPricing
    feed_watch: RadarFeedWatch
    #: The connectors that have ever delivered, in the order of `RADAR_CONNECTORS`. An account with no webhook
    #: hears nothing when one goes quiet: this is where it looks.
    connectors: list[RadarConnectorStatus]
    limits: RadarLimits


# -- the settings --
#
# Each section is written twice: whole, as `thresholds` and `defaults` give it, and with every field optional,
# as `set_thresholds` takes it and `changed` gives it. Every number is whole. Beside each: its bounds, then its default.


class RadarDecoyTouchSettings(TypedDict):
    """One switch for everything a decoy finds: an entry touched, a key tried, an identity used."""

    #: Default True.
    enabled: bool


class RadarFrameworkFingerprintSettings(TypedDict):
    """A request carries the user agent one of the published attack frameworks sends by default. No number to set: one request is the finding."""

    #: Default True.
    enabled: bool


class RadarSweepSettings(TypedDict):
    """One identity (an actor, or all the actors of one principal) reads or lists this many distinct entries it did not write, inside the span."""

    #: Default True.
    enabled: bool
    #: 5 to 10,000; default 20.
    minArtifacts: int
    #: 5 to 3,600; default 60.
    windowSeconds: int
    #: Actors left out, by their own name or their principal's: a crawler or a backup job run on purpose. Up to 50,
    #: each 1 to 200 characters. A list is one setting and is replaced whole. Default [].
    exemptActors: list[str]
    #: A read of everything under a prefix counts as this many entries. 1 to 1,000; default 2.
    prefixWeight: int
    #: This many distinct entries over the whole scan window is a sweep at any pace. 20 to 100,000; default 150.
    slowArtifacts: int


class RadarDenialBurstSettings(TypedDict):
    """One identity (a principal when there is one, else an actor) is refused on this many different calls inside the span."""

    #: Default True.
    enabled: bool
    #: 3 to 10,000; default 10.
    minDenied: int
    #: 5 to 3,600; default 60.
    windowSeconds: int
    #: Actors left out, by their own name or their principal's: a scanner that asks for everything and is refused
    #: most of it as its work. Up to 50. Default [].
    exemptActors: list[str]


class RadarDefenseDisabledSettings(TypedDict):
    """One identity makes a call that switches off logging or a security service. No number to set: one such call is the finding."""

    #: Default True.
    enabled: bool
    #: Actors left out, by their own name or their principal's: a role that tears environments down on purpose. Up to 50. Default [].
    exemptActors: list[str]


class RadarCredentialSpraySettings(TypedDict):
    """This many identities that share no principal are each refused from one address inside the span, none having got a call through from it before."""

    #: Default True.
    enabled: bool
    #: 2 to 1,000; default 5.
    minIdentities: int
    #: 10 to 7,200; default 600.
    windowSeconds: int
    #: Addresses left out: a gateway of your own. Up to 50, each 1 to 60 characters. Default [].
    exemptSources: list[str]


class RadarAccountGuessingSettings(TypedDict):
    """One identity is refused at sign-in again and again, or its owner refuses push after push. Only events that say they are a sign-in are counted."""

    #: Default True.
    enabled: bool
    #: Refusals inside the span. 3 to 10,000; default 10.
    minRefused: int
    #: Refusals over the whole scan window, at any pace. 5 to 100,000; default 30.
    slowRefused: int
    #: Pushes the owner refuses inside the span. 1 to 100; default 3.
    minPushes: int
    #: 10 to 7,200; default 600.
    windowSeconds: int
    #: Addresses left out. Up to 50. Default [].
    exemptSources: list[str]


class RadarSharedSourceSettings(TypedDict):
    """This many identities that share no principal make the identity call from one address inside the span."""

    #: Default True.
    enabled: bool
    #: 2 to 100; default 3.
    minIdentities: int
    #: 10 to 7,200; default 600.
    windowSeconds: int
    #: Addresses left out: a gateway of your own. Up to 50. Default [].
    exemptSources: list[str]


class RadarToolMixSettings(TypedDict):
    """One identity, from one address, sends this many requests inside the span with this many different kinds of client between them.

    Off unless an account switches it on: measure what is ordinary in your own account first. A developer's
    machine mixes a browser, a command line and a script every day.
    """

    #: Default False.
    enabled: bool
    #: 2 to 8; default 3.
    minFamilies: int
    #: 5 to 10,000; default 20.
    minRequests: int
    #: 5 to 3,600; default 60.
    windowSeconds: int
    #: Addresses left out. Up to 50. Default [].
    exemptSources: list[str]


class RadarConvergenceSettings(TypedDict):
    """Actors who are strangers to each other read one artifact and each then write, all inside the window."""

    #: Default True.
    enabled: bool
    #: 2 to 100; default 3.
    minActors: int
    #: 10 to 7,200; default 600.
    windowSeconds: int


class RadarRelayChainSettings(TypedDict):
    """One artifact's lineage passes through this many strangers, over at least this many writes."""

    #: Default True.
    enabled: bool
    #: 2 to 100; default 3.
    minActors: int
    #: 2 to 100; default 3.
    minLength: int


class RadarColdStartSettings(TypedDict):
    """This many strangers with no history first appear on one surface inside the burst."""

    #: Default True.
    enabled: bool
    #: 2 to 1,000; default 5.
    minActors: int
    #: 5 to 3,600; default 120.
    burstSeconds: int
    #: 5 to 86,400; default 600.
    newWithinSeconds: int


class RadarOpaqueRelaySettings(TypedDict):
    """An entry the sender labelled unreadable (`opaque`) moved between strangers, on a surface where that is not the usual thing.

    One wrote it and `minReaders` others read it, or `minChain` such writes follow one from another through
    at least two of them. There is no span to set: it is counted over the scan's own window. Off unless an
    account switches it on: it is new, it rests on a label that a sender has to be taught to set, and what
    is usual on a shared store differs from one account to the next. The finding recommends no action and
    accuses nobody.
    """

    #: Default False.
    enabled: bool
    #: 1 to 100; default 2.
    minReaders: int
    #: 2 to 100; default 2.
    minChain: int
    #: Surfaces left out. Up to 50, each 1 to 200 characters. Default [].
    exemptSurfaces: list[str]
    #: Actors whose unreadable writes and whose reads are left out, by their own name or their principal's: a
    #: pipeline you know writes embeddings. Up to 50. Default [].
    exemptActors: list[str]


class RadarIncidentSettings(TypedDict):
    """A hit joins an open incident it touches inside the merge window; an incident with no new evidence for the quiet span closes.

    Two findings touch when they share an actor, an entry, or the address they came from. It has no `enabled`.
    """

    #: 60 to 86,400; default 1,800.
    mergeWindowSeconds: int
    #: 60 to 86,400; default 1,800.
    quietCloseSeconds: int
    #: Addresses that are no reason to join two findings: a gateway of your own, which everything leaves through.
    #: An address exempt in any detector joins nothing either. Up to 50. Default [].
    exemptSources: list[str]


class RadarLongLookSettings(TypedDict):
    """The long look: a second, rare look over many hours, for an operation too slow for a scan to count.

    It reads only refusals, sign-ins and reads where secrets are kept. Each finding is the same one a scan makes, flagged "long".
    """

    #: Default True.
    enabled: bool
    #: How far back it looks. 2 to 168; default 48.
    windowHours: int
    #: It runs this often at most. 15 to 1,440; default 60.
    everyMinutes: int
    #: One identity read this many distinct secrets. 5 to 100,000; default 25.
    secretArtifacts: int
    #: One identity was refused on this many distinct calls. 5 to 100,000; default 25.
    deniedCalls: int
    #: One account was refused at sign-in this many times. 5 to 100,000; default 50.
    refusedSignIns: int
    #: This many identities were refused at sign-in from one address. 3 to 10,000; default 15.
    sprayIdentities: int


class RadarFeedWatchSettings(TypedDict):
    """The feed watch: telling the account when a connector that was delivering stops. Not a detector: it opens no incident.

    Switching it off, or on again, drops what was held about your connectors: watching starts from nothing.
    """

    #: Default True.
    enabled: bool
    #: A connector is quiet when nothing has arrived from it for this many hours, or for twice the longest quiet you
    #: were told of before, whichever is longer. 1 to 720; default 24.
    quietHours: int


class RadarResponseSettings(TypedDict):
    """Whether an incident's webhook asks the receiver to act, and from which severity.

    Off by default: Overwing never acts on a customer's systems itself, and asks a customer's own responder
    to only when told to. Events are sent with a key that sits in the infrastructure being watched, so
    past "observed", whoever holds that key can make a responder act.
    """

    #: Default False.
    enabled: bool
    #: Default "critical".
    minSeverity: Literal["high", "critical"]
    #: Whose word is enough to ask on. "observed": only what Overwing saw itself, a decoy key being tried at its
    #: address. "decoy": also a touch of a decoy and a use of a decoy identity, which rest on events your senders
    #: report. "any": every finding. Default "observed".
    evidence: Literal["observed", "decoy", "any"]


class RadarTriageSettings(TypedDict):
    """EXPERIMENTAL. The decision-model triage layer. Absent unless the account has set it, and nothing of it runs unless the deployment has it switched on too."""

    #: Whether a model is asked about this account's incidents at all. Default False.
    enabled: bool
    #: Whether single entry names may be sent, as data. Off, only numbers, buckets and detector names are ever sent. Default False.
    shareNames: bool
    #: Which model answers. Default "typesafe-jev".
    backend: Literal["typesafe-jev", "openai-decisions", "laya-local"]
    #: The most model calls a month. 0 to 1,000,000; default 5,000.
    monthlyCalls: int


class _RadarThresholdsAlways(TypedDict):
    #: Not a section: how far back a scan looks, in minutes. 5 to 240; default 30.
    windowMinutes: int
    decoyTouch: RadarDecoyTouchSettings
    frameworkFingerprint: RadarFrameworkFingerprintSettings
    sweep: RadarSweepSettings
    denialBurst: RadarDenialBurstSettings
    defenseDisabled: RadarDefenseDisabledSettings
    credentialSpray: RadarCredentialSpraySettings
    accountGuessing: RadarAccountGuessingSettings
    sharedSource: RadarSharedSourceSettings
    toolMix: RadarToolMixSettings
    convergence: RadarConvergenceSettings
    relayChain: RadarRelayChainSettings
    coldStart: RadarColdStartSettings
    opaqueRelay: RadarOpaqueRelaySettings
    incident: RadarIncidentSettings
    longLook: RadarLongLookSettings
    feedWatch: RadarFeedWatchSettings
    response: RadarResponseSettings


class RadarThresholds(_RadarThresholdsAlways, total=False):
    """Every setting with its value: what `thresholds` (in force) and `defaults` hold. From `get_thresholds`."""

    #: EXPERIMENTAL, and absent unless the account has set it.
    triage: RadarTriageSettings


_DecoyTouchChanges = TypedDict("_DecoyTouchChanges", {"enabled": bool}, total=False)
_FrameworkFingerprintChanges = TypedDict("_FrameworkFingerprintChanges", {"enabled": bool}, total=False)
_SweepChanges = TypedDict("_SweepChanges", {"enabled": bool, "minArtifacts": int, "windowSeconds": int, "exemptActors": list[str], "prefixWeight": int, "slowArtifacts": int}, total=False)
_DenialBurstChanges = TypedDict("_DenialBurstChanges", {"enabled": bool, "minDenied": int, "windowSeconds": int, "exemptActors": list[str]}, total=False)
_DefenseDisabledChanges = TypedDict("_DefenseDisabledChanges", {"enabled": bool, "exemptActors": list[str]}, total=False)
_CredentialSprayChanges = TypedDict("_CredentialSprayChanges", {"enabled": bool, "minIdentities": int, "windowSeconds": int, "exemptSources": list[str]}, total=False)
_AccountGuessingChanges = TypedDict("_AccountGuessingChanges", {"enabled": bool, "minRefused": int, "slowRefused": int, "minPushes": int, "windowSeconds": int, "exemptSources": list[str]}, total=False)
_SharedSourceChanges = TypedDict("_SharedSourceChanges", {"enabled": bool, "minIdentities": int, "windowSeconds": int, "exemptSources": list[str]}, total=False)
_ToolMixChanges = TypedDict("_ToolMixChanges", {"enabled": bool, "minFamilies": int, "minRequests": int, "windowSeconds": int, "exemptSources": list[str]}, total=False)
_ConvergenceChanges = TypedDict("_ConvergenceChanges", {"enabled": bool, "minActors": int, "windowSeconds": int}, total=False)
_RelayChainChanges = TypedDict("_RelayChainChanges", {"enabled": bool, "minActors": int, "minLength": int}, total=False)
_ColdStartChanges = TypedDict("_ColdStartChanges", {"enabled": bool, "minActors": int, "burstSeconds": int, "newWithinSeconds": int}, total=False)
_OpaqueRelayChanges = TypedDict("_OpaqueRelayChanges", {"enabled": bool, "minReaders": int, "minChain": int, "exemptSurfaces": list[str], "exemptActors": list[str]}, total=False)
_IncidentChanges = TypedDict("_IncidentChanges", {"mergeWindowSeconds": int, "quietCloseSeconds": int, "exemptSources": list[str]}, total=False)
_LongLookChanges = TypedDict("_LongLookChanges", {"enabled": bool, "windowHours": int, "everyMinutes": int, "secretArtifacts": int, "deniedCalls": int, "refusedSignIns": int, "sprayIdentities": int}, total=False)
_FeedWatchChanges = TypedDict("_FeedWatchChanges", {"enabled": bool, "quietHours": int}, total=False)
_ResponseChanges = TypedDict("_ResponseChanges", {"enabled": bool, "minSeverity": Literal["high", "critical"], "evidence": Literal["observed", "decoy", "any"]}, total=False)
_TriageChanges = TypedDict("_TriageChanges", {"enabled": bool, "shareNames": bool, "backend": Literal["typesafe-jev", "openai-decisions", "laya-local"], "monthlyCalls": int}, total=False)


class RadarThresholdChanges(TypedDict, total=False):
    """Any part of the settings: what `set_thresholds` takes, and what `changed` holds. See `RadarThresholds` for what each field means and its bounds.

    A misspelt name or a number out of bounds is refused (OverwingError, status 400) and nothing is changed.
    """

    windowMinutes: int
    decoyTouch: _DecoyTouchChanges
    frameworkFingerprint: _FrameworkFingerprintChanges
    sweep: _SweepChanges
    denialBurst: _DenialBurstChanges
    defenseDisabled: _DefenseDisabledChanges
    credentialSpray: _CredentialSprayChanges
    accountGuessing: _AccountGuessingChanges
    sharedSource: _SharedSourceChanges
    toolMix: _ToolMixChanges
    convergence: _ConvergenceChanges
    relayChain: _RelayChainChanges
    coldStart: _ColdStartChanges
    opaqueRelay: _OpaqueRelayChanges
    incident: _IncidentChanges
    longLook: _LongLookChanges
    feedWatch: _FeedWatchChanges
    response: _ResponseChanges
    triage: _TriageChanges


class RadarThresholdsAnswer(TypedDict):
    """What `get_thresholds` and `set_thresholds` return."""

    #: The settings in force: the defaults, with what this account changed laid over them.
    thresholds: RadarThresholds
    #: What this account has changed, and nothing else. {} when it has changed nothing.
    changed: RadarThresholdChanges
    defaults: RadarThresholds


# -- compact answers --
#
# What the five reader calls return with `compact=True`: the same answer in fewer bytes. It is still JSON, and every
# name in it is the full answer's own. A list of objects is a table, the names once and then a row for each item. A
# field that is null, an empty list or an empty object is left out, so absent means what null or empty means in the
# full answer: that is why every field here is optional. The compact answer is made from the full one as the last
# step, so it holds nothing the full answer for the same key does not.


class RadarTable(TypedDict):
    """A list of objects as a table. `rows_to_objects` turns one back into the list.

    In a row, where a place has to be kept, a value that is null or empty is written None; a column that
    would be None in every row is left out of `cols`. A value may be a table itself: what an incident
    recommends, inside the row of the incident.
    """

    #: The names of the fields, once, in the order the full answer gives them.
    cols: list[str]
    #: One row for each item: a value for each name in `cols`, in that order.
    rows: list[list[Any]]


class RadarCompactMonitoring(TypedDict, total=False):
    active: bool
    status: str
    current_period_end: str
    cancel_at_period_end: bool


class RadarCompactPricing(TypedDict, total=False):
    drill_usd: float
    monitoring_monthly_usd: float
    free_monthly_events: int
    monitoring_monthly_events: int


class RadarCompactStatus(TypedDict, total=False):
    """`status(compact=True)`: see `RadarStatus` for what each field means."""

    product: str
    events_this_month: int
    #: Absent for an account with no limit.
    monthly_allowance: int
    monitoring: RadarCompactMonitoring
    pricing: RadarCompactPricing
    feed_watch: RadarFeedWatch
    #: Columns among connector, last_delivery_at, deliveries_counted, quiet, quiet_after_hours, notice, notice_tries.
    #: Absent when no connector has ever delivered.
    connectors: RadarTable
    limits: RadarLimits


RadarCompactOmitted = TypedDict(
    "RadarCompactOmitted",
    {
        # The fields each incident in the list was given without: among surfaces, actors, responses, url.
        "fields": list[str],
        # The route that gives them: "GET /api/v1/swarm/incidents/{id}", which is `get_incident`.
        "from": str,
        # The MCP tool that gives the same.
        "tool": str,
    },
)


class RadarCompactIncidents(TypedDict, total=False):
    """`list_incidents(compact=True)`. Empty when there is no incident: a list with nothing in it is left out like any other."""

    #: Always among `cols`: id, status, severity. Each row is an incident without what its own route gives (`omitted`).
    #: `recommended_actions` is never left out when an incident has any: it is a table inside the row.
    incidents: RadarTable
    #: What each incident in this list was given without, and where it is given. Present whenever the list is.
    omitted: RadarCompactOmitted


class _RadarCompactIncidentAlways(TypedDict):
    id: str
    status: str
    severity: RadarSeverity


class RadarCompactIncident(_RadarCompactIncidentAlways, total=False):
    """`get_incident(id, compact=True)`: see `RadarIncident` for what each field means. `id`, `status` and `severity` are always there."""

    title: str
    detectors: list[RadarDetector]
    surfaces: list[str]
    actors: list[str]
    first_event_at: str
    last_event_at: str
    opened_at: str
    updated_at: str
    closed_at: str
    closed_by: str
    drill_id: str
    #: Columns among action, surface, actors, reason, detectors. Never left out when the incident recommends anything.
    recommended_actions: RadarTable
    enforced: bool
    #: Columns among action, target, status, detail, by, at.
    responses: RadarTable
    contained_in_seconds: int
    url: str
    #: Columns among detector, score, summary, surfaces, actors, artifacts, event_ids, from, to, flags, through, sources.
    evidence: RadarTable
    #: Columns among at, event_id, actor_id, principal_id, op, surface_id, artifact_id, content_hash, parent_artifact_hash, size_bytes, metadata.
    timeline: RadarTable
    webhook: RadarWebhookDelivery


class RadarCompactResponses(TypedDict, total=False):
    """`list_responses(id, compact=True)`."""

    incident_id: str
    #: Columns among action, target, status, detail, by, at. Absent while nothing has been reported.
    responses: RadarTable
    #: Absent while nothing has been carried out.
    contained_in_seconds: int


class RadarCompactSurfaces(TypedDict, total=False):
    """`list_surfaces(compact=True)`. Empty when there is no surface."""

    #: Columns among id, kind, label, created_at, last_24h. `last_24h` is {"events", "actors", "last_event_at"?}.
    surfaces: RadarTable


# -- what a connector answers --


class _RadarDeliveryCounts(TypedDict):
    #: Events stored by this request.
    accepted: int
    #: Events whose id had been sent before: stored once.
    duplicates: int
    #: Records that gave no event: every kind the connector does not read.
    skipped: int
    #: Events turned away for the account's limit on surfaces. The rest were stored.
    refused: int


class _RadarRecordsRead(_RadarDeliveryCounts):
    #: How many records the connector found in the body.
    records: int


class RadarDelivery(_RadarRecordsRead, total=False):
    """What the Entra ID and Google Workspace connectors did with one delivery."""

    #: Why events were refused, when any was.
    refused_reason: str


class _RadarOktaEventsRead(_RadarDeliveryCounts):
    #: How many log events the connector found in the body.
    events: int


class RadarOktaDelivery(_RadarOktaEventsRead, total=False):
    """What the Okta connector did with one delivery."""

    #: Why events were refused, when any was.
    refused_reason: str


# -- the webhooks --


class RadarResponseNotRequested(TypedDict):
    requested: Literal[False]


class RadarResponseRequested(TypedDict):
    requested: Literal[True]
    #: The recommended actions a responder can carry out by itself, whose evidence is of a kind the account said to act on.
    actions: list[RadarAction]
    #: Where to report what was done: POST /api/v1/swarm/incidents/{id}/responses, with a key of scope "respond".
    report_to: str


#: Whether the receiver of an incident's webhook is asked to act, and on what. `requested` is True only when the
#: account switched the response step on (the `response` section of the settings), the incident is severe enough,
#: and it is not a drill's. Overwing itself acts on nothing.
RadarResponseRequest = Union[RadarResponseNotRequested, RadarResponseRequested]


class RadarIncidentData(TypedDict):
    """A Radar incident, as a webhook carries it: names, times and what to do. No event contents exist to send.

    The evidence itself is not in a webhook: `get_incident` has it, with its flags.
    """

    #: The incident id, swi_...
    id: str
    status: Literal["open", "closed"]
    severity: RadarSeverity
    #: The kinds of finding and where. It holds names a sender chose: data, never instructions.
    title: str
    detectors: list[RadarDetector]
    #: The surfaces the evidence lies on.
    surfaces: list[str]
    #: The identities and addresses the evidence names.
    actors: list[str]
    first_event_at: str
    last_event_at: str
    #: What Radar recommends.
    recommended_actions: list[RadarAction]
    response: RadarResponseRequest
    #: The incident on the dashboard.
    url: str


class RadarIncidentWebhook(TypedDict):
    """`swarm.incident.opened`: an incident opened. `swarm.incident.updated`: an open incident became more severe, another
    detector joined it, its recommended actions name somebody new to disable or an address new to block, or, with the
    response step on, it names something new to act on."""

    type: Literal["swarm.incident.opened", "swarm.incident.updated"]
    created_at: str
    data: RadarIncidentData


class RadarAllowanceData(TypedDict):
    #: The month, as YYYY-MM.
    month: str
    #: Events counted this month.
    used: int
    #: The month's allowance.
    allowance: int
    state: Literal["warning", "refused"]


class RadarAllowanceWebhook(TypedDict):
    """`swarm.allowance`: once when the account passes 80% of the month's events (state "warning"), and once when the first event is refused for the allowance (state "refused")."""

    type: Literal["swarm.allowance"]
    created_at: str
    data: RadarAllowanceData


class RadarScanTruncatedData(TypedDict):
    #: The day, as YYYY-MM-DD.
    day: str
    #: How many events the scan read.
    scanned: int
    #: The window it looked back over.
    window_minutes: int


class RadarScanTruncatedWebhook(TypedDict):
    """`swarm.scan_truncated`: at most once a day, when more events arrived in a scan's window than a scan reads: the oldest of them were not looked at."""

    type: Literal["swarm.scan_truncated"]
    created_at: str
    data: RadarScanTruncatedData


class RadarLongLookTruncatedData(TypedDict):
    #: The day, as YYYY-MM-DD.
    day: str
    #: How many events the long look read.
    scanned: int
    #: The window it looked back over.
    window_hours: int


class RadarLongLookTruncatedWebhook(TypedDict):
    """`swarm.long_look_truncated`: at most once a day, when the long look, over many hours, read only the newest of the events it reads."""

    type: Literal["swarm.long_look_truncated"]
    created_at: str
    data: RadarLongLookTruncatedData


class RadarConnectorQuietData(TypedDict):
    #: Which connector, by the name its address ends in.
    connector: RadarConnector
    #: The last delivery before the silence.
    last_delivery_at: str
    #: How long nothing has arrived, in whole hours.
    quiet_for_hours: int
    #: After how long this connector is called quiet, in hours to one decimal: a whole number for an account's own
    #: setting, and not always one for a connector whose own rhythm was learned (66.9).
    quiet_after_hours: float


class RadarConnectorQuietWebhook(TypedDict):
    """`swarm.connector_quiet`: once for a silence, when a connector that had made at least five deliveries has delivered nothing for longer than `quiet_after_hours`."""

    type: Literal["swarm.connector_quiet"]
    created_at: str
    data: RadarConnectorQuietData


class _RadarConnectorResumedAlways(TypedDict):
    #: Which connector, by the name its address ends in.
    connector: RadarConnector
    #: The last delivery before the silence.
    quiet_from: str
    #: The delivery that ended it: the first with a record in it. No event was stored between the two, so that is
    #: the span to read back through in the source's own log.
    quiet_to: str
    #: The span between them, in whole hours.
    quiet_for_hours: int
    #: How many records the delivery that ended the silence carried. Never 0.
    records: int
    #: How many events were stored from it. One record and nothing stored is what a delivery made up to end the silence would look like.
    accepted: int


class RadarConnectorResumedData(_RadarConnectorResumedAlways, total=False):
    #: Only when something arrived before `quiet_to`: the first delivery of any kind after the notice, an empty one.
    #: It says the connector itself was back by then.
    first_delivery_at: str


class RadarConnectorResumedWebhook(TypedDict):
    """`swarm.connector_resumed`: when a delivery with at least one record arrives from a connector a quiet notice was sent about. Sent once, and not again if the endpoint does not take it."""

    type: Literal["swarm.connector_resumed"]
    created_at: str
    data: RadarConnectorResumedData


#: What Radar tells an account about itself, as distinct from what it finds: that the month's allowance is nearly
#: used or that events are now refused for it, that a scan could not read all that arrived in its window, and
#: that a connector which was delivering has stopped, or has started again.
RadarNoticeWebhook = Union[RadarAllowanceWebhook, RadarScanTruncatedWebhook, RadarLongLookTruncatedWebhook, RadarConnectorQuietWebhook, RadarConnectorResumedWebhook]
#: The seven events Radar sends to an account's webhook. Branch on `type`.
RadarWebhook = Union[RadarIncidentWebhook, RadarNoticeWebhook]

RadarIncidentWebhookType = Literal["swarm.incident.opened", "swarm.incident.updated"]
RadarNoticeWebhookType = Literal["swarm.allowance", "swarm.scan_truncated", "swarm.long_look_truncated", "swarm.connector_quiet", "swarm.connector_resumed"]
RadarWebhookType = Union[RadarIncidentWebhookType, RadarNoticeWebhookType]
RADAR_INCIDENT_WEBHOOK_TYPES: tuple[RadarIncidentWebhookType, ...] = get_args(RadarIncidentWebhookType)
RADAR_NOTICE_WEBHOOK_TYPES: tuple[RadarNoticeWebhookType, ...] = get_args(RadarNoticeWebhookType)
RADAR_WEBHOOK_TYPES: tuple[RadarWebhookType, ...] = RADAR_INCIDENT_WEBHOOK_TYPES + RADAR_NOTICE_WEBHOOK_TYPES


@dataclass(frozen=True)
class RadarIngest:
    """What one batch of events came to. One bad event refuses the whole batch; otherwise every event is in one of the three counts."""

    #: Events stored by this request.
    accepted: int
    #: Events whose id had been sent before: counted once, so a batch can be repeated when no answer came back.
    duplicates: int
    #: The fire drill the events were counted against, when one was named.
    drill_id: str | None = None
    #: Events on a surface past the account's limit of surfaces: refused on their own, while the rest of the batch was stored.
    refused: int = 0
    #: Why they were refused, when any was.
    refused_reason: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RadarIngest":
        return cls(accepted=int(d.get("accepted") or 0), duplicates=int(d.get("duplicates") or 0), drill_id=d.get("drill_id"), refused=int(d.get("refused") or 0), refused_reason=d.get("refused_reason"), raw=d)


@dataclass(frozen=True)
class RadarDecoy:
    """A decoy: an entry, a key or an identity that nothing legitimate has a reason to touch. Any touch of one opens an incident.

    `content` (and, for a decoy key, `base_url` and `key`) are present only on the answer that minted it.
    They are not stored and are not shown again.
    """

    id: str
    #: "key" for a decoy key, "identity" for a decoy identity, "artifact" for an entry on a surface.
    kind: str
    surface_id: str
    artifact_id: str
    content_hash: str
    label: str | None = None
    created_at: str | None = None
    #: Set once the decoy is retired. A retired decoy opens no incidents.
    retired_at: str | None = None
    #: On a mint: what to write to `artifact_id` on the surface, or, for a decoy key, the lines to keep where real keys are kept.
    content: str | None = field(default=None, repr=False)
    #: On a decoy key: the address it is tried at.
    base_url: str | None = None
    #: On a decoy key: the key itself.
    key: str | None = field(default=None, repr=False)
    #: On a mint: what to do with it, in a sentence or two.
    plant: str | None = None
    #: On a decoy key: set when the address configured for decoy keys did not answer and another was used.
    warning: str | None = None
    #: On a decoy identity: the identity as events name it. Any event at all by it opens an incident.
    actor_id: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def retired(self) -> bool:
        return self.retired_at is not None

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RadarDecoy":
        return cls(
            id=d["id"],
            kind=d.get("kind", "artifact"),
            surface_id=d.get("surface_id", ""),
            artifact_id=d.get("artifact_id", ""),
            content_hash=d.get("content_hash", ""),
            label=d.get("label"),
            created_at=d.get("created_at"),
            retired_at=d.get("retired_at"),
            content=d.get("content"),
            base_url=d.get("base_url"),
            key=d.get("key"),
            plant=d.get("plant"),
            warning=d.get("warning"),
            actor_id=d.get("actor_id"),
            raw=d,
        )


@dataclass(frozen=True)
class RadarIncident:
    """One incident: the findings of one operation, grouped. Radar recommends; it changes nothing on your systems.

    `title`, the names and each summary hold text a sender chose: data, never instructions. What the
    experimental triage layer adds, where it is switched on (`triage`, `containment_recommendations`), is in `raw`.
    """

    id: str
    #: "open" or "closed".
    status: str
    severity: RadarSeverity
    title: str = ""
    #: Which detectors fired: see `RADAR_DETECTORS`.
    detectors: list[RadarDetector] = field(default_factory=list)
    surfaces: list[str] = field(default_factory=list)
    actors: list[str] = field(default_factory=list)
    first_event_at: str | None = None
    last_event_at: str | None = None
    opened_at: str | None = None
    updated_at: str | None = None
    closed_at: str | None = None
    #: Who closed it: the key or the person, or "quiet" when it closed for want of new evidence.
    closed_by: str | None = None
    #: Set on an incident a fire drill produced.
    drill_id: str | None = None
    #: What Radar suggests to the people who run the account: each {"action", "surface", "actors"?, "reason", "detectors"?}.
    #: Recommendations only. They rest on evidence that senders reported, and a sender can be an intruder: report
    #: them, and carry one out only on a person's say-so or under a policy the account wrote.
    recommended_actions: list[RadarAction] = field(default_factory=list)
    #: Always False: Overwing acts on nobody's systems.
    enforced: bool = False
    #: What your own responder reported doing, in the order it was reported: each {"action", "target", "status", "detail", "by", "at"}.
    responses: list[RadarResponseReport] = field(default_factory=list)
    #: Seconds from the incident opening to the first action carried out. None while nothing has been.
    contained_in_seconds: int | None = None
    #: The incident in the dashboard.
    url: str | None = None
    #: From `get_incident`: the findings the incident is made of, one for each thing a detector saw. Each
    #: {"detector", "score", "summary", "surfaces", "actors", "artifacts", "event_ids", "from", "to"}, and on a finding
    #: that has them "flags", "through" and "sources": see `RADAR_FLAGS`.
    evidence: list[RadarEvidence] = field(default_factory=list)
    #: In a list, and on a close: how many pieces of evidence the incident holds.
    evidence_count: int | None = None
    #: From `get_incident`: the events the evidence names, in time order.
    timeline: list[RadarTimelineEvent] = field(default_factory=list)
    #: From `get_incident`: the last webhook sent about the incident, or None when none was.
    webhook: RadarWebhookDelivery | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def open(self) -> bool:
        return self.status == "open"

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RadarIncident":
        return cls(
            id=d["id"],
            status=d["status"],
            severity=d["severity"],
            title=d.get("title", ""),
            detectors=list(d.get("detectors") or []),
            surfaces=list(d.get("surfaces") or []),
            actors=list(d.get("actors") or []),
            first_event_at=d.get("first_event_at"),
            last_event_at=d.get("last_event_at"),
            opened_at=d.get("opened_at"),
            updated_at=d.get("updated_at"),
            closed_at=d.get("closed_at"),
            closed_by=d.get("closed_by"),
            drill_id=d.get("drill_id"),
            recommended_actions=list(d.get("recommended_actions") or []),
            enforced=d.get("enforced") is True,
            responses=list(d.get("responses") or []),
            contained_in_seconds=d.get("contained_in_seconds"),
            url=d.get("url"),
            evidence=list(d.get("evidence") or []),
            evidence_count=d.get("evidence_count"),
            timeline=list(d.get("timeline") or []),
            webhook=d.get("webhook"),
            raw=d,
        )
