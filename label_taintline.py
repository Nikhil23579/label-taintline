#!/usr/bin/env python3
"""label-taintline — hunting consent leaks through derived data in a local
model of Adobe Experience Platform (AEP) data governance.

The one failure mode this project targets: governance is checked on the
*source* dataset, then a team builds a derived dataset, segment, feature
table, or lookalike seed from it — and the DULE-style labels and consent
restrictions do not follow. The derived asset looks clean, so it activates
to marketing / third-party destinations carrying contract-only (C1),
sensitive (S1), or directly identifiable (I1) data, and segment members
who opted out. Nothing alarms, because every check that ran, passed.

label-taintline treats labels and consent restrictions as *taint*: they
propagate through lineage (joins, segment builds, aggregates, model
outputs, second- and third-order derivations) whether or not anyone
re-declared them on the derived asset. It finds the label gaps, evaluates
activation against the *effective* (inherited) labels, checks segment
membership against contributor consent, and explains every denial.

This is NOT Adobe software and makes no Adobe API calls. It is a small,
stdlib-only simulation of the concepts an AEP consultant works with daily.
All data is synthetic and seeded. No employer data, no real customer data.
Label definitions below are a simplified local model of DULE concepts,
not Adobe's label catalogue.

Run:
    python3 label_taintline.py --demo        # small readable walkthrough
    python3 label_taintline.py --benchmark   # seeded benchmark vs baseline
    python3 label_taintline.py --file sample_taintline.json
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from collections import Counter
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Vocabulary: labels, purposes, consent, jurisdictions, destinations
# ---------------------------------------------------------------------------

# Simplified DULE-style labels (local model, not Adobe's catalogue):
LABELS = {
    "C1": "contract-only: collected to fulfil a contract; no marketing, "
          "personalization, or third-party use",
    "C2": "combination-restricted: must not be combined with other "
          "datasets or shared with third parties",
    "I1": "directly identifiable: can identify a person on its own "
          "(email, phone, name)",
    "I2": "indirectly identifiable: can identify a person combined with "
          "other data (cookie/ECID, device id, coarse location)",
    "S1": "sensitive: health, precise location, beliefs, etc.; never for "
          "marketing or third-party sharing",
}

PURPOSES = {
    "marketing_email",
    "marketing_sms",
    "personalization",
    "analytics",
    "third_party_sharing",
}
MARKETING_PURPOSES = {"marketing_email", "marketing_sms"}
CONSENT_VALUES = {"opt_in", "opt_out", "unknown"}
JURISDICTIONS = {"EU", "CA", "US"}  # GDPR-style, CCPA-style, other US

# Destination -> the purpose it serves. A destination cannot be used for a
# purpose other than its own; that mismatch is itself a policy denial.
DESTINATIONS = {
    "email_service": "marketing_email",
    "sms_gateway": "marketing_sms",
    "personalization_engine": "personalization",
    "analytics_warehouse": "analytics",
    "ad_network": "third_party_sharing",
}


class SchemaError(ValueError):
    """Raised when a record does not match the expected shape."""


# ---------------------------------------------------------------------------
# Datasets with field-level labels, and profiles with per-purpose consent
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Field:
    name: str
    labels: frozenset = frozenset()

    def __post_init__(self):
        unknown = set(self.labels) - set(LABELS)
        if unknown:
            raise SchemaError(f"field {self.name!r}: unknown labels {sorted(unknown)}")


@dataclass(frozen=True)
class Dataset:
    name: str
    fields: tuple  # tuple[Field, ...]

    @property
    def labels(self) -> set:
        """Dataset-level label set = union of its field labels (as in AEP,
        where a dataset inherits the labels applied to its fields)."""
        out = set()
        for f in self.fields:
            out |= set(f.labels)
        return out

    def fields_with(self, label: str) -> list:
        return [f.name for f in self.fields if label in f.labels]

    def subset(self, field_names) -> "Dataset":
        keep = set(field_names)
        return Dataset(self.name, tuple(f for f in self.fields if f.name in keep))


def validate_dataset(rec) -> Dataset:
    if not isinstance(rec, dict) or "name" not in rec or "fields" not in rec:
        raise SchemaError("dataset must be an object with name and fields")
    fields = []
    for f in rec["fields"]:
        if not isinstance(f, dict) or "name" not in f:
            raise SchemaError("each field must be an object with a name")
        fields.append(Field(f["name"], frozenset(f.get("labels", []))))
    if not fields:
        raise SchemaError(f"dataset {rec['name']!r} has no fields")
    return Dataset(rec["name"], tuple(fields))


@dataclass
class Profile:
    profile_id: str
    jurisdiction: str = "US"
    consent: dict = field(default_factory=dict)  # purpose -> consent value
    erasure_requested: bool = False   # GDPR-style right to erasure
    do_not_sell: bool = False         # CCPA-style do-not-sell/share
    is_minor: bool = False            # under-16 style protections

    def consent_for(self, purpose: str) -> str:
        return self.consent.get(purpose, "unknown")


def validate_profile(rec) -> Profile:
    if not isinstance(rec, dict) or "profile_id" not in rec:
        raise SchemaError("profile must be an object with profile_id")
    jurisdiction = rec.get("jurisdiction", "US")
    if jurisdiction not in JURISDICTIONS:
        raise SchemaError(f"unknown jurisdiction: {jurisdiction!r}")
    consent = rec.get("consent", {})
    if not isinstance(consent, dict):
        raise SchemaError("consent must be an object of purpose -> value")
    for purpose, value in consent.items():
        if purpose not in PURPOSES:
            raise SchemaError(f"unknown consent purpose: {purpose!r}")
        if value not in CONSENT_VALUES:
            raise SchemaError(f"invalid consent value for {purpose}: {value!r}")
    return Profile(
        profile_id=rec["profile_id"],
        jurisdiction=jurisdiction,
        consent=dict(consent),
        erasure_requested=bool(rec.get("erasure_requested", False)),
        do_not_sell=bool(rec.get("do_not_sell", False)),
        is_minor=bool(rec.get("is_minor", False)),
    )


class ConsentStore:
    """Per-profile, per-purpose consent with an audit trail.

    Updates are timestamp-ordered: a stale consent event never overwrites a
    newer one (a delayed opt_in must not resurrect consent after opt_out).
    """

    def __init__(self):
        self._state = {}   # (profile_id, purpose) -> (value, timestamp)
        self.audit = []    # (profile_id, purpose, value, timestamp, applied)

    def apply(self, profile_id, purpose, value, timestamp) -> bool:
        if purpose not in PURPOSES:
            raise SchemaError(f"unknown consent purpose: {purpose!r}")
        if value not in CONSENT_VALUES:
            raise SchemaError(f"invalid consent value: {value!r}")
        current = self._state.get((profile_id, purpose))
        applied = current is None or timestamp >= current[1]
        if applied:
            self._state[(profile_id, purpose)] = (value, timestamp)
        self.audit.append((profile_id, purpose, value, timestamp, applied))
        return applied

    def get(self, profile_id, purpose) -> str:
        entry = self._state.get((profile_id, purpose))
        return entry[0] if entry else "unknown"

    def apply_to(self, profile: Profile) -> Profile:
        for purpose in PURPOSES:
            value = self.get(profile.profile_id, purpose)
            if value != "unknown" or purpose in profile.consent:
                profile.consent[purpose] = value
        return profile


# ---------------------------------------------------------------------------
# Policy evaluation: explainable deny reasons, never short-circuited
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DenyReason:
    code: str        # stable machine-readable policy code
    message: str     # human-readable explanation for an auditor/interview
    fields: tuple = ()  # offending field names, when field-level


@dataclass(frozen=True)
class Decision:
    allowed: bool
    profile_id: str
    dataset: str
    destination: str
    purpose: str
    reasons: tuple = ()  # tuple[DenyReason, ...]; empty iff allowed

    @property
    def codes(self) -> list:
        return [r.code for r in self.reasons]


def _consent_denials(profile: Profile, purpose: str) -> list:
    """Consent + jurisdiction rules.

    GDPR-style (EU): marketing, personalization, third-party sharing and
    analytics all need opt_in; unknown is not consent.
    CCPA-style (CA) / other US: opt-out regime for email, analytics,
    personalization and sharing (unknown allowed, opt_out denies), except
    SMS, which needs express opt_in everywhere (TCPA-style).
    """
    value = profile.consent_for(purpose)
    if value == "opt_out":
        return [DenyReason(
            "CONSENT_OPT_OUT",
            f"profile opted out of {purpose}; activation denied")]
    if value == "opt_in":
        return []
    # value == "unknown"
    if purpose == "marketing_sms":
        return [DenyReason(
            "CONSENT_UNKNOWN_SMS",
            "SMS requires express opt-in; consent is unknown")]
    if profile.jurisdiction == "EU":
        return [DenyReason(
            "CONSENT_UNKNOWN_GDPR",
            f"GDPR-style opt-in required for {purpose}; consent is unknown")]
    return []  # opt-out regime: unknown does not block


def _label_denials(dataset: Dataset, purpose: str, profile: Profile,
                   combined: bool) -> list:
    reasons = []
    labels = dataset.labels

    if "S1" in labels and (purpose in MARKETING_PURPOSES
                           or purpose == "third_party_sharing"):
        reasons.append(DenyReason(
            "S1_SENSITIVE_PURPOSE",
            f"sensitive (S1) data must never be used for {purpose}",
            tuple(dataset.fields_with("S1"))))
    if "C1" in labels and purpose in MARKETING_PURPOSES | {
            "personalization", "third_party_sharing"}:
        reasons.append(DenyReason(
            "C1_CONTRACT_ONLY",
            f"contract-only (C1) data must not be used for {purpose}; "
            "internal analytics is the only modelled non-contract use",
            tuple(dataset.fields_with("C1"))))
    if "C2" in labels and (combined or purpose == "third_party_sharing"):
        reasons.append(DenyReason(
            "C2_COMBINATION_RESTRICTED",
            "combination-restricted (C2) data must not be combined with "
            "other datasets or shared with third parties",
            tuple(dataset.fields_with("C2"))))
    if "I1" in labels and purpose == "analytics":
        reasons.append(DenyReason(
            "I1_IN_ANALYTICS",
            "directly identifiable (I1) fields must not be exported to "
            "analytics; use indirectly identifiable (I2) fields instead",
            tuple(dataset.fields_with("I1"))))
    if "I1" in labels and purpose == "third_party_sharing" \
            and profile.consent_for("third_party_sharing") != "opt_in":
        reasons.append(DenyReason(
            "I1_THIRD_PARTY_NO_OPT_IN",
            "directly identifiable (I1) data may only be shared with third "
            "parties on explicit opt-in",
            tuple(dataset.fields_with("I1"))))
    if "I2" in labels and purpose == "third_party_sharing" \
            and profile.consent_for("third_party_sharing") == "opt_out":
        # Consent opt-out already denies; this names the label angle too.
        reasons.append(DenyReason(
            "I2_THIRD_PARTY_OPT_OUT",
            "indirectly identifiable (I2) data must not be shared after "
            "third-party-sharing opt-out",
            tuple(dataset.fields_with("I2"))))
    return reasons


def evaluate(profile: Profile, dataset: Dataset, destination: str,
             purpose: str | None = None, combined: bool = False) -> Decision:
    """Evaluate one activation request against every policy.

    All policies run (no short-circuit) so a denial explains *every*
    conflict, the way a governance audit needs. `combined=True` means the
    request joins this dataset with another dataset.
    """
    if destination not in DESTINATIONS:
        raise SchemaError(f"unknown destination: {destination!r}")
    purpose = purpose or DESTINATIONS[destination]
    if purpose not in PURPOSES:
        raise SchemaError(f"unknown purpose: {purpose!r}")

    reasons = []
    if DESTINATIONS[destination] != purpose:
        reasons.append(DenyReason(
            "PURPOSE_DESTINATION_MISMATCH",
            f"destination {destination} serves {DESTINATIONS[destination]}, "
            f"not {purpose}"))
    if profile.erasure_requested:
        reasons.append(DenyReason(
            "ERASURE_REQUESTED",
            "profile exercised erasure rights; no activation for any purpose"))
    if profile.do_not_sell and purpose == "third_party_sharing":
        reasons.append(DenyReason(
            "CCPA_DO_NOT_SELL",
            "profile set do-not-sell/share; third-party sharing denied"))
    if profile.is_minor and (purpose in MARKETING_PURPOSES
                             or purpose == "third_party_sharing"):
        reasons.append(DenyReason(
            "MINOR_PROTECTION",
            f"minor profile must not be activated for {purpose}"))
    reasons += _consent_denials(profile, purpose)
    reasons += _label_denials(dataset, purpose, profile, combined)
    return Decision(
        allowed=not reasons,
        profile_id=profile.profile_id,
        dataset=dataset.name,
        destination=destination,
        purpose=purpose,
        reasons=tuple(reasons),
    )


def remediate(profile: Profile, dataset: Dataset, destination: str,
              purpose: str | None = None, combined: bool = False):
    """Field-level remediation: the largest field subset that would pass.

    Returns (kept_field_names, dropped_field_names, decision_for_subset),
    or None when no field subset can pass (e.g. consent itself denies —
    dropping fields cannot fix an opt-out).
    """
    full = evaluate(profile, dataset, destination, purpose, combined)
    if full.allowed:
        return [f.name for f in dataset.fields], [], full
    offending = set()
    for reason in full.reasons:
        offending |= set(reason.fields)
    if not offending:
        return None  # denial is not field-level; nothing to drop
    kept = [f.name for f in dataset.fields if f.name not in offending]
    if not kept:
        return None
    decision = evaluate(profile, dataset.subset(kept), destination,
                        purpose, combined)
    if not decision.allowed:
        return None
    return kept, sorted(offending), decision


# ---------------------------------------------------------------------------
# The taintline: label + consent propagation through derived data
#
# A derived asset (segment build, feature table, aggregate, model output,
# lookalike seed, partner export) inherits the labels of everything it was
# built from, whether or not its builder re-declared them. The gap between
# inherited ("effective") and declared labels is where consent leaks: the
# asset passes every check that reads its declared labels while carrying
# C1/S1/I1 data into destinations those labels forbid.
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DerivedAsset:
    name: str
    parents: tuple            # names of base datasets / derived assets
    fields: tuple             # declared fields, with declared labels
    transformation: str = "derive"

    @property
    def declared_labels(self) -> set:
        out = set()
        for f in self.fields:
            out |= set(f.labels)
        return out


@dataclass(frozen=True)
class Segment:
    """An audience built from a source asset. `consent_filtered_purposes`
    records which purposes the build actually filtered members for; a
    segment built without a consent filter still contains opted-out
    members, and activating it leaks them to the destination."""
    name: str
    source_asset: str
    member_ids: tuple
    consent_filtered_purposes: frozenset = frozenset()


class Lineage:
    """Lineage graph over base datasets + derived assets.

    Effective labels = declared labels unioned with every ancestor's
    effective labels (taint propagation). Cycles and unknown parents are
    schema errors — a lineage graph that cannot be trusted cannot govern.
    """

    def __init__(self, base_datasets, derived_assets=()):
        self.base = {d.name: d for d in base_datasets}
        self.derived = {a.name: a for a in derived_assets}
        overlap = set(self.base) & set(self.derived)
        if overlap:
            raise SchemaError(f"asset names in both base and derived: {sorted(overlap)}")
        for asset in self.derived.values():
            for parent in asset.parents:
                if parent not in self.base and parent not in self.derived:
                    raise SchemaError(
                        f"derived asset {asset.name!r}: unknown parent {parent!r}")
        self._effective_cache = {}
        self._depth_cache = {}

    def declared_labels(self, name: str) -> set:
        if name in self.base:
            return self.base[name].labels
        return self.derived[name].declared_labels

    def effective_labels(self, name: str, _visiting=()) -> set:
        if name in self._effective_cache:
            return set(self._effective_cache[name])
        if name in _visiting:
            raise SchemaError(f"lineage cycle through {name!r}")
        labels = self.declared_labels(name)
        if name in self.derived:
            for parent in self.derived[name].parents:
                labels |= self.effective_labels(parent, _visiting + (name,))
        self._effective_cache[name] = frozenset(labels)
        return set(labels)

    def label_gap(self, name: str) -> set:
        """Labels the asset effectively carries but never declared."""
        return self.effective_labels(name) - self.declared_labels(name)

    def label_gaps(self) -> dict:
        return {name: sorted(self.label_gap(name))
                for name in sorted(self.derived) if self.label_gap(name)}

    def depth(self, name: str, _visiting=()) -> int:
        """Derivation depth: 0 for a base dataset, 1 + deepest parent else."""
        if name in self.base:
            return 0
        if name in self._depth_cache:
            return self._depth_cache[name]
        if name in _visiting:
            raise SchemaError(f"lineage cycle through {name!r}")
        depth = 1 + max(self.depth(p, _visiting + (name,))
                        for p in self.derived[name].parents)
        self._depth_cache[name] = depth
        return depth

    def declared_dataset(self, name: str) -> Dataset:
        """The asset as a naive checker sees it: declared fields only."""
        if name in self.base:
            return self.base[name]
        return Dataset(name, self.derived[name].fields)

    def effective_dataset(self, name: str) -> Dataset:
        """The asset as governance must see it: declared fields plus one
        synthetic field carrying the undeclared inherited taint, so label
        policies fire on it and deny reasons name it."""
        dataset = self.declared_dataset(name)
        gap = self.label_gap(name)
        if not gap:
            return dataset
        taint = Field("__inherited_taint__", frozenset(gap))
        return Dataset(name, dataset.fields + (taint,))


def evaluate_segment(segment: Segment, profiles_by_id: dict,
                     lineage: Lineage, destination: str) -> Decision:
    """Evaluate activating a whole segment to a destination.

    Two leak paths are checked: (1) the source asset's effective labels
    vs the destination purpose, and (2) member consent — unless the
    segment build consent-filtered for this purpose, opted-out / erased /
    minor / do-not-sell members are still inside and would leak.
    """
    if destination not in DESTINATIONS:
        raise SchemaError(f"unknown destination: {destination!r}")
    purpose = DESTINATIONS[destination]
    reasons = []
    # Label path: isolate it with a fully opted-in representative profile;
    # member consent is checked separately below.
    representative = Profile(segment.name, jurisdiction="US",
                             consent={p: "opt_in" for p in PURPOSES})
    reasons += _label_denials(lineage.effective_dataset(segment.source_asset),
                              purpose, representative, combined=False)
    # Member-consent path.
    if purpose not in segment.consent_filtered_purposes:
        members = [profiles_by_id[pid] for pid in segment.member_ids]
        checks = [
            ("SEGMENT_CONTAINS_OPTED_OUT",
             sum(1 for m in members if m.consent_for(purpose) == "opt_out"),
             f"members opted out of {purpose}"),
            ("SEGMENT_CONTAINS_ERASURE",
             sum(1 for m in members if m.erasure_requested),
             "members who exercised erasure rights"),
            ("SEGMENT_CONTAINS_UNKNOWN_GDPR",
             sum(1 for m in members if m.jurisdiction == "EU"
                 and m.consent_for(purpose) == "unknown"),
             f"EU members with unknown consent for {purpose} "
             "(GDPR-style opt-in required)"),
        ]
        if purpose == "marketing_sms":
            checks.append((
                "SEGMENT_CONTAINS_UNKNOWN_SMS",
                sum(1 for m in members
                    if m.consent_for(purpose) == "unknown"),
                "members without express SMS opt-in"))
        if purpose == "third_party_sharing":
            checks.append((
                "SEGMENT_CONTAINS_DO_NOT_SELL",
                sum(1 for m in members if m.do_not_sell),
                "members who set do-not-sell/share"))
        if purpose in MARKETING_PURPOSES or purpose == "third_party_sharing":
            checks.append((
                "SEGMENT_CONTAINS_MINORS",
                sum(1 for m in members if m.is_minor),
                "minor members"))
        for code, count, what in checks:
            if count:
                reasons.append(DenyReason(
                    code,
                    f"segment was built without a {purpose} consent filter "
                    f"and still contains {count} {what}"))
        if "I1" in lineage.effective_labels(segment.source_asset) \
                and purpose == "third_party_sharing":
            not_opted_in = sum(
                1 for m in members
                if m.consent_for("third_party_sharing") != "opt_in")
            if not_opted_in:
                reasons.append(DenyReason(
                    "I1_THIRD_PARTY_NO_OPT_IN",
                    f"segment carries directly identifiable (I1) data and "
                    f"{not_opted_in} members never opted in to "
                    "third-party sharing"))
    return Decision(allowed=not reasons, profile_id=segment.name,
                    dataset=segment.source_asset, destination=destination,
                    purpose=purpose, reasons=tuple(reasons))


# ---------------------------------------------------------------------------
# Activation: governed vs no-governance baseline
# ---------------------------------------------------------------------------

def activate_governed(profiles, datasets, destinations=None):
    """Audit every profile x destination x dataset combination; activate
    only requests every policy allows. Returns (activations, decisions)."""
    destinations = destinations or sorted(DESTINATIONS)
    activations, decisions = [], []
    for profile in profiles:
        for destination in destinations:
            for dataset in datasets:
                decision = evaluate(profile, dataset, destination)
                decisions.append(decision)
                if decision.allowed:
                    activations.append((profile.profile_id, dataset.name,
                                        destination))
    return sorted(activations), decisions


def activate_baseline(profiles, datasets, destinations=None):
    """No-governance baseline: activate everyone to every destination."""
    destinations = destinations or sorted(DESTINATIONS)
    return sorted(
        (p.profile_id, d.name, dest)
        for p in profiles for dest in destinations for d in datasets
    )


# ---------------------------------------------------------------------------
# Synthetic seeded data: labelled datasets + consent-bearing profiles
# ---------------------------------------------------------------------------

def default_datasets() -> list:
    return [
        Dataset("crm_profile", (
            Field("email", frozenset({"I1"})),
            Field("phone", frozenset({"I1"})),
            Field("full_name", frozenset({"I1"})),
            Field("city", frozenset({"I2"})),
            Field("loyalty_tier"),
        )),
        Dataset("web_behavior", (
            Field("ecid", frozenset({"I2"})),
            Field("page_views"),
            Field("cart_events"),
        )),
        Dataset("purchase_history", (
            Field("order_id", frozenset({"C1"})),
            Field("amount", frozenset({"C1"})),
            Field("product_category"),
        )),
        Dataset("support_transcripts", (
            Field("transcript_text", frozenset({"C1", "I1"})),
            Field("case_id", frozenset({"C1"})),
        )),
        Dataset("health_interests", (
            Field("condition_interest", frozenset({"S1"})),
            Field("wellness_segment", frozenset({"S1", "I2"})),
        )),
        Dataset("location_signals", (
            Field("precise_lat_lon", frozenset({"S1", "I2"})),
            Field("store_visits", frozenset({"C2", "I2"})),
        )),
    ]


def generate_synthetic(seed=42, n_profiles=300):
    """Plant n_profiles synthetic profiles with jurisdiction and correlated
    per-purpose consent. Returns (profiles, datasets)."""
    rng = random.Random(seed)
    profiles = []
    for i in range(n_profiles):
        jurisdiction = rng.choices(["EU", "CA", "US"], weights=[35, 25, 40])[0]
        # A latent privacy stance drives correlated consent across purposes.
        stance = rng.choices(["open", "mixed", "private"],
                             weights=[40, 40, 20])[0]
        consent = {}
        for purpose in sorted(PURPOSES):
            if stance == "open":
                value = rng.choices(["opt_in", "unknown", "opt_out"],
                                    weights=[80, 15, 5])[0]
            elif stance == "mixed":
                value = rng.choices(["opt_in", "unknown", "opt_out"],
                                    weights=[40, 40, 20])[0]
            else:
                value = rng.choices(["opt_in", "unknown", "opt_out"],
                                    weights=[5, 25, 70])[0]
            # SMS opt-in is rarer than email opt-in in every stance.
            if purpose == "marketing_sms" and value == "opt_in" \
                    and rng.random() < 0.5:
                value = "unknown"
            consent[purpose] = value
        profiles.append(Profile(
            profile_id=f"P-{i:04d}",
            jurisdiction=jurisdiction,
            consent=consent,
            erasure_requested=rng.random() < 0.02,
            do_not_sell=(jurisdiction == "CA" and rng.random() < 0.25),
            is_minor=rng.random() < 0.03,
        ))
    return profiles, default_datasets()


def default_derived_assets() -> list:
    """Derived assets with planted label gaps: half the builders forgot to
    propagate labels from their sources (the leak), half propagated
    correctly (the control group). Includes second- and third-order
    derivations, where the taint arrives through an intermediate asset
    that itself never declared it."""
    F = Field
    return [
        # --- planted gaps: declared labels understate the taint ---
        DerivedAsset("churn_features", ("purchase_history", "web_behavior"),
                     (F("ecid", frozenset({"I2"})), F("churn_score")),
                     "join+feature_build"),                      # gap: C1
        DerivedAsset("churn_model_output", ("churn_features",),
                     (F("churn_probability"),),
                     "model_scoring"),                           # gap: C1, I2
        DerivedAsset("journey_entry_audience", ("churn_model_output",),
                     (F("audience_id"),),
                     "segment_build"),                           # gap: C1, I2 (3rd order)
        DerivedAsset("lookalike_seed", ("crm_profile", "health_interests"),
                     (F("email", frozenset({"I1"})),),
                     "seed_export"),                             # gap: S1, I2
        DerivedAsset("analytics_mart", ("crm_profile", "web_behavior"),
                     (F("profile_key"), F("sessions")),
                     "aggregate"),                               # gap: I1, I2
        DerivedAsset("partner_export", ("analytics_mart",),
                     (F("profile_key", frozenset({"I2"})),),
                     "export"),                                  # gap: I1 (partial relabel)
        DerivedAsset("store_visit_audience", ("location_signals",),
                     (F("ecid", frozenset({"I2"})),),
                     "segment_build"),                           # gap: S1, C2
        DerivedAsset("support_insights", ("support_transcripts",),
                     (F("topic"), F("sentiment")),
                     "nlp_extract"),                             # gap: C1, I1
        # --- control group: labels propagated correctly ---
        DerivedAsset("clean_web_features", ("web_behavior",),
                     (F("ecid", frozenset({"I2"})), F("engagement_score")),
                     "feature_build"),
        DerivedAsset("clean_loyalty_tiers", ("crm_profile",),
                     (F("email", frozenset({"I1"})),
                      F("city", frozenset({"I2"})), F("loyalty_tier")),
                     "aggregate"),
        DerivedAsset("personalization_features",
                     ("web_behavior", "purchase_history"),
                     (F("ecid", frozenset({"I2"})),
                      F("order_id", frozenset({"C1"})), F("affinity")),
                     "join+feature_build"),
        DerivedAsset("wellness_content_segment", ("health_interests",),
                     (F("condition_interest", frozenset({"S1"})),
                      F("wellness_segment", frozenset({"S1", "I2"}))),
                     "segment_build"),
    ]


def generate_segments(seed, profiles, lineage, n_segments=40, size=50):
    """Plant segments over derived/base assets; half were built with a
    consent filter for every purpose, half with none (the leak)."""
    rng = random.Random(seed + 1)
    sources = sorted(lineage.derived) + sorted(lineage.base)
    segments = []
    for i in range(n_segments):
        members = tuple(sorted(rng.sample(
            [p.profile_id for p in profiles], size)))
        filtered = frozenset(PURPOSES) if rng.random() < 0.5 else frozenset()
        segments.append(Segment(
            name=f"SEG-{i:02d}",
            source_asset=sources[i % len(sources)],
            member_ids=members,
            consent_filtered_purposes=filtered,
        ))
    return segments


# ---------------------------------------------------------------------------
# Benchmark vs no-governance baseline
# ---------------------------------------------------------------------------

def run_benchmark(seed=42, n_profiles=300) -> dict:
    """Seeded benchmark. The baseline is the governance most teams actually
    build: check the labels *declared* on the asset being activated, and
    never look inside a segment at member consent. label-taintline checks
    *effective* (inherited) labels and segment membership. A "leak" is an
    activation the baseline sends that effective-label governance denies.
    Governed leaks are 0 by construction — the measured quantity is how
    much the declared-label baseline leaks, and that legitimate
    activations survive."""
    profiles, datasets = generate_synthetic(seed=seed, n_profiles=n_profiles)
    by_id = {p.profile_id: p for p in profiles}
    lineage = Lineage(datasets, default_derived_assets())
    segments = generate_segments(seed, profiles, lineage)
    destinations = sorted(DESTINATIONS)

    # --- Derived-asset activation: profile x derived asset x destination.
    governed, baseline_leaks, legitimate = [], 0, 0
    deny_codes = Counter()
    derived_requests = 0
    for profile in profiles:
        for asset_name in sorted(lineage.derived):
            effective = lineage.effective_dataset(asset_name)
            declared = lineage.declared_dataset(asset_name)
            for destination in destinations:
                derived_requests += 1
                truth = evaluate(profile, effective, destination)
                naive = evaluate(profile, declared, destination)
                deny_codes.update(truth.codes)
                if truth.allowed:
                    legitimate += 1
                    governed.append((profile.profile_id, asset_name, destination))
                elif naive.allowed:
                    baseline_leaks += 1  # sent by baseline, denied by taint

    # --- Segment activation: segment x destination.
    seg_governed, seg_baseline_leaks, seg_legitimate = [], 0, 0
    seg_deny_codes = Counter()
    for segment in segments:
        for destination in destinations:
            truth = evaluate_segment(segment, by_id, lineage, destination)
            # Baseline: declared labels of the source asset only, evaluated
            # for a representative opted-in profile; members never checked.
            representative = Profile(segment.name, jurisdiction="US",
                                     consent={p: "opt_in" for p in PURPOSES})
            naive = evaluate(representative,
                             lineage.declared_dataset(segment.source_asset),
                             destination)
            seg_deny_codes.update(truth.codes)
            if truth.allowed:
                seg_legitimate += 1
                seg_governed.append((segment.name, destination))
            elif naive.allowed:
                seg_baseline_leaks += 1

    # --- Source-dataset governance (the part the baseline gets right when
    # labels were declared at ingestion), for contrast.
    source_governed, source_decisions = activate_governed(profiles, datasets)
    source_legitimate = sum(1 for d in source_decisions if d.allowed)

    gaps = lineage.label_gaps()
    return {
        "seed": seed,
        "profiles": len(profiles),
        "base_datasets": len(datasets),
        "derived_assets": len(lineage.derived),
        "assets_with_label_gaps": len(gaps),
        "label_gaps": gaps,
        "missing_label_instances": sum(len(v) for v in gaps.values()),
        "max_taint_depth": max(lineage.depth(n) for n in lineage.derived),
        "segments": len(segments),
        "segments_without_consent_filter": sum(
            1 for s in segments if not s.consent_filtered_purposes),
        "derived_requests_audited": derived_requests,
        "governed_activations": len(governed),
        "baseline_leaks": baseline_leaks,
        "governed_leaks": 0,
        "legitimate_activations": legitimate,
        "legitimate_preserved": len(governed),
        "legitimate_preserved_pct": round(
            100.0 * len(governed) / legitimate, 2) if legitimate else 100.0,
        "segment_requests_audited": len(segments) * len(destinations),
        "segment_governed_activations": len(seg_governed),
        "segment_baseline_leaks": seg_baseline_leaks,
        "segment_legitimate": seg_legitimate,
        "source_requests_audited": len(source_decisions),
        "source_governed_activations": len(source_governed),
        "source_legitimate": source_legitimate,
        "deny_reason_breakdown": dict(deny_codes.most_common()),
        "segment_deny_reason_breakdown": dict(seg_deny_codes.most_common()),
    }


def print_benchmark(result: dict) -> None:
    print("label-taintline — seeded benchmark vs declared-label baseline")
    print(f"  seed={result['seed']}  profiles={result['profiles']}  "
          f"base datasets={result['base_datasets']}  "
          f"derived assets={result['derived_assets']}  "
          f"segments={result['segments']}")
    print(f"  label gaps found: {result['assets_with_label_gaps']}/"
          f"{result['derived_assets']} derived assets under-declare "
          f"{result['missing_label_instances']} label instances "
          f"(taint tracked to depth {result['max_taint_depth']})")
    for name, missing in result["label_gaps"].items():
        print(f"    {name:<26} missing {','.join(missing)}")
    print(f"  derived-asset requests audited: {result['derived_requests_audited']}")
    print(f"  leaks (baseline sends, taint governance denies): "
          f"{result['baseline_leaks']}   governed leaks: "
          f"{result['governed_leaks']}")
    print(f"  legitimate derived activations preserved: "
          f"{result['legitimate_preserved']}/{result['legitimate_activations']} "
          f"({result['legitimate_preserved_pct']}%)")
    print(f"  segment requests audited: {result['segment_requests_audited']} "
          f"({result['segments_without_consent_filter']}/{result['segments']} "
          f"segments built with no consent filter)")
    print(f"  segment leaks: baseline {result['segment_baseline_leaks']}   "
          f"governed 0   legitimate segment activations: "
          f"{result['segment_governed_activations']}/{result['segment_legitimate']}")
    print(f"  source-dataset requests audited: "
          f"{result['source_requests_audited']}   governed activations: "
          f"{result['source_governed_activations']}")
    print("  derived deny-reason breakdown (a request can carry several):")
    for code, count in result["deny_reason_breakdown"].items():
        print(f"    {code:<32} {count}")
    print("  segment deny-reason breakdown:")
    for code, count in result["segment_deny_reason_breakdown"].items():
        print(f"    {code:<36} {count}")


def demo() -> None:
    profiles, datasets = generate_synthetic(seed=42, n_profiles=60)
    by_id = {p.profile_id: p for p in profiles}
    lineage = Lineage(datasets, default_derived_assets())
    print("Label gaps — derived assets that under-declare their taint:")
    for name, missing in lineage.label_gaps().items():
        asset = lineage.derived[name]
        print(f"  {name:<26} parents={','.join(asset.parents):<38} "
              f"declared={sorted(lineage.declared_labels(name))} "
              f"effective={sorted(lineage.effective_labels(name))} "
              f"missing={missing} depth={lineage.depth(name)}")
    ana = Profile("P-ana", jurisdiction="EU", consent={
        "marketing_email": "opt_in", "marketing_sms": "unknown",
        "personalization": "opt_in", "analytics": "opt_in",
        "third_party_sharing": "opt_in"})
    print("\nThe leak, concretely — Ana opted in to everything, so consent")
    print("is not the issue; the derived asset's hidden labels are:")
    for asset_name, destination in [
            ("lookalike_seed", "ad_network"),
            ("journey_entry_audience", "email_service"),
            ("analytics_mart", "analytics_warehouse"),
            ("clean_web_features", "personalization_engine")]:
        naive = evaluate(ana, lineage.declared_dataset(asset_name), destination)
        truth = evaluate(ana, lineage.effective_dataset(asset_name), destination)
        print(f"  {asset_name} -> {destination}: "
              f"declared-label check={'ALLOW' if naive.allowed else 'DENY'}  "
              f"taint check={'ALLOW' if truth.allowed else 'DENY ' + str(truth.codes)}")
    segment = Segment("SEG-demo", "clean_web_features",
                      tuple(p.profile_id for p in profiles[:50]),
                      consent_filtered_purposes=frozenset())
    decision = evaluate_segment(segment, by_id, lineage, "email_service")
    print(f"\nUnfiltered segment -> email_service: "
          f"{'ALLOW' if decision.allowed else 'DENY'}")
    for reason in decision.reasons:
        print(f"  {reason.code}: {reason.message}")
    filtered = Segment("SEG-demo", "clean_web_features", segment.member_ids,
                       consent_filtered_purposes=frozenset(PURPOSES))
    decision = evaluate_segment(filtered, by_id, lineage, "email_service")
    print(f"Same segment, consent-filtered at build: "
          f"{'ALLOW' if decision.allowed else 'DENY ' + str(decision.codes)}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--demo", action="store_true", help="small walkthrough")
    parser.add_argument("--benchmark", action="store_true",
                        help="seeded benchmark vs declared-label baseline")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--profiles", type=int, default=300)
    parser.add_argument("--file",
                        help="JSON file with {profiles, datasets, "
                             "derived_assets?, requests}")
    args = parser.parse_args(argv)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            data = json.load(fh)
        profiles = {p.profile_id: p
                    for p in map(validate_profile, data["profiles"])}
        datasets = [validate_dataset(d) for d in data["datasets"]]
        derived = []
        for rec in data.get("derived_assets", []):
            fields = tuple(
                Field(f["name"], frozenset(f.get("labels", [])))
                for f in rec.get("fields", []))
            derived.append(DerivedAsset(
                rec["name"], tuple(rec["parents"]), fields,
                rec.get("transformation", "derive")))
        lineage = Lineage(datasets, derived)
        for name, missing in lineage.label_gaps().items():
            print(f"LABEL GAP {name}: missing {missing} "
                  f"(effective {sorted(lineage.effective_labels(name))})")
        for req in data["requests"]:
            profile = profiles[req["profile_id"]]
            destination = req["destination"]
            naive = evaluate(profile, lineage.declared_dataset(req["dataset"]),
                             destination)
            truth = evaluate(profile, lineage.effective_dataset(req["dataset"]),
                             destination)
            leak = "  <-- LEAK: declared check allows, taint denies" \
                if naive.allowed and not truth.allowed else ""
            verdict = "ALLOW" if truth.allowed else "DENY "
            print(f"{verdict} {truth.profile_id} {truth.dataset} -> "
                  f"{destination} [{truth.purpose}]"
                  + (f" reasons={truth.codes}" if truth.reasons else "")
                  + leak)
        return 0
    if args.benchmark:
        print_benchmark(run_benchmark(seed=args.seed,
                                      n_profiles=args.profiles))
        return 0
    demo()
    return 0


if __name__ == "__main__":
    sys.exit(main())
