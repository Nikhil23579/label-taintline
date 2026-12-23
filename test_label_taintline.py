#!/usr/bin/env python3
"""Tests for label_taintline.py — stdlib unittest, no dependencies.

Run:  python3 -m unittest test_label_taintline -v
"""
import unittest

from label_taintline import (
    PURPOSES, ConsentStore, Dataset, DerivedAsset, Field, Lineage, Profile,
    SchemaError, Segment, default_datasets, default_derived_assets,
    evaluate, evaluate_segment, generate_segments, generate_synthetic,
    remediate, run_benchmark, validate_dataset, validate_profile,
)


def profile(pid="P-1", jurisdiction="US", consent=None, **flags):
    return Profile(pid, jurisdiction=jurisdiction,
                   consent=consent or {}, **flags)


def opted_in(pid="P-1", jurisdiction="US", **flags):
    return profile(pid, jurisdiction, {p: "opt_in" for p in PURPOSES}, **flags)


def datasets_by_name():
    return {d.name: d for d in default_datasets()}


def lineage():
    return Lineage(default_datasets(), default_derived_assets())


class SchemaValidationTests(unittest.TestCase):
    def test_valid_profile_and_dataset_pass(self):
        p = validate_profile({"profile_id": "P-1", "jurisdiction": "EU",
                              "consent": {"marketing_email": "opt_in"}})
        self.assertEqual(p.consent_for("marketing_email"), "opt_in")
        self.assertEqual(p.consent_for("analytics"), "unknown")
        d = validate_dataset({"name": "x", "fields": [
            {"name": "email", "labels": ["I1"]}]})
        self.assertEqual(d.labels, {"I1"})

    def test_unknown_label_rejected(self):
        with self.assertRaises(SchemaError):
            Field("email", frozenset({"Z9"}))

    def test_unknown_purpose_and_consent_value_rejected(self):
        with self.assertRaises(SchemaError):
            validate_profile({"profile_id": "P", "consent": {"ads": "opt_in"}})
        with self.assertRaises(SchemaError):
            validate_profile({"profile_id": "P",
                              "consent": {"analytics": "maybe"}})

    def test_unknown_jurisdiction_and_destination_rejected(self):
        with self.assertRaises(SchemaError):
            validate_profile({"profile_id": "P", "jurisdiction": "Mars"})
        with self.assertRaises(SchemaError):
            evaluate(opted_in(), datasets_by_name()["web_behavior"], "billboard")


class ConsentAndJurisdictionTests(unittest.TestCase):
    def setUp(self):
        self.web = datasets_by_name()["web_behavior"]

    def test_opt_out_denies_everywhere(self):
        p = profile(consent={"marketing_email": "opt_out"})
        d = evaluate(p, self.web, "email_service")
        self.assertFalse(d.allowed)
        self.assertIn("CONSENT_OPT_OUT", d.codes)

    def test_unknown_consent_eu_denies_us_allows_email(self):
        eu = evaluate(profile(jurisdiction="EU"), self.web, "email_service")
        us = evaluate(profile(jurisdiction="US"), self.web, "email_service")
        self.assertIn("CONSENT_UNKNOWN_GDPR", eu.codes)
        self.assertTrue(us.allowed)

    def test_unknown_sms_denies_in_every_jurisdiction(self):
        for jurisdiction in ("EU", "CA", "US"):
            d = evaluate(profile(jurisdiction=jurisdiction),
                         self.web, "sms_gateway")
            self.assertIn("CONSENT_UNKNOWN_SMS", d.codes, jurisdiction)

    def test_erasure_do_not_sell_and_minor(self):
        erased = evaluate(opted_in(erasure_requested=True),
                          self.web, "analytics_warehouse")
        self.assertIn("ERASURE_REQUESTED", erased.codes)
        dns = evaluate(opted_in(jurisdiction="CA", do_not_sell=True),
                       self.web, "ad_network")
        self.assertIn("CCPA_DO_NOT_SELL", dns.codes)
        minor = evaluate(opted_in(is_minor=True), self.web, "email_service")
        self.assertIn("MINOR_PROTECTION", minor.codes)

    def test_purpose_destination_mismatch_denied(self):
        d = evaluate(opted_in(), self.web, "email_service",
                     purpose="analytics")
        self.assertIn("PURPOSE_DESTINATION_MISMATCH", d.codes)

    def test_all_reasons_collected_not_short_circuited(self):
        # Opted out AND sensitive data AND minor: auditor sees all three.
        p = profile(consent={"marketing_email": "opt_out"}, is_minor=True)
        d = evaluate(p, datasets_by_name()["health_interests"], "email_service")
        self.assertTrue({"CONSENT_OPT_OUT", "S1_SENSITIVE_PURPOSE",
                         "MINOR_PROTECTION"} <= set(d.codes))


class LabelPolicyTests(unittest.TestCase):
    def setUp(self):
        self.ds = datasets_by_name()
        self.p = opted_in()

    def test_s1_never_marketing_or_third_party_even_opted_in(self):
        for dest in ("email_service", "sms_gateway", "ad_network"):
            d = evaluate(self.p, self.ds["health_interests"], dest)
            self.assertIn("S1_SENSITIVE_PURPOSE", d.codes, dest)

    def test_c1_contract_only_blocks_personalization_allows_analytics(self):
        blocked = evaluate(self.p, self.ds["purchase_history"],
                           "personalization_engine")
        self.assertIn("C1_CONTRACT_ONLY", blocked.codes)
        allowed = evaluate(self.p, self.ds["purchase_history"],
                           "analytics_warehouse")
        self.assertTrue(allowed.allowed)

    def test_c2_blocks_combination_and_third_party(self):
        combined = evaluate(self.p, self.ds["location_signals"],
                            "analytics_warehouse", combined=True)
        self.assertIn("C2_COMBINATION_RESTRICTED", combined.codes)

    def test_i1_blocked_from_analytics_and_unconsented_sharing(self):
        analytics = evaluate(self.p, self.ds["crm_profile"],
                             "analytics_warehouse")
        self.assertIn("I1_IN_ANALYTICS", analytics.codes)
        self.assertIn("email", analytics.reasons[0].fields)
        unknown = profile()  # US, third-party consent unknown
        sharing = evaluate(unknown, self.ds["crm_profile"], "ad_network")
        self.assertIn("I1_THIRD_PARTY_NO_OPT_IN", sharing.codes)

    def test_remediation_drops_offending_fields(self):
        kept, dropped, decision = remediate(
            self.p, self.ds["crm_profile"], "analytics_warehouse")
        self.assertEqual(kept, ["city", "loyalty_tier"])
        self.assertEqual(dropped, ["email", "full_name", "phone"])
        self.assertTrue(decision.allowed)

    def test_remediation_cannot_fix_an_opt_out(self):
        p = profile(consent={"marketing_email": "opt_out"})
        self.assertIsNone(remediate(p, self.ds["web_behavior"], "email_service"))


class ConsentStoreTests(unittest.TestCase):
    def test_stale_opt_in_does_not_resurrect_after_opt_out(self):
        store = ConsentStore()
        self.assertTrue(store.apply("P-1", "marketing_email", "opt_in", 100))
        self.assertTrue(store.apply("P-1", "marketing_email", "opt_out", 200))
        self.assertFalse(store.apply("P-1", "marketing_email", "opt_in", 150))
        self.assertEqual(store.get("P-1", "marketing_email"), "opt_out")
        self.assertEqual(len(store.audit), 3)


class TaintPropagationTests(unittest.TestCase):
    """The core failure mode: labels leaking through derived data."""

    def setUp(self):
        self.lin = lineage()
        self.p = opted_in()  # consent is clean; only labels can deny

    def test_effective_labels_union_all_ancestors(self):
        self.assertEqual(self.lin.effective_labels("lookalike_seed"),
                         {"I1", "I2", "S1"})
        self.assertEqual(self.lin.label_gap("lookalike_seed"), {"I2", "S1"})

    def test_taint_propagates_through_second_and_third_order(self):
        self.assertEqual(self.lin.effective_labels("churn_model_output"),
                         {"C1", "I2"})
        self.assertEqual(self.lin.depth("journey_entry_audience"), 3)
        self.assertEqual(self.lin.label_gap("journey_entry_audience"),
                         {"C1", "I2"})

    def test_partially_relabelled_asset_still_has_gap(self):
        # partner_export re-declared I2 but not the inherited I1.
        self.assertEqual(self.lin.label_gap("partner_export"), {"I1"})

    def test_control_group_has_no_gaps(self):
        for name in ("clean_web_features", "clean_loyalty_tiers",
                     "personalization_features", "wellness_content_segment"):
            self.assertEqual(self.lin.label_gap(name), set(), name)

    def test_planted_gap_count(self):
        gaps = self.lin.label_gaps()
        self.assertEqual(len(gaps), 8)
        self.assertEqual(sum(len(v) for v in gaps.values()), 14)

    def test_the_leak_declared_allows_effective_denies(self):
        cases = [
            ("lookalike_seed", "ad_network", "S1_SENSITIVE_PURPOSE"),
            ("journey_entry_audience", "email_service", "C1_CONTRACT_ONLY"),
            ("analytics_mart", "analytics_warehouse", "I1_IN_ANALYTICS"),
            ("store_visit_audience", "ad_network", "S1_SENSITIVE_PURPOSE"),
            ("support_insights", "personalization_engine", "C1_CONTRACT_ONLY"),
        ]
        for asset, dest, code in cases:
            naive = evaluate(self.p, self.lin.declared_dataset(asset), dest)
            truth = evaluate(self.p, self.lin.effective_dataset(asset), dest)
            self.assertTrue(naive.allowed, (asset, dest))
            self.assertFalse(truth.allowed, (asset, dest))
            self.assertIn(code, truth.codes, (asset, dest))

    def test_clean_derived_asset_activates_under_both_checks(self):
        for dataset in (self.lin.declared_dataset("clean_web_features"),
                        self.lin.effective_dataset("clean_web_features")):
            self.assertTrue(evaluate(
                self.p, dataset, "personalization_engine").allowed)

    def test_unknown_parent_and_cycle_rejected(self):
        with self.assertRaises(SchemaError):
            Lineage(default_datasets(), [
                DerivedAsset("x", ("nope",), (Field("f"),))])
        cyclic = Lineage([], [
            DerivedAsset("a", ("b",), (Field("f"),)),
            DerivedAsset("b", ("a",), (Field("f"),))])
        with self.assertRaises(SchemaError):
            cyclic.effective_labels("a")


class SegmentLeakTests(unittest.TestCase):
    def setUp(self):
        self.lin = lineage()
        self.profiles = {
            "P-in": opted_in("P-in"),
            "P-out": profile("P-out", consent={"marketing_email": "opt_out",
                                               "third_party_sharing": "opt_out"}),
            "P-eu": profile("P-eu", jurisdiction="EU"),
            "P-dns": opted_in("P-dns", jurisdiction="CA", do_not_sell=True),
        }
        self.members = tuple(self.profiles)

    def segment(self, filtered=(), source="clean_web_features"):
        return Segment("SEG-1", source, self.members,
                       consent_filtered_purposes=frozenset(filtered))

    def test_unfiltered_segment_leaks_opted_out_members(self):
        d = evaluate_segment(self.segment(), self.profiles, self.lin,
                             "email_service")
        self.assertFalse(d.allowed)
        self.assertIn("SEGMENT_CONTAINS_OPTED_OUT", d.codes)
        self.assertIn("SEGMENT_CONTAINS_UNKNOWN_GDPR", d.codes)

    def test_consent_filtered_segment_activates(self):
        d = evaluate_segment(self.segment(filtered=PURPOSES),
                             self.profiles, self.lin, "email_service")
        self.assertTrue(d.allowed)

    def test_filter_for_wrong_purpose_does_not_help(self):
        d = evaluate_segment(self.segment(filtered={"analytics"}),
                             self.profiles, self.lin, "email_service")
        self.assertIn("SEGMENT_CONTAINS_OPTED_OUT", d.codes)

    def test_do_not_sell_member_blocks_third_party(self):
        d = evaluate_segment(self.segment(), self.profiles, self.lin,
                             "ad_network")
        self.assertIn("SEGMENT_CONTAINS_DO_NOT_SELL", d.codes)

    def test_segment_source_taint_denies_even_when_filtered(self):
        # Filtering members cannot fix S1 taint in the source asset.
        d = evaluate_segment(
            self.segment(filtered=PURPOSES, source="lookalike_seed"),
            self.profiles, self.lin, "ad_network")
        self.assertIn("S1_SENSITIVE_PURPOSE", d.codes)


class BenchmarkTests(unittest.TestCase):
    def test_benchmark_zero_governed_leaks_baseline_leaks(self):
        result = run_benchmark(seed=42, n_profiles=300)
        self.assertEqual(result["governed_leaks"], 0)
        self.assertGreater(result["baseline_leaks"], 0)
        self.assertGreater(result["segment_baseline_leaks"], 0)
        self.assertEqual(result["assets_with_label_gaps"], 8)
        self.assertEqual(result["max_taint_depth"], 3)
        self.assertEqual(result["legitimate_preserved_pct"], 100.0)
        self.assertEqual(result["segment_governed_activations"],
                         result["segment_legitimate"])

    def test_synthetic_data_is_seeded_and_reproducible(self):
        a, _ = generate_synthetic(seed=7, n_profiles=50)
        b, _ = generate_synthetic(seed=7, n_profiles=50)
        self.assertEqual([(p.profile_id, p.consent) for p in a],
                         [(p.profile_id, p.consent) for p in b])
        lin = lineage()
        self.assertEqual(
            [s.member_ids for s in generate_segments(7, a, lin)],
            [s.member_ids for s in generate_segments(7, b, lin)])


if __name__ == "__main__":
    unittest.main()
