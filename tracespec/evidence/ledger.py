"""Explicit AND/OR support bundles and dependency-aware invalidation."""

from dataclasses import dataclass, field

from .provenance import CaseEvidence, FieldRef


@dataclass
class Claim:
    claim_id: str
    predicate: str
    subjects: dict
    support_bundles: list[list[str]]
    dependencies: list[str]
    proof: dict
    status: str = "supported_relation"
    case_id: str | None = None
    field_evidence: list[list[dict]] = field(default_factory=list)
    verification_query_ids: list[str] = field(default_factory=list)

    def public(self, invalid_records: set[str]) -> dict:
        output = {"id": self.claim_id, "predicate": self.predicate, "subjects": self.subjects,
                  "status": self.status, "support_bundles": self.support_bundles,
                  "valid_support_bundles": [bundle for bundle in self.support_bundles
                                            if self.status == "supported_relation"
                                            and not invalid_records.intersection(bundle)],
                  "dependencies": self.dependencies, "proof": self.proof}
        if self.case_id is not None:
            output.update(case_id=self.case_id, field_evidence=self.field_evidence,
                          verification_query_ids=self.verification_query_ids)
        return output


class EvidenceLedger:
    def __init__(self, record_ids, *, require_field_evidence: bool = False):
        self.record_ids = set(record_ids)
        self.require_field_evidence = require_field_evidence
        self.invalid_records: set[str] = set()
        self.claims: dict[str, Claim] = {}
        self.invalidations: list[dict] = []

    def add(self, predicate: str, subjects: dict, bundles: list[list[str]], *,
            dependencies: list[str] | None = None, proof: dict | None = None,
            case: CaseEvidence | None = None, field_bundles: list[list[FieldRef]] | None = None,
            verification_queries: list[str] | None = None) -> Claim:
        dependencies = dependencies or []
        if not bundles or any(not bundle for bundle in bundles):
            raise ValueError("a claim requires a nonempty support bundle")
        if any(set(bundle) - self.record_ids for bundle in bundles):
            raise ValueError("claim references records absent from the input")
        if any(dep not in self.claims or self.claims[dep].status != "supported_relation"
               for dep in dependencies):
            raise ValueError("claim dependency must already be supported")
        if not any(not self.invalid_records.intersection(bundle) for bundle in bundles):
            raise ValueError("all support bundles have been invalidated")
        if case is None and (self.require_field_evidence or field_bundles is not None
                             or verification_queries is not None):
            raise ValueError("claim requires case-scoped field evidence")
        field_evidence = []
        query_ids = []
        if case is not None:
            if field_bundles is None or len(field_bundles) != len(bundles):
                raise ValueError("each support bundle requires field evidence")
            if any(self.claims[dep].case_id != case.case_id for dep in dependencies):
                raise ValueError("claim dependencies must belong to the same case")
            for bundle, refs in zip(bundles, field_bundles, strict=True):
                if set(bundle) != {ref.record_id for ref in refs}:
                    raise ValueError("field evidence must cover exactly its support records")
                field_evidence.append([case.describe(ref) for ref in refs])
                query_ids.extend(ref.query_id for ref in refs if ref.query_id is not None)
            for query_id in verification_queries or []:
                case.require_query(query_id)
                query_ids.append(query_id)
        claim = Claim(f"C{len(self.claims) + 1:04d}", predicate, subjects,
                      [list(dict.fromkeys(bundle)) for bundle in bundles], dependencies, proof or {},
                      case_id=case.case_id if case is not None else None,
                      field_evidence=field_evidence, verification_query_ids=list(dict.fromkeys(query_ids)))
        self.claims[claim.claim_id] = claim
        return claim

    def invalidate(self, record_id: str) -> list[str]:
        if record_id not in self.record_ids:
            raise ValueError(f"unknown record id {record_id!r}")
        self.invalid_records.add(record_id)
        withdrawn = []
        # Dependencies can reference only older claims, so insertion order is topological.
        for claim in self.claims.values():
            has_bundle = any(not self.invalid_records.intersection(bundle)
                             for bundle in claim.support_bundles)
            has_dependencies = all(self.claims[dep].status == "supported_relation"
                                   for dep in claim.dependencies)
            if claim.status == "supported_relation" and not (has_bundle and has_dependencies):
                claim.status = "withdrawn"
                withdrawn.append(claim.claim_id)
        self.invalidations.append({"record_id": record_id, "withdrawn_claim_ids": withdrawn})
        return withdrawn

    def public(self) -> dict:
        return {"claims": [claim.public(self.invalid_records) for claim in self.claims.values()],
                "invalid_record_ids": sorted(self.invalid_records),
                "invalidations": self.invalidations}
