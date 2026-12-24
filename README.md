# BYTEN Forensic Ontology (v1.6.1)

Knowledge organization system and deterministic validation rules for the technical triage of digital and documentary evidence in Brazilian legal proceedings.

## Authority and Identifiers

- DID: `did:web:byten.com.br` (https://byten.com.br/.well-known/did.json)
- Persistent URI (DOI): https://doi.org/10.5281/zenodo.19978412
- BARTOC Record: https://bartoc.org/en/node/21198 (canonical URI: http://bartoc.org/en/node/21198)
- Wikidata: https://www.wikidata.org/wiki/Q140343209
- License: CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/)
- Author: Cicero Agustinho (ORCID: 0009-0001-4917-3442)
- Preferred Citation: Agustinho, C. (2026). BYTEN Forensic Ontology: Knowledge Graph for Digital Evidence and Temporal Paradox Detection in Brazil [Dataset]. Zenodo. https://doi.org/10.5281/zenodo.19978412

## Scope and Legal Boundaries

This repository publishes the reference documentation and schemas for the BYTEN Forensic Ontology (1,019 SKOS terms in JSON-LD and SHACL validation shapes in Turtle).

All rule outputs are technical triage findings of an indicative nature. Conformance with cryptographic or chronological rules is a necessary, not a sufficient, condition for chain-of-custody integrity. Admissibility and evidentiary weight belong exclusively to the court (Brazilian Code of Criminal Procedure, arts. 155, 157, and 182).

## Deterministic Rules and Triage Classes

- BYTEN:TP-001 (Temporal Paradox, v4.1.0): Compares file creation timestamp against an external authoritative log, both normalized to UTC (`drift_ms = creation - external_log + documented_adjustment`). Negative drift alone does not prove fraud; cloud sync, backup restoration, and file re-issuance must be ruled out through system log correlation. Canonical rules: https://byten.com.br/ontology/tp001.rules.json (DOI 10.5281/zenodo.24826378).
- BYTEN:PC-001 (Principle of Digital Sameness, v1.1.0): Compares acquisition and presentation cryptographic digests (SHA-256 reference). Supports JSON-LD export under the CASE/UCO 1.5.0 profile (https://byten.com.br/case-uco).
- BYTEN:RL-001: No technical finding in the executed check.
- BYTEN:RL-002: Finding requiring complementary diligence before any conclusion.
- BYTEN:RL-003: Chronological incompatibility beyond documented tolerances or cryptographic digest mismatch; technical finding to be submitted to adversarial review.

## Normative References

- Brazilian Code of Criminal Procedure (CPP), arts. 158-A to 158-F (Law No. 13.964/2019)
- ABNT NBR ISO/IEC 27037:2012
- CASE 1.5.0 / UCO 1.5.0
- INPI Software Registration: 512026000768-2

## Canonical Endpoints

- JSON-LD Graph: https://byten.com.br/llms.json
- Plain Text Index: https://byten.com.br/llms.txt
- SHACL Shapes (Turtle): https://byten.com.br/ontology/shapes.ttl
- Risk Taxonomy (SKOS/JSON-LD): https://byten.com.br/ontology/risk-taxonomy.jsonld
- Ontology Sitemap: https://byten.com.br/ontology/sitemap.xml
- Local CLI Verifier: https://github.com/CiceroAgustinho/byten-verify

## Related publications and listings

- [Computable Specifications for Deterministic Digital Evidence Triage under Brazilian Procedural Law](https://doi.org/10.31219/osf.io/98ca5_v1): preprint, not peer reviewed, Law Archive.
- [BYTEN Methods Hub](https://doi.org/10.5281/zenodo.25131791): technical note, version 1.0.0, supplementary material.
- [NIST Computer Forensics Tools & Techniques Catalog](https://toolcatalog.nist.gov/search/index.php?all_tools=all&ff_id=8): BYTEN Admissibility Verifier, version 1.1.0, Hash Analysis. Listing does not imply recommendation, endorsement or testing by NIST.
