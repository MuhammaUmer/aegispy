# AegisPy Threat Model (proposal Sections IV, VIII)

In scope: indirect prompt injection (webpages, emails, documents, tool
outputs), confused-deputy misuse of authorized tools, provenance
tampering/stripping/substitution, unauthorized egress including fragmented
transfers, capability tampering/expiry/replay, and bypass attempts around
the protected tool interface.

Trust zones: agent runtime untrusted for authorization (no signing keys,
no privileged credentials); security kernel trusted decision point, fail
closed; privilege gateway/worker independently enforces narrow predefined
operations only — no arbitrary shell, SQL, Python, or unrestricted HTTP.

Assumptions and limits: complete mediation is required. If the agent
process keeps alternate paths to the same credentials or resources,
Python-level interception alone is insufficient (proposal VIII). Semantic
influence tracking inside an LLM is imperfect; conservative taint
propagation is used and its utility cost must be measured. Hash chaining
detects local audit modification; a privileged attacker who can rewrite
the whole chain is countered only by exporting/anchoring signed
checkpoints outside the local file. A child worker process alone is not
a complete sandbox; OS restrictions are deployment controls
(docs/DEPLOYMENT.md). No claim is made that all prompt injection can be
prevented in every architecture (proposal IV-B).
