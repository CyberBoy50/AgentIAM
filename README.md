# AgentIAM

Audit your AI agents' IAM policy before an agent becomes your biggest
security hole: wildcard scopes, missing audiences (replayable tokens),
over-long token expiry, and delegation without narrowing. Also plans
token exchanges that mint short-lived, audience-bound, narrowed tokens
instead of forwarding the original credential.

Inspired by huizhi-ai/AI-IAM (471 stars, MIT), an agent IAM/RBAC gateway.
AgentIAM is original code and takes the local audit slice: policy in,
findings and a least-privilege score out, no gateway to deploy.

## Quick start

Step 1 - clone and enter:
```bash
git clone https://github.com/CyberBoy50/AgentIAM.git
cd AgentIAM
```
Expected: an `AgentIAM` folder with `agentiam/`, `examples/`, `tests/`.

Step 2 - audit the example policy:
```bash
python3 -m agentiam audit examples/policy.json
```
Expected: findings for the deployer/helper agents and a score under 100.

Step 3 - plan a narrowed token exchange:
```bash
python3 -m agentiam exchange examples/policy.json --agent researcher --audience docs-api --allow read:docs
```
Expected: JSON plan with only `read:docs` granted and expiry capped at 60m.

Step 4 - CI gate:
```bash
python3 -m agentiam audit examples/policy.json --min-score 80
```
Expected: exit code 2 while the policy scores below 80.

## Policy format

```json
{"agents":[{"name":"researcher","audience":"search-api",
 "scopes":["read:docs"],"expires_minutes":60,"can_delegate":false}]}
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```
Expected: all tests pass.

## License

MIT - see LICENSE. Upstream inspiration credited above; no upstream code copied.
