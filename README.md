# Chat with Your Entra

[![Secret scan](https://github.com/romarubanyk10-coder/chat-with-your-entra/actions/workflows/secret-scan.yml/badge.svg)](https://github.com/romarubanyk10-coder/chat-with-your-entra/actions/workflows/secret-scan.yml)

An AI agent that audits a Microsoft Entra ID tenant. It reads live identity data through Microsoft Graph with
read-only permissions, rates each risk in code, and uses an Azure OpenAI model in Microsoft Foundry to answer
questions and explain the findings in plain language.

Built as a course project (Cybersteps, cybersecurity analyst track, Module 3) and tested against a Microsoft lab
tenant with [EntraGoat](https://github.com/Semperis/EntraGoat), Semperis' deliberately vulnerable Entra ID scenarios.

## Results

The full audit takes about a minute when Microsoft's sign-in log answers promptly, and returns findings with severity, risk, recommendation and evidence.
Reviewed reports for each scenario, with a model-written executive summary: [`docs/samples/`](docs/samples/).

| EntraGoat scenario | Planted weakness | Audit result |
|---|---|---|
| 1 | A non-admin user owns an app that holds Privileged Authentication Administrator | CRITICAL: role on the app plus the escalation path through its owner |
| 2 | An app holds `AppRoleAssignment.ReadWrite.All` and can grant itself any permission | CRITICAL: the permission and what it allows |
| 6 | A leaked app secret leads, through an app it owns, to `Organization.ReadWrite.All` and certificate-based sign-in as a Global Administrator | CRITICAL on `DataSync-Production` with the path through `Legacy-Automation-Service`, HIGH on that owner app (after the fix in `d1a0062`) |

Not detected: scenario 6's entry user, whose only access is an eligible group membership through PIM for Groups.
This and every other known gap are listed in the [coverage map](docs/coverage-map.md).

## Deliverables

| Course deliverable | Where |
|---|---|
| Source code: agent, scripts, tool definitions, prompts | Agent loop and its system prompt `INSTRUCTIONS`: [`entra_audit/agent.py`](entra_audit/agent.py). Tool definitions `TOOLS` and the allow-list `ALLOWED_FUNCTIONS`: [`entra_audit/tools.py`](entra_audit/tools.py). Summary prompt `SUMMARY_INSTRUCTIONS`: [`entra_audit/report.py`](entra_audit/report.py). Scripts: [`tools/`](tools/), [`playground/`](playground/) |
| Audit report on the EntraGoat environment | [`docs/samples/`](docs/samples/): scenarios 1, 2 and 6 as JSON and Markdown |
| Reflections | Section "Reflections" of the [technical write-up (PDF)](docs/Chat_with_Your_Entra_Technical_Writeup.pdf) |

## How it works

```mermaid
flowchart LR
    subgraph Mac["Operator's Mac"]
        A["entra_audit<br/>agent and report"]
        K[("macOS Keychain<br/>certificate private key")]
    end
    subgraph Cyber["Cybersteps tenant: the brain"]
        F["Microsoft Foundry<br/>Azure OpenAI model, EU Data Zone"]
    end
    subgraph Lab["Lab tenant: the target"]
        G["Microsoft Graph"]
        E["Entra ID data<br/>plus EntraGoat scenarios"]
    end
    K -. signs the token request .-> A
    A -- "Entra ID token (az login), no API key" --> F
    A -- "app-only token, certificate, 5 read-only permissions" --> G
    G --> E
```

- **Two tenants, one bridge.** The model lives in one tenant, the audited identity data in another. The only link
  is the local script, so a compromise of the deliberately vulnerable lab tenant cannot reach the AI resources.
- **Findings come from code, explanations from the model.** Severity, risk text and recommendation are decided in
  [`entra_audit/tools.py`](entra_audit/tools.py); the model answers questions and writes an optional summary
  from findings that code has already grouped and counted, and code checks the summary's risk level and numbers.
  What must always happen is enforced in code, not asked for in a prompt.
- **Missing data is never zero.** A check that cannot read its source reports itself `partial` and returns
  `null`, instead of a reassuring "0 risky sign-ins".

## Security design

| Area | Decision |
|---|---|
| Access to the model | API keys disabled; Entra ID tokens only (`AzureCliCredential`), `Cognitive Services OpenAI User` on one resource |
| Access to the target tenant | Dedicated single-tenant app with five read-only application permissions instead of `Directory.Read.All` |
| Credential | Certificate whose private key exists only in the macOS Keychain; no client secret anywhere |
| Audit reports | `reports/` is git-ignored, files are created with mode 600; samples are published only through [`tools/report_to_markdown.py`](tools/report_to_markdown.py), which refuses to write if it finds a GUID, a tenant domain or an e-mail address |
| Unknown Graph permissions | Rated as low risk only if they clearly just read; anything else is flagged for review |
| Repository | TruffleHog scans every push and the full history on demand; third-party actions are pinned to commit SHAs |
| Lab work | Scenario accounts blocked right after setup, leaked credentials disabled, every cleanup verified by counting objects and by re-running the audit; the operator's own consent grants traced in the audit log and removed afterwards |

## Checks

| Check | What it rates |
|---|---|
| Privileged service principals | Dangerous Graph permissions and privileged Entra roles held by apps; escalation paths through non-admin or app owners; active credentials |
| Admin MFA | Admins without any MFA method; MFA registered but not enforced by security defaults or Conditional Access |
| Legacy authentication | Whether legacy protocols are blocked, plus legacy sign-ins in the last 30 days |
| Privileged roles | Number of Global Administrators and privileged assignments, standing access versus PIM eligibility |

## Quick start

Requirements: Python (tested on 3.15), Azure CLI, a Foundry resource with a chat model, and an app registration in the
target tenant with the five read-only application permissions `User.Read.All`, `RoleManagement.Read.Directory`,
`Policy.Read.All`, `Application.Read.All` and `AuditLog.Read.All`.

```bash
python3 -m venv .venv && source .venv/bin/activate
python -m pip install --requirement requirements.txt
cp .env.example .env                  # fill in the Foundry endpoint, deployment, tenant and client IDs
az login                              # keyless access to the model

python tools/make_cert.py             # once: key into the Keychain, upload the printed .cer to the app
python tools/check_pearson_token.py   # proves sign-in and lists the permissions inside the token

python -m entra_audit.report          # full audit -> reports/audit_report_<timestamp>.json
python -m entra_audit.report --summary                     # plus a short summary written by the model
python -m entra_audit.agent "Who are the Global Admins?"   # ask the agent; no argument opens a chat
```

## Repository layout

| Path | Purpose |
|---|---|
| `entra_audit/graph.py` | Minimal Microsoft Graph client: certificate sign-in, paging, retries, timeouts |
| `entra_audit/tools.py` | The agent's read-only tools and the four audit checks, including all risk rules |
| `entra_audit/agent.py` | Tool-calling agent on the Responses API, restricted to an allow-list of tools |
| `entra_audit/report.py` | Runs every check and saves the JSON report |
| `entra_audit/snapshot.py` | Compares the tenant with a manually recorded baseline |
| `tools/` | Certificate creation, token check, model summary for a saved report, report renderer with the publishing guard |
| `playground/` | Stage 0 experiments: keyless Hello World, system prompts, first tool call |
| `docs/` | Coverage map, sample report, screenshots of every step |

Mapping to the course's reference solution:

| Reference solution | This repository |
|---|---|
| `chat_basic.py`, `chat_system_prompt.py`, `agent_basic.py` (Stage 0) | `playground/hello_world.py`, `playground/system_prompts.py`, `playground/time_agent.py` |
| `entra_data.py` (Stage 1) | `entra_audit/graph.py` and `entra_audit/snapshot.py` |
| `entra_agent.py` (Stage 2) | `entra_audit/agent.py` with the tools in `entra_audit/tools.py` |
| `entra_audit_agent.py` (Stage 3) | `entra_audit/report.py` for the full audit, `entra_audit/agent.py` for questions |
| `run_full_audit()` | `run_checks()` in `entra_audit/report.py`, run with `python -m entra_audit.report` |
| `save_audit_report()` → `audit_report_<timestamp>.json` | `_save()` in `entra_audit/report.py` → `reports/audit_report_<timestamp>.json` |
| API key for the model | Entra ID token, API keys disabled |
| Client secret, `Directory.Read.All` | Certificate in the Keychain, five narrower read-only permissions |

## Limitations

- Built and tested on macOS: the certificate key is read from the macOS Keychain.
- Tested against one Microsoft lab tenant and three EntraGoat scenarios; not a replacement for a full security
  assessment. The [coverage map](docs/coverage-map.md) lists the Microsoft recommendations it does not check.
- The model can still be wrong in its explanations; the findings themselves do not depend on it.

## License

[MIT](LICENSE)
