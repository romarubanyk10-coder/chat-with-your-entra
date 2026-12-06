# Chat with Your Entra

An AI agent that audits a Microsoft Entra ID tenant: it reads live identity data through Microsoft Graph, reasons over it with an Azure OpenAI model in Microsoft Foundry, and explains each risk and how to fix it.

**Status:** work in progress (Cybersteps, Module 3). The full write-up with architecture, security decisions and the EntraGoat audit report will replace this file at the end of the project.

## Quick start (Stage 0)

```bash
python3 -m venv .venv && source .venv/bin/activate
python -m pip install --requirement requirements.txt
cp .env.example .env   # then fill in your Foundry endpoint and deployment name
az login               # keyless auth: no API keys anywhere
python playground/hello_world.py
```

## Quick start (Stage 1)

Connects to the target tenant as the app registration `chat-with-your-entra-reader`, which holds five read-only Microsoft Graph application permissions (details in the write-up). Fill in `PEARSON_TENANT_ID` and `PEARSON_CLIENT_ID` in `.env` first.

```bash
python tools/make_cert.py             # once: private key goes only into the macOS Keychain;
                                      # upload the printed .cer to the app registration, then delete it
python tools/check_pearson_token.py   # proves sign-in and lists the permissions inside the token
python -m entra_audit.snapshot        # users, Global Admins, Conditional Access vs. the manual baseline
```
