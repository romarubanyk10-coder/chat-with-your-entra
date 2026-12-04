"""Stage 0 - Hello World: one question to the model in the Cybersteps tenant.

Authentication is keyless: the token comes from your `az login` session
(Microsoft Entra ID), so neither this file nor .env contains a secret.
"""

import os

from azure.identity import AzureCliCredential, get_bearer_token_provider
from dotenv import load_dotenv
from openai import OpenAI

# 1. Configuration: read .env (endpoint + deployment name) into environment variables.
load_dotenv()
endpoint = os.environ["FOUNDRY_ENDPOINT"]
deployment = os.environ["FOUNDRY_DEPLOYMENT"]

# 2. Keyless auth: a function that returns a fresh Entra ID token for Cognitive Services.
#    AzureCliCredential = "use the account I signed in with via `az login`" (Cybersteps).
#    Chosen on purpose instead of DefaultAzureCredential: with two tenants in this project,
#    the credential must never silently pick up another identity from the environment.
token_provider = get_bearer_token_provider(
    AzureCliCredential(), "https://cognitiveservices.azure.com/.default"
)

# 3. Client for the Azure OpenAI v1 endpoint of our Foundry resource.
client = OpenAI(
    base_url=f"{endpoint.rstrip('/')}/openai/v1/",
    api_key=token_provider,  # a function, not a key: the SDK asks it for a token per request
)

# 4. One question -> one answer (Responses API).
response = client.responses.create(
    model=deployment,  # the DEPLOYMENT name from .env, not the model's catalogue name
    input="In two sentences: what is Microsoft Entra ID and why do attackers target it?",
)

print(response.output_text)
print(
    f"\n[model: {response.model} | tokens in: {response.usage.input_tokens}"
    f" | tokens out: {response.usage.output_tokens}]"
)
