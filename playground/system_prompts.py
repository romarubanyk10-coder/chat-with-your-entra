"""Stage 0 - System prompt experiments.

One model, one question, three different "job descriptions" (system prompts).
Then one off-topic question, to see whether a job description can also set limits.
Authentication is the same keyless setup as hello_world.py.
"""

import os

from azure.identity import AzureCliCredential, get_bearer_token_provider
from dotenv import load_dotenv
from openai import OpenAI

load_dotenv()
DEPLOYMENT = os.environ["FOUNDRY_DEPLOYMENT"]
client = OpenAI(
    base_url=f"{os.environ['FOUNDRY_ENDPOINT'].rstrip('/')}/openai/v1/",
    api_key=get_bearer_token_provider(
        AzureCliCredential(), "https://cognitiveservices.azure.com/.default"
    ),
)

# Three job descriptions for the same model. None = no system prompt at all.
PERSONAS = {
    "A - no system prompt": None,
    "B - teacher for a complete beginner": (
        "You are a patient teacher. The user is a complete beginner in IT. "
        "Answer in at most 3 short sentences, use one everyday analogy, and avoid jargon."
    ),
    "C - strict Entra ID security auditor": (
        "You are a Microsoft Entra ID security auditor. "
        "Only answer questions about identity security in Microsoft Entra ID. "
        "If a question is off-topic, reply exactly: 'Out of scope: I only audit Entra ID security.' "
        "Always answer in this format, one line each: "
        "Risk: ... | Why it matters: ... | How to fix: ..."
    ),
}

ON_TOPIC = "Is it a problem that 5 users in our tenant have the Global Administrator role?"
OFF_TOPIC = "Give me a quick recipe for pasta carbonara."


def ask(instructions, question):
    """Send one question; 'instructions' is the system prompt (or None for no prompt)."""
    extra = {"instructions": instructions} if instructions else {}
    response = client.responses.create(model=DEPLOYMENT, input=question, **extra)
    usage = response.usage
    return f"{response.output_text}\n[tokens in: {usage.input_tokens} | out: {usage.output_tokens}]"


print(f"QUESTION 1 (on topic): {ON_TOPIC}\n")
for name, instructions in PERSONAS.items():
    print(f"===== {name} =====")
    print(ask(instructions, ON_TOPIC), "\n")

print(f"QUESTION 2 (off topic): {OFF_TOPIC}\n")
for name in ("A - no system prompt", "C - strict Entra ID security auditor"):
    print(f"===== {name} =====")
    print(ask(PERSONAS[name], OFF_TOPIC), "\n")
