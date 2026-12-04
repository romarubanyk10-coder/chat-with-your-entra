"""Stage 0 - First agent: the model decides to call a function (a "tool") in OUR code.

The model never runs code itself. It can only ASK: "please call get_current_time
with these arguments". Our code checks the request, runs the function and sends
the result back. Then the model writes the final answer.
"""

import json
import os
from datetime import datetime
from zoneinfo import ZoneInfo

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


# 1. The real function. Plain Python - the model cannot see this code.
def get_current_time(timezone: str) -> str:
    """Return the current local date and time in an IANA time zone, as JSON text."""
    try:
        now = datetime.now(ZoneInfo(timezone))
    except Exception:
        return json.dumps({"error": f"Unknown time zone: {timezone}"})
    return json.dumps({"timezone": timezone, "local_time": now.strftime("%Y-%m-%d %H:%M")})


# 2. The "menu" for the model: name, what it does, which arguments it takes.
#    The model only sees this description, never the Python code above.
TOOLS = [
    {
        "type": "function",
        "name": "get_current_time",
        "description": "Get the current local date and time in a given IANA time zone.",
        "parameters": {
            "type": "object",
            "properties": {
                "timezone": {
                    "type": "string",
                    "description": "IANA time zone, for example Europe/Berlin or Asia/Tokyo",
                }
            },
            "required": ["timezone"],
            "additionalProperties": False,
        },
        "strict": True,
    }
]

# 3. Allow-list: the ONLY functions our code will run, whatever the model asks for.
ALLOWED_FUNCTIONS = {"get_current_time": get_current_time}

INSTRUCTIONS = (
    "You are a helpful assistant. You do not know the current time: "
    "whenever a question needs it, call the get_current_time tool."
)

MAX_ROUNDS = 5  # safety brake: never loop forever


def run_agent(question: str) -> str:
    conversation = [{"role": "user", "content": question}]
    for round_number in range(1, MAX_ROUNDS + 1):
        response = client.responses.create(
            model=DEPLOYMENT, instructions=INSTRUCTIONS, tools=TOOLS, input=conversation
        )
        calls = [item for item in response.output if item.type == "function_call"]
        if not calls:  # no tool requests -> this is the final answer
            return response.output_text

        conversation += response.output  # keep the model's requests in the conversation
        for call in calls:
            print(f"  [round {round_number}] model asks: {call.name}({call.arguments})")
            function = ALLOWED_FUNCTIONS.get(call.name)
            if function is None:
                result = json.dumps({"error": f"Function {call.name} is not allowed"})
            else:
                result = function(**json.loads(call.arguments))
            print(f"  [round {round_number}] our code returns: {result}")
            conversation.append(
                {"type": "function_call_output", "call_id": call.call_id, "output": result}
            )
    return "Stopped: too many tool rounds."


for question in (
    "What time is it right now in Cologne and in Tokyo?",
    "In one sentence: what is Microsoft Entra ID?",
):
    print(f"\nQUESTION: {question}")
    print(f"ANSWER: {run_agent(question)}")
