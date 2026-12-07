"""List supported Gemini generation models and check the configured model."""
import argparse
import os
from itertools import islice

from dotenv import dotenv_values, load_dotenv

from services.ai_insight_service import AIInsightService, MODEL_NAME, gemini_client, provider_failure
from utils.process_runner import PROJECT_ROOT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", help="Use only the Gemini settings from this private file.")
    parser.add_argument("--model", help="Verify a model ID returned by this account's model list.")
    args = parser.parse_args()
    if args.env_file:
        values = dotenv_values(args.env_file, interpolate=False)
        for name in ("GEMINI_API_KEY", "GEMINI_MODEL"):
            os.environ[name] = (values.get(name) or "").strip()
    else:
        load_dotenv(PROJECT_ROOT / ".env")
    key = os.getenv("GEMINI_API_KEY", "").strip()
    if not key:
        parser.exit(1, "Set GEMINI_API_KEY in the private environment first.\n")
    if len(key) < 2 or not key.isascii() or any(character.isspace() for character in key):
        parser.exit(1, "GEMINI_API_KEY must contain the complete Gemini key with no whitespace.\n")
    try:
        with gemini_client(key) as client:
            models = {model.name.removeprefix("models/") for model in islice(client.models.list(), 200)
                      if model.name and MODEL_NAME.fullmatch(model.name) and key not in model.name
                      and "generateContent" in (model.supported_actions or [])}
    except Exception as error:
        parser.exit(1, provider_failure(error)[0] + "\n")
    print("Models supporting generateContent:")
    for name in sorted(models):
        print(name)
    if args.model:
        model = args.model.removeprefix("models/")
        if model not in models:
            parser.exit(1, "--model must be a generation-capable ID listed for this account.\n")
        os.environ["GEMINI_MODEL"] = model
    service = AIInsightService()
    if not service.configured or service.model.removeprefix("models/") not in models:
        parser.exit(1, "Set GEMINI_MODEL to an available model and run the check again.\n")
    _, status, message = service.generate_remediation({"category": "security", "severity": "low"})
    if status != "success":
        parser.exit(1, message + "\n")
    print("generateContent returned usable guidance for a synthetic request.")


if __name__ == "__main__":
    main()
