"""Generate the two local IAM policies from the repository examples."""
import json
import re
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile

INFRA = Path(__file__).resolve().parents[1]
GUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
DOMAIN = LABEL + r"(?:\." + LABEL + ")+"
EMAIL = r"[A-Za-z0-9_+%-]+(?:\.[A-Za-z0-9_+%-]+)*@" + DOMAIN


def ask(label, pattern):
    value = input(label + ": ").strip()
    if not re.fullmatch(pattern, value):
        raise ValueError("Invalid " + label.lower())
    return value


def main():
    account = ask("AWS account ID (12 digits)", r"[0-9]{12}")
    tenant = ask("Entra tenant ID", GUID)
    app = ask("Audience application ID (GUID)", GUID)
    client = ask("Managed identity client ID (verified azp)", GUID)
    subject = ask("Verified managed identity sub claim", r"[A-Za-z0-9_+=./-]+")
    region = ask("SES region", r"[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+")
    identity = ask("SES verified domain or email identity", DOMAIN + "|" + EMAIL)
    sender = ask("Sender email", EMAIL)
    recipients = [s.strip() for s in input("Allowed recipient emails (comma-separated): ").split(",")]
    if not all(re.fullmatch(EMAIL, address) for address in recipients):
        raise ValueError("Enter a comma-separated list of individual recipient addresses")

    trust_text = (INFRA / "trust-policy.example.json").read_text(encoding="utf-8")
    for token, value in (("<account-id>", account), ("<tenant-id>", tenant),
                         ("<application-id>", app), ("<managed-identity-client-id>", client), ("<managed-identity-subject>", subject)):
        trust_text = trust_text.replace(token, value)
    trust = json.loads(trust_text)
    ses = json.loads((INFRA / "ses-policy.example.json").read_text(encoding="utf-8"))
    statement = ses["Statement"][0]
    statement["Resource"] = f"arn:aws:ses:{region}:{account}:identity/{identity}"
    statement["Condition"]["StringEqualsIgnoreCase"]["ses:FromAddress"] = sender
    statement["Condition"]["ForAllValues:StringEqualsIgnoreCase"]["ses:Recipients"] = recipients

    pending = []
    try:
        for name, policy in (("trust-policy.json", trust), ("ses-policy.json", ses)):
            with NamedTemporaryFile(mode="w", encoding="utf-8", dir=INFRA, delete=False) as temp:
                pending.append((Path(temp.name), INFRA / name))
                json.dump(policy, temp, indent=2)
                temp.write("\n")
        for source, target in pending:
            source.replace(target)
            print("Updated", target)
    finally:
        for source, _ in pending:
            source.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        main()
    except (EOFError, ValueError, OSError) as error:
        sys.exit(f"Policy generation failed: {error}")
