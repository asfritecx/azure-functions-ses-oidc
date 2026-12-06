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
IDENTITY = DOMAIN + "|" + EMAIL
CONFIGURATION_SET = r"[A-Za-z0-9_-]{1,64}"
SIMULATOR = "@simulator.amazonses.com"


def prompt(label, hint):
    return input(f"{label} ({hint}): " if hint else f"{label}: ")


def ask(label, pattern, hint="", required=True):
    value = prompt(label, hint).strip()
    if not value and not required:
        return ""
    if not re.fullmatch(pattern, value):
        raise ValueError(f"Invalid value for {label}")
    return value


def ask_list(label, pattern, hint="", required=True):
    values = [s.strip() for s in prompt(label, hint).split(",") if s.strip()]
    if required and not values:
        raise ValueError(f"Enter at least one value for {label}")
    invalid = [value for value in values if not re.fullmatch(pattern, value)]
    if invalid:
        raise ValueError("Invalid entry: " + ", ".join(invalid))
    # Keep the first spelling of each value, ignoring case.
    unique = {}
    for value in values:
        unique.setdefault(value.lower(), value)
    return list(unique.values())


def covers(identity, address):
    """Return True when a verified SES identity covers the email address."""
    identity = identity.lower()
    address = address.lower()
    if "@" in identity:
        return address == identity
    domain = address.rsplit("@", 1)[1]
    return domain == identity or domain.endswith("." + identity)


def check_distinct(ids):
    """Each Entra ID is a different GUID; a repeat usually means one was pasted twice."""
    seen = {}
    for name, value in ids.items():
        first = seen.setdefault(value.lower(), name)
        if first != name:
            raise ValueError(f"{first} and {name} have the same value. They are different IDs: "
                             "see README section 2, Values from section 1.")


def main():
    # README section 2 lists where to find each value.
    account = ask("AWS account ID", r"[0-9]{12}", "12 digits")
    tenant = ask("Entra tenant ID", GUID, "$TENANT_ID")
    app = ask("Resource app ID", GUID, "$APP_ID: ses-aws-federation Application (client) ID, without api://")
    client = ask("Managed identity client ID", GUID, "$MI_CLIENT_ID: the token's azp claim")
    principal = ask("Managed identity principal ID", GUID, "$MI_PRINCIPAL_ID: Object (principal) ID, the token's sub claim")
    check_distinct({"Entra tenant ID": tenant, "Resource app ID": app,
                    "Managed identity client ID": client, "Managed identity principal ID": principal})
    region = ask("SES region", r"[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+", "for example ap-southeast-1")
    identity = ask("SES verified domain or email identity", IDENTITY)
    # SES also authorizes ses:SendEmail against the configuration set it applies to
    # the send. The Function names none, so only the identity's default one can apply.
    configuration_set = ask(
        "Default configuration set of that identity", CONFIGURATION_SET,
        "name; leave blank if it has none", required=False)
    sender = ask("Sender email", EMAIL)
    if not covers(identity, sender):
        raise ValueError(f"Sender {sender} is not covered by the SES identity {identity}")
    recipients = ask_list("Allowed recipient emails", EMAIL, "comma-separated")
    # In the SES sandbox, SES also authorizes ses:SendEmail against the identity
    # that verified each recipient, so those identities must be policy resources.
    sandbox = ask_list(
        "SES sandbox recipient identities", IDENTITY,
        "comma-separated verified domains or emails; leave blank with production access", required=False)

    identities = [identity] + [i for i in sandbox if i.lower() != identity.lower()]
    for address in recipients:
        if sandbox and not address.lower().endswith(SIMULATOR) and \
                not any(covers(i, address) for i in identities):
            print(f"Warning: no listed identity covers {address}. "
                  "The SES sandbox rejects unverified recipients.", file=sys.stderr)

    trust_text = (INFRA / "trust-policy.example.json").read_text(encoding="utf-8")
    for token, value in (("<account-id>", account), ("<tenant-id>", tenant),
                         ("<application-id>", app), ("<managed-identity-client-id>", client),
                         ("<managed-identity-principal-id>", principal)):
        trust_text = trust_text.replace(token, value)
    trust = json.loads(trust_text)
    ses = json.loads((INFRA / "ses-policy.example.json").read_text(encoding="utf-8"))
    statement = ses["Statement"][0]
    arns = [f"arn:aws:ses:{region}:{account}:identity/{i}" for i in identities]
    if configuration_set:
        arns.append(f"arn:aws:ses:{region}:{account}:configuration-set/{configuration_set}")
    statement["Resource"] = arns[0] if len(arns) == 1 else arns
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
