"""Offline multinomial naive Bayes classifier for credential field names."""
import json
import math
import re
from collections import Counter

# Small, auditable training corpus. Each field is one labelled example.
POSITIVE = """
password db_password user_password redis_password passphrase private_passphrase
secret client_secret signing_secret webhook_secret access_token refresh_token
token auth_token bearer_token session_token service_token api_key private_key
secret_key signing_key credential service_credential api_token authorization
passwd database_passwd
""".split()
NEGATIVE = """
id request_id trace_id session_id user_id client_id key_id public_key
token_count token_type token_expiry password_length password_policy
secret_name secret_path secret_ref credential_id credential_status
public_key_path token_format service_name service_type status message timestamp duration host service region operation username
api_url signing_algorithm refresh_interval http_status request_path
""".split()


def words(field):
    field = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", field)
    separated = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", field)
    tokens = re.findall(r"[a-z]+", separated.lower())
    return tokens + ["field=" + "_".join(tokens)]


def counts(fields):
    return Counter(word for field in fields for word in words(field))


pos, neg = counts(POSITIVE), counts(NEGATIVE)
vocabulary = pos.keys() | neg.keys()
pos_total = sum(pos.values())
neg_total = sum(neg.values())
weights = {
    word: math.log((pos[word] + 1) / (pos_total + len(vocabulary)))
    - math.log((neg[word] + 1) / (neg_total + len(vocabulary)))
    for word in vocabulary
}

# Unrecognized words carry no evidence. Use equal class priors.
def sensitive(field):
    return sum(weights.get(word, 0) for word in words(field)) >= math.log(1.5)


PAIR = re.compile(
    r"""(?<![\w.-])["']?(?P<field>[A-Za-z_][\w.-]{0,127})["']?\s*[:=](?=\s*"""
    r"""(?:"(?P<double>[^"\r\n]*)"|'(?P<single>[^'\r\n]*)'|(?P<bare>[^\s,;{}\[\]"']+)))"""
)
BEARER = re.compile(r"""(?i)\bBearer[ \t]+([a-z0-9._~+/-]+=*)(?=$|[\s,"';}\]])""")
MASK = re.compile(r"(?i)(?:\*+|x{3,}|\[?redacted\]?|<[^>]+>|\$[\w{}]+|null|none)")


def json_fields(record):
    if isinstance(record, dict):
        for key, value in record.items():
            if isinstance(value, str):
                yield key, value
            else:
                yield from json_fields(value)
    elif isinstance(record, list):
        for item in record:
            yield from json_fields(item)


def candidates(line):
    try:
        record = json.loads(line) if line.lstrip().startswith(("{", "[")) else None
    except (ValueError, RecursionError):
        record = None
    if isinstance(record, (dict, list)):
        fields = json_fields(record)
    else:
        fields = ((match["field"], next(v for v in match.groups()[1:] if v is not None))
                  for match in PAIR.finditer(line))

    values = set()
    for field, value in fields:
        if sensitive(field):
            bearer = BEARER.fullmatch(value)
            if bearer:
                value = bearer[1]
            if value.lower() != "bearer":
                values.add(value)
    values.update(match[1] for match in BEARER.finditer(line))
    return {value for value in values if value and not MASK.fullmatch(value)}
