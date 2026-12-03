"""Independent resource-server verification for an RFC 9701 JWS response."""

import json
import sys

import jwt


if jwt.__version__ != "2.10.1":
    raise SystemExit(f"unexpected PyJWT version: {jwt.__version__}")

fixture = json.load(sys.stdin)
key = jwt.PyJWK.from_dict(fixture["jwk"]).key
compact = fixture["jwt"]
header = jwt.get_unverified_header(compact)
assert header.get("typ") == "token-introspection+jwt", header
assert header.get("alg") == "ES256", header
assert header.get("kid") == fixture["jwk"]["kid"], header

claims = jwt.decode(
    compact,
    key,
    algorithms=["ES256"],
    audience=fixture["audience"],
    issuer=fixture["issuer"],
    options={"require": ["iss", "aud", "iat"]},
)
assert claims["aud"] == fixture["audience"], claims
assert isinstance(claims["iat"], int), claims
assert "sub" not in claims and "exp" not in claims, claims
nested = claims.get("token_introspection")
assert isinstance(nested, dict), claims

if fixture["active"]:
    assert nested["active"] is True, nested
    assert nested["sub"] == fixture["subject"], nested
    assert nested["exp"] == fixture["expires_at"], nested
else:
    assert nested == {"active": False}, nested

for audience, issuer, expected_error in [
    ("api://wrong-resource", fixture["issuer"], jwt.InvalidAudienceError),
    (fixture["audience"], "https://wrong-issuer.example", jwt.InvalidIssuerError),
]:
    try:
        jwt.decode(
            compact,
            key,
            algorithms=["ES256"],
            audience=audience,
            issuer=issuer,
            options={"require": ["iss", "aud", "iat"]},
        )
    except expected_error:
        pass
    else:
        raise AssertionError("resource server accepted a wrong issuer or audience")

print("PyJWT independently verified RFC 9701 typ, signature, issuer, audience, and nested response")
