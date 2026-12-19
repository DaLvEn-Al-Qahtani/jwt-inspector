# jwt-inspector

Decode a **JSON Web Token** and flag common security weaknesses — no third-party libraries.

Decodes header + payload (without verifying the signature, so you can inspect any token) and warns about: `alg=none`, empty signatures, risky `jku`/`x5u`/`kid` headers, missing or expired `exp`, over-long lifetimes, and missing `iat`.

## Usage
```bash
python jwt_inspector.py "eyJhbGciOi...."
# or from stdin:
echo "$TOKEN" | python jwt_inspector.py
python jwt_inspector.py "$TOKEN" --json
```

## Example
```
ANALYSIS:
 [HIGH  ] alg=none: signature verification can be bypassed
 [MEDIUM] No 'exp' claim: token never expires
```

## Scope & ethics
Decode only tokens you are authorized to handle. The tool never transmits the token anywhere — all processing is local. Standard library only.

MIT licensed.
