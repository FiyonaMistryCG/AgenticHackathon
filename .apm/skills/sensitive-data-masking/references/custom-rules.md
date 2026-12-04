# Custom rules and allow-list: `i2f.masking.yaml`

Custom rules are added on top of the built-in detectors; they never replace them. The file is parsed strictly: any error stops masking before it starts, so a team's rules are never half-applied.

## Format

```yaml
rules:                        # extra detectors
  - name: customer-ref        # optional, for diagnostics
    category: CUSTOMER_REF    # built-in or custom, must match [A-Z][A-Z0-9_]*
    pattern: 'CUST-\d{6}'     # Python regular expression
    group: 0                  # optional: capture group (index or name) holding the value
  - name: loyalty-number
    category: LOYALTY_ID
    pattern: 'loyalty(?:No|Number)\s*[:=]\s*(?P<v>[A-Z]{2}\d{8})'
    group: v                  # mask only the number, keep the label readable
allow_list:                   # values that are never masked
  literals:                   # exact match
    - support@shop.example.com
  patterns:                   # full match (re.fullmatch)
    - 'noreply@.*\.example\.com'
    - 'ord-\d{6}'
```

## Validation rules

| Check | Error when |
|---|---|
| Top-level keys | Anything other than `rules` and `allow_list` |
| Rule keys | Anything other than `name`, `category`, `pattern`, `group` |
| `category` | Not `[A-Z][A-Z0-9_]*` |
| `pattern` | Empty, not a string, invalid regex, or matches the empty string |
| `group` | Boolean, out of range, or a group name not in the pattern |
| `allow_list` keys | Anything other than `literals` and `patterns` |
| `literals` | Not a list of non-empty strings |
| `patterns` | Invalid regex |
| File | Configured path missing (only the default `./i2f.masking.yaml` may be absent), unreadable, or not YAML |

## Using it

- Governed mode: set `masking.custom_rules: ./i2f.masking.yaml` in `i2f.config.yaml`.
- Launcher mode: `python <rca-triage skill folder>/scripts/i2f_engine.py mask FILE --rules ./i2f.masking.yaml`.

## Writing good rules

1. Start from the leak: copy the shape, not the value, into the pattern.
2. Anchor on context when the value alone is ambiguous (`loyaltyNo:` label plus a capture group) so you do not mask product codes that share the shape.
   Exception: lowercase hex of 7–40 chars is protected as a trace/span ID or SHA. The built-ins already drop that protection after credential-style labels (`x-api-key=`, `api_key:`, `subscription-key=`, `token=`, `secret=`, `auth_token=` ...), but not after your own labels, so a capture-group match on the hex value alone is dropped there. Use `group: 0` and include the label in the match (`loyaltyKey=[0-9a-f]{32}`) so the match extends beyond the protected span.
3. Prefer a new category name over reusing a built-in one when the data is team-specific; the token then says what it was (`<CUSTOMER_REF_3>`).
4. Allow-list with `patterns` that fully match a narrow shape. A pattern such as `.*@.*` disables email masking and defeats the control.
5. Test: run `mask` on a fictional sample containing the shape and confirm the counts.
6. Review rules like code. An allow-list entry is a decision to expose a value to the model.
