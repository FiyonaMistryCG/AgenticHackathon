# Sensitive_Data categories

Twelve built-in categories (`incident_to_fix.masking.categories.SensitiveCategory`), listed in the priority order used to break ties between overlapping matches of equal length. Custom categories rank after all built-ins.

| Priority | Category | Detected by | Shape (fictional) |
|---|---|---|---|
| 1 | `CONNECTION_STRING` | A Service Bus endpoint (`sb://`), Storage (`DefaultEndpointsProtocol`, `AccountName`), SQL (`Server`, `Data Source`) or PostgreSQL (`Host`) connection string that carries a `SharedAccessKey`, `AccountKey`, `Password` or `Pwd` segment | `Endpoint=sb://shop.servicebus.example/;SharedAccessKey=<value>` |
| 2 | `BEARER_TOKEN` | `Bearer <token>` headers; JWT shape `eyJ….….…` | `Authorization: Bearer …` |
| 3 | `API_KEY` | Known prefixes (`sk-`, `ghp_`-style, `AKIA`, `xox?-`, `AIza`); `api_key=`/`x-api-key:`/`subscription-key=`/`client_secret=` assignments; `token=`/`secret=`/`auth_token=`-style assignments whose value contains a digit; 32+ char high-entropy strings. A hex value after any of these labels is masked even though bare hex is protected as an ID | `x-api-key: …` |
| 4 | `PASSWORD` | `password=`, `passwd:`, `pwd=`, `pass=` assignments | `pwd=…` |
| 5 | `NATIONAL_ID` | US SSN shape `ddd-dd-dddd`; UK NINO shape; `ssn:`/`national_id=` assignments | `666-00-0000`-style |
| 6 | `MRN` | `MRN:` / `medical record number` assignments | `MRN: SYN-0042` |
| 7 | `DATE_OF_BIRTH` | `dob`, `date of birth`, `birth date`, `born on` followed by a date | `dob=<date>` |
| 8 | `EMAIL` | RFC-like address | `jane.roe@example.com` |
| 9 | `IP_ADDRESS` | IPv4 and IPv6 (validated) | `192.0.2.10`, `2001:db8::10` |
| 10 | `PHONE` | International and national formats with separators | `+1 555-0142` |
| 11 | `POSTAL_ADDRESS` | House number + capitalised street + street suffix, optional city and postcode | `<number> <Name> Street, <City>` |
| 12 | `PERSON_NAME` | First-name dictionary + surname; title + surname (`Dr`, `Ms`, ...); `name=`/`customerName:` style fields | (always shown as a token in this package) |

Why secrets rank first: when a connection string contains a host that also looks like an address or a password, the whole string becomes one `CONNECTION_STRING` token, which leaks the least.

## Before and after (fictional)

```text
before: Payment for jane.roe@example.com failed from 192.0.2.10, trace 4bf92f3577b34da6a3ce929d0e0e4736, at Shop.Payments.Client.Charge() in Client.cs:line 88
after:  Payment for <EMAIL_1> failed from <IP_ADDRESS_1>, trace 4bf92f3577b34da6a3ce929d0e0e4736, at Shop.Payments.Client.Charge() in Client.cs:line 88
```

The trace ID and the stack frame are protected, so telemetry correlation and commit ranking keep working on masked data.

## Regulated domains (PHI / PII)

Masking is pseudonymisation, not anonymisation. While a vault exists, tokens can in principle be linked back, so masked data is still personal data under GDPR and still needs a lawful basis, minimisation and retention limits.

| Domain | Watch for | Recommended additions |
|---|---|---|
| Healthcare (HIPAA, GDPR Art. 9) | MRNs, dates of birth, patient names in free text, diagnosis codes next to identifiers, device serials | Custom rules for local MRN and insurance-number formats; keep `vault: memory` so no mapping persists; never include clinical free text in excerpts |
| Financial services (PCI DSS) | Card numbers (PAN), IBANs, account numbers | Custom `PAN` and `IBAN` rules (Luhn-checked PANs are not a built-in category); treat any card data in logs as a separate incident |
| Public sector | National IDs beyond US/UK formats | Custom `NATIONAL_ID` rules per country |
| Any EU data | Free-text names in local languages | Locale-specific name rules; prefer field-aware masking by making services log structured fields |

If an artefact contains a special category of data that masking cannot reliably cover (for example clinical notes), stop and ask a human to provide a redacted export instead.
