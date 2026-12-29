# WSTG-aligned web application checklist

Use between testing passes. For each area, demonstrate an issue on a concrete
endpoint or record why it does not apply. Rules of engagement override this list.

## Information gathering (WSTG-INFO)
- Map pages, API routes, parameters, roles and the client-side code that calls them.
- Look for unlinked routes in API descriptions, JS bundles, robots/sitemaps, predictable siblings.

## Configuration and deployment (WSTG-CONF)
- Admin/debug/monitoring interfaces reachable without the right role; unexpected HTTP methods.
- Exposed backups, configuration, source-control data.

## Identity management (WSTG-IDNT)
- Registration: fields the user should not control (role, tenant, verified status).
- Responses that reveal which accounts exist.

## Authentication (WSTG-ATHN)
- Weak/default credentials only where policy allows a small check; lockout/throttling after a few attempts.
- Password reset/change: token strength, disclosure, reuse, binding.
- Alternate login paths and MFA steps that can be skipped.

## Authorization (WSTG-ATHZ)
- Object-level: read/change/delete another account's objects by identifier using your own test accounts.
- Function-level: privileged actions as a lower role or with no session.
- Privilege escalation through parameters/mass assignment; path traversal/file inclusion.

## Session management (WSTG-SESS)
- Token integrity/guessability; cookie attributes; fixation; tokens surviving logout/password change.
- CSRF on state-changing requests.

## Input validation (WSTG-INPV)
- Reflected, stored and DOM XSS; SQL/NoSQL injection in filters, sort, search and lookups.
- Command injection, SSTI, expression injection; SSRF in URL/host inputs.
- XXE, unsafe deserialization, HTTP parameter pollution, header injection, open redirects.

## Error handling (WSTG-ERRH)
- Errors disclosing queries, stack traces, paths or configuration.

## Cryptography (WSTG-CRYP)
- Predictable secrets/tokens, weak signing keys, sensitive data in clear where observable.

## Business logic (WSTG-BUSL)
- Client-controlled prices, totals, quantities, discounts, limits; skipped/repeated/reordered steps.
- Negative/zero/extreme values; concurrent single-use actions; upload handling.

## Client side (WSTG-CLNT)
- CORS trusting arbitrary origins with credentials; clickjacking on sensitive pages; sensitive browser storage.

## API (WSTG-APIT)
- Undocumented versions/routes; excessive data in responses; missing pagination or rate limits.
- GraphQL introspection/batching where used.
