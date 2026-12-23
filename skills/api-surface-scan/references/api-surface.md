# Client-derived backend / API surface (MST-BOTH-API)

Static-only v1: the pre-pass (`scripts/surface_scan.py`) sends **zero network requests**. Every row below is a candidate class recovered from the client artifact (decompiled source/smali, JS/TS, plist/manifest, config files, native strings). A candidate is never a finding/verdict; `network-backend-auditor` turns verified candidates into one finding per root cause, citing both the `API-*` and matching `ADV-*` ref.

| ID | What the client reveals | Confirmation path (in scope) | What refutes it |
|---|---|---|---|
| API-01 | First-party endpoint inventory: hosts, base paths, API versions, methods | Request matches recovered endpoint; version still live | Endpoint dead/retired, or attribution wrong |
| API-02 | Non-production / undocumented / legacy host or API version reachable from the production build | Host resolves and serves the auth boundary; staging/old version lacks prod controls | Host not reachable or same controls enforced |
| API-03 | Non-HTTP backend protocol surface: WS/MQTT/gRPC/SSE; unauthenticated connect, token in query, broker topics, gRPC service names | Connect/subscribe without credential or with client-embedded credential | Broker/protocol enforces auth not visible in client |
| API-04 | Exposed API contract artifacts: OpenAPI/Swagger URL or bundled schema, GraphQL endpoint + operations/fields | Schema/introspection served unprotected; field set exceeds UI needs | Schema gated or documentation only |
| API-05 | Bundled cloud backend identifiers: Firebase DB URL/project, AppSync, Cognito pool/client, Supabase, S3/GCS/Azure, API Gateway | In-scope access test shows data/plan exposure without further auth | Datastore denies anonymous access / scoped key |
| API-06 | Endpoint attribution split: first-party vs SDK/tracker/platform | (Method rule) attribution evidence supports the classification | Attribution confidence low -> coverage note, not finding |
| API-07 | Object-identifier parameters: `{id}`, `_id`, uuid, owner/account/tenant/order/file/invoice; user- or sequentially-controlled values | Two-account in-scope check: object fetch with another owner's identifier | Server scopes/validates ownership |
| API-08 | Over-posting / mass-assignment candidates: role/admin/premium/balance/status/owner/verified/price fields sent or modelled but not UI-exposed | Send extra/privileged field in-scope; observe accepted state | Server ignores/whitelists/validates fields |
| API-09 | Client-side-only authorization/entitlement: premium/admin/role/subscription checks, price/amount computed locally, feature flags trusted | Server honours client claim at the endpoint | Server re-derives role/price/entitlement |
| API-10 | Client-supplied values server may trust: amount, currency, coupon, phone/email/OTP target, device_id, timestamp, status | Mutate value in-scope and observe server acceptance | Server re-derives or signs these values |
| API-11 | Session/JWT handling: verify/decode in client, alg handling, claims trusted locally, token in query/log/deep link, refresh/logout behaviour | Replay/analyse captured token in-scope (defer OAuth verdicts) | Server validates signature/claims and revokes |
| API-12 | Request signing/replay surface: HMAC key in client, static nonce/timestamp, signature algorithm recoverable | Replay/mutate signed request in-scope | Server issues short-lived server-side nonce/key |
| API-13 | High-blast-radius credentials: AWS keys, Stripe secret, Twilio/SendGrid, private keys, service-account JSON, JWT/HMAC signing keys | In-scope use limited to proving grant; class + grant stated | Credential revoked/restricted/decoy |
| API-14 | Open/permissive cloud datastore config: Firebase rules/DB URL, Firestore/Storage rules, S3/GCS policy hints | In-scope anonymous read/write check | Rules deny anonymous access |
| API-15 | Restricted-use API keys with no visible restriction (Maps/Firebase key, Algolia admin vs search; publishable vs secret) | Verify restriction/scope in scope; never "key in app = vuln" | Platform-side restriction present |
| API-16 | Secrets/configs in nonstandard shipped locations: `.env` in assets, source maps, CI artifacts, backups, embedded DBs, keystores | Classify what it grants; confirm only in scope | Value is placeholder/public/revoked |
| API-17 | Hidden/admin/debug/legacy endpoints referenced but not UI-exposed | Endpoint exists and is reachable; auth boundary weaker than stated | Not deployed / same auth enforced |
| API-18 | Deep-link/App-Link/Universal-Link server surface and redirect parameters (host/path from manifest/plist/assetlinks) | In-scope redirect/parameter abuse test (defer OAuth specifics) | Server allow-lists targets |
| API-19 | Client-trusted flow state / step skipping: local "verified"/approval flag, next-step chosen client-side | Skip/alter step in-scope or via device reproduction | Server-driven state machine enforces order |
| API-20 | Verbose server error/debug contract or sensitive request logging/analytics carrying request bodies | Trigger error/observe log or analytics payload | Errors generic and bodies not transmitted |
