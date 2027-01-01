# directus-extension-clerk-jwt

A Directus hook extension that authenticates REST, GraphQL, and WebSocket (Realtime) requests using
[Clerk](https://clerk.com) session tokens or OAuth ID tokens, mapping them to existing, active Directus users.

Directus-issued tokens and static tokens are left untouched — this hook only takes over requests bearing a Clerk
token.

## How it works

- **Clerk session tokens** (RS256 JWTs, no `aud` claim): the `azp` claim, when present, must match one of
  `CLERK_AUTHORIZED_PARTIES`. Native apps produce no `azp`.
- **Clerk OAuth ID tokens** (from the authorization code / PKCE flow): the `aud` claim must be one of
  `CLERK_OAUTH_CLIENT_IDS`. OAuth access tokens (`typ: "at+jwt"`) are rejected, since they don't carry the user's
  email.
- Each token's signature is verified against its issuer's JWKS (`<issuer>/.well-known/jwks.json`), cached for an
  hour.
- The verified token's identifier claim (`email` by default) is matched against `directus_users.external_identifier`
  for an `active` user. Accountability (`role`, `roles`, `admin`, `app`) is then built the same way Directus does.

Supports multiple Clerk instances at once (e.g. a production and a development instance), since each issuer gets its
own JWKS client.

## Install

```bash
npm install directus-extension-clerk-jwt
```

Or install it from the Directus Studio's Marketplace (Settings → Marketplace). Because this hook reads
`directus_users` directly and isn't sandboxed, the instance needs `MARKETPLACE_TRUST=all` to install it from there.

## Configuration

| Env var | Required | Description |
| --- | --- | --- |
| `CLERK_ISSUER` | yes | Comma-separated Frontend API URLs of the accepted Clerk instances, e.g. `https://clerk.example.com,https://example.clerk.accounts.dev` (no trailing slash). |
| `CLERK_AUTHORIZED_PARTIES` | recommended | Comma-separated origins allowed in a session token's `azp` claim, e.g. `http://localhost:8081,https://app.example.com`. Without this, any token with an `azp` claim is rejected. |
| `CLERK_OAUTH_CLIENT_IDS` | only for OAuth ID tokens | Comma-separated client IDs of the Clerk OAuth applications whose ID tokens are accepted. |
| `CLERK_IDENTIFIER_CLAIM` | no (default `email`) | Claim matched against `directus_users.external_identifier`. Clerk only includes `email` in a session token when the template is customized with `{"email": "{{user.primary_email_address}}"}`. |

If `CLERK_ISSUER` is unset, the hook logs a warning and does nothing, leaving Directus' default auth flow in place.

## Requirements

- Directus `^12.0.0`
- Directus users must already exist, with `external_identifier` set to the value of `CLERK_IDENTIFIER_CLAIM` (e.g.
  their email) and `status: "active"`. This hook authenticates existing users; it does not create them.

## License

MIT
