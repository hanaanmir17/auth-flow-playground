# Auth Flow Playground

[![Portfolio Projects](https://img.shields.io/badge/Portfolio-Projects-2088FF?style=flat-square&logo=github&logoColor=white)](https://github.com/users/hanaanmir17/projects/2)
[![CI](https://github.com/hanaanmir17/auth-flow-playground/actions/workflows/ci.yml/badge.svg)](https://github.com/hanaanmir17/auth-flow-playground/actions/workflows/ci.yml)

A small, fully working Flask application that implements **two real,
parallel authentication mechanisms** — signed session cookies and JWTs —
side by side, with a live Debug Panel that shows exactly what each one
contains, and dedicated demos for the auth bugs that show up most often in
the wild: expired tokens, tampered tokens, and brute-force login attempts.

This is a portfolio project built to demonstrate practical authentication
troubleshooting skills: correct password hashing, correct token signing and
verification, and clear, non-crashing error handling for the failure modes
support engineers actually get paged for.

## Features

- **User registration and login** with passwords hashed via
  `werkzeug.security.generate_password_hash`, explicitly pinned to the
  `pbkdf2:sha256` method (not werkzeug's `scrypt` default, which depends on
  OpenSSL scrypt support that isn't guaranteed on every platform/container
  image).
- **Session-based auth**: login sets Flask's built-in, cryptographically
  signed, `httponly` session cookie. Protected routes check it directly —
  no tokens for the client to manage.
- **JWT-based auth**: login returns a real HS256-signed access token (15
  minute expiry, with `sub`/`iat`/`exp` claims) plus a longer-lived refresh
  token. Protected routes require a valid `Authorization: Bearer <token>`
  header, and a real `/api/refresh` endpoint mints a new access token from
  a valid refresh token.
- **Debug Panel**: shows the raw session cookie value next to its decoded
  contents (Flask signs sessions with `itsdangerous`; this app decodes and
  displays exactly what's inside), and for JWTs, splits the raw token into
  its header/payload/signature parts, pretty-prints the decoded JSON, and
  shows a live expiry countdown.
- **Deliberate pitfall demos**:
  - `/api/demo/expired-token` mints a token whose `exp` is already in the
    past and shows verification failing cleanly with `token_expired`
    instead of crashing.
  - `/api/demo/tampered-token` flips one character of a valid token's
    signature and shows verification cleanly rejecting it.
  - The UI explains, in plain language, why `httponly` + `secure` +
    `samesite` all matter for session cookies.
- **Rate limiting**: a simple in-memory sliding-window limiter caps login
  attempts at 5 per IP per 60 seconds on both login endpoints, returning a
  clear `429` once exceeded.

## Session vs JWT: the trade-offs

Both mechanisms answer the same question — "is this request from a user
who already proved who they are?" — but they store that proof in different
places, which changes almost everything else about how they behave.

**Where the truth lives.** A session cookie holds only an opaque id; the
actual authorization state (who this is, what they can do) lives
server-side, keyed by that id. A JWT *is* the authorization state — the
claims inside the token are the source of truth until it expires. That one
difference explains most of the trade-offs below.

**Revocation.** Because a session's truth lives on the server, logging a
user out (or an admin banning them) is instant: delete the server-side
record and the cookie is worthless on the next request. A JWT, once
issued, is valid until it expires no matter what the server wants
afterward — there's no built-in way to "unsign" a token that's already in
someone's hands. Real systems work around this with short access-token
lifetimes (this app uses 15 minutes) plus a refresh-token layer that *can*
be revoked server-side, trading a little statelessness back for control.

**Statelessness and scaling.** A JWT carries everything a server needs to
verify it (a signature check against a secret/key), so any stateless
server behind a load balancer can validate a request without a shared
session store. Sessions traditionally require sticky sessions or a shared
store (Redis, a database) so any server in the fleet can look the cookie's
id up. This makes JWTs attractive for APIs and microservices, and sessions
simpler for a single monolithic web app.

**Payload size and transport.** A session cookie is small — just an id.
A JWT carries its claims on every request, which is more bytes over the
wire and means anything embedded in it (even though it's signed, not
encrypted) is readable by whoever holds the token. Neither should ever
carry secrets in plaintext.

**Where each is safest.** Cookies are the natural fit for traditional
server-rendered web apps: the browser attaches them automatically, and
`httponly` keeps JavaScript (and therefore a lot of XSS payloads) from
ever touching the value. JWTs are the natural fit for APIs consumed by
mobile apps or third-party clients where there's no browser cookie jar to
rely on — but then the client has to store the token somewhere, and
`localStorage` is readable by any script on the page, which is why this
app treats the access token as short-lived and keeps it in memory rather
than in storage.

**In short:** sessions trade a little scalability for strong, instant
revocation and cookie-native XSS protection; JWTs trade instant
revocation for statelessness and portability across services, and lean on
short expiries plus a refresh flow to claw some of that control back.

## Why `httponly` + `secure` + `samesite` matter

- **`httponly`** stops `document.cookie` from ever seeing the session
  cookie in JavaScript, so a successful XSS injection still can't simply
  read and exfiltrate it.
- **`secure`** stops the browser from ever sending the cookie over plain
  HTTP, closing off network-level sniffing on the path between browser and
  server.
- **`samesite=Lax` (or `Strict`)** stops the browser from attaching the
  cookie to most cross-site requests, which is the primary browser-level
  defense against CSRF riding on an authenticated session.

This app sets `httponly` and `samesite=Lax` by default, and turns on
`secure` automatically when `SESSION_COOKIE_SECURE=true` is set in the
environment (do this whenever the app is deployed behind HTTPS).

## Project structure

```
auth-flow-playground/
├── app/
│   ├── __init__.py        # application factory
│   ├── models.py          # User model, password hashing
│   ├── auth_session.py    # session login/logout helpers
│   ├── auth_jwt.py        # JWT create/verify/refresh (pure functions)
│   ├── rate_limit.py      # in-memory sliding-window rate limiter
│   ├── routes.py          # all HTTP routes
│   └── templates/
│       └── index.html     # UI: both auth modes + debug panel + demos
├── tests/                 # pytest suite (unit + integration)
├── .github/workflows/ci.yml
├── Dockerfile
├── requirements.txt
├── requirements-dev.txt
├── run.py
├── LICENSE
└── README.md
```

## How to run

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python run.py
```

The app starts on <http://localhost:5000>.

Environment variables (all optional, sensible defaults are used for local
development):

| Variable                | Purpose                                      |
|--------------------------|----------------------------------------------|
| `SECRET_KEY`             | Signs the session cookie                     |
| `JWT_SECRET_KEY`         | Signs JWTs                                   |
| `DATABASE_URL`           | SQLAlchemy database URI                      |
| `SESSION_COOKIE_SECURE`  | Set to `true` when serving over HTTPS        |

## How to test

```bash
pip install -r requirements-dev.txt
pytest -v
```

The suite covers password hashing, session login/logout/protected-route
access, JWT issuance and claim correctness, JWT verification (valid,
expired, tampered, wrong-secret), the refresh-token flow, and the
rate limiter's block-then-reset behavior.

## Author

Hanaan Mir
