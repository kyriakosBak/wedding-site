# Agent notes

## Project

This repository contains Kyriakos and Mika's wedding announcement site for 27 August 2027 in Thessaloniki, Greece. It is a static HTML/CSS/JavaScript site served by Caddy, plus a private household RSVP flow and an admin interface backed by SQLite.

## Architecture

- `public/index.html`: public site.
- `public/rsvp.html`: guest-facing RSVP form. Invite tokens are read from the URL fragment and sent in request bodies, never in the URL path or query.
- `rsvp/app.py`: Python standard-library HTTP API on port 3000, persisting data in SQLite inside the `rsvp-data` volume.
- `rsvp/admin.html`: admin interface served by the RSVP service.
- `Caddyfile`: serves static assets and reverse proxies `/api/*` and `/admin*` to the `rsvp` service.
- `docker-compose.yml`: Caddy and RSVP share a private Docker network; only Caddy publishes a host port (`127.0.0.1:9090`).
- `.env.example`: template for the credentials needed to run locally. The real `.env` is ignored by Git.

## RSVP behavior

- The admin creates a household invitation with named guests and 0–20 additional guest slots. Each household gets a unique random invitation link.
- Guests accept or decline for each named invitee, can add names to the allowed extra slots, and can record dietary restrictions. The same link updates an existing reply.
- The admin can view and edit invitations and replies, filter and sort the invitation table, revoke links, and export a CSV.
- A valid invitation fetch records a timestamp in `invitation_visits`; the admin shows last opened overall and per household. Admin previews use `#invite=...&preview=1` and are not recorded. No IP addresses or user agents are stored.

## Local workflow

1. Copy `.env.example` to `.env` and set credentials; never commit it.
2. Build and start: `docker compose up -d --build`.
3. Open `http://localhost:9090/admin/` and create a test household to exercise the flow.

## Change guidance

- Do not add dependencies without a concrete need; the API uses the Python standard library.
- Keep changes consistent with the structure, naming, and style of the surrounding code.
- Preserve server-side validation and authorization; never rely on the client for either.
- Do not run tests unless the user asks; report when a Docker build could not be performed.

## Local-only notes

Operational details (credential handling, backups, deployment) live in `AGENTS.local.md`, which is not tracked.
