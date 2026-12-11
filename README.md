# Wedding RSVP deployment

The static site is served by Caddy. RSVP submissions are handled by a small Python service backed by SQLite in the persistent `rsvp-data` Docker volume. Household invitation tokens are generated with a cryptographically secure random generator and looked up by a stored SHA-256 hash; the raw token is also kept so the admin page can re-share a link. Treat the database and its backups as containing live invitation links. Tokens are in the URL fragment (`#invite=...`), which browsers do not send to the server, and the API receives them in POST/PUT request bodies.

## Configure and start

On the Docker host, copy `.env.example` to `.env`, then set a private admin username and a long, unique password. Keep `.env` out of source control. The admin uses HTTP Basic authentication, so serve the site over HTTPS (for example, through the Cloudflare Tunnel mentioned in `Caddyfile`) and do not expose the Caddy origin directly to the public internet. Compose publishes Caddy on `127.0.0.1:9090`, so the tunnel should point at that address.

Build and start both containers:

```sh
docker compose up -d --build
```

Open `/admin/` on the site to create invitations. For each household, enter the invited guests and the number of additional guest slots. The admin page shows each full invitation URL and its token; use the link replacement button to invalidate an old URL and generate a new one. The invitation table has a filter under each column (household, guest name, reply, last opened, link status) and can be sorted by clicking a column heading.

Guests must accept or decline for each named invitee. Each additional guest slot can be marked as used or unused; used slots require a guest name. Attendees can optionally provide dietary restrictions. RSVP is on `/rsvp.html`; invitation tokens are in the URL fragment (`#invite=...`). An invitation can be reused to update a response. The admin page lists replies, permits editing invitation details and replies, supports CSV download, and can revoke a link.

To import invitations, upload a CSV with the exact headers `household,guest,extra_slots`, one guest per row. Repeat the household label for each guest in that household and use the same additional slot count on every row (or leave it blank for zero). The import validates the complete file before creating anything. Excel workbooks should be saved as CSV first; a template is available at `/guest-import-template.csv`.

## Invitation open tracking

When a personalized link is opened, the guest page fetches the invitation from the API and the service records a row in `invitation_visits`. The admin page shows the last open overall and, for each household, the last opened time and total opens. This is a page-load signal: the token is in the URL fragment, so it only reaches the service after the page's JavaScript calls `POST /api/invitation`. A closed tab or disabled JavaScript will not be recorded.

Only the invitation and timestamp are stored; no IP address or user agent is kept. Opening a link again counts as another open, so counts are approximate. Tracking starts when this version is deployed, so opens from before deployment are unknown. Link replacement keeps the household's existing open history, and permanently deleting a household also deletes its visit rows.

Invitation links shown in the admin page open as a preview (`#invite=...&preview=1`) and are not recorded, so the couple can check a link without affecting the stats.

## Backups

Back up the SQLite database while the service is stopped, then restart it. Copy the whole data directory, not just `rsvp.sqlite3`: the service runs SQLite in WAL mode, so committed transactions may still be in `rsvp.sqlite3-wal`.

```sh
docker compose stop rsvp
docker compose cp rsvp:/data ./rsvp-data-backup
docker compose start rsvp
```

Store backup files privately because they contain guest names, dietary details, and raw invitation links. Restore by stopping the service and copying the known-good directory back to `/data` in the `rsvp` container.

## Images and deployment

GitHub Actions builds both images on every push to `main` and publishes them to GHCR. Pull requests build the images without pushing, so a broken Dockerfile is caught before merge:

- `ghcr.io/kyriakosbak/wedding-site`
- `ghcr.io/kyriakosbak/wedding-rsvp`

Each build is tagged `latest` and `sha-<commit>`. The packages stay private, so the host needs a token with `read:packages`:

```sh
docker login ghcr.io -u kyriakosBak
docker compose pull
docker compose up -d
```

`docker compose up -d` alone will not refresh an existing `:latest` image, so run `pull` first. To upgrade deliberately, set `WEDDING_SITE_IMAGE` and `WEDDING_RSVP_IMAGE` to a `sha-<commit>` tag.

For local development, `./update-docker.sh` builds both images from this checkout.
