# Security Code Checker

A small web page with a **Refresh** button. Each click runs `gog` on the server to search
the Gmail account set as `GMAIL_ACCOUNT` in `.env` for forwarded Seeking Alpha security-code emails received in the last
10 minutes. For each one it shows the forwarder, the time it was received and the code, with a
copy button.

## Access model

- **Admin console** (`/admin`): log in with an admin user (see *Managing admin users*).
  - **Tokens**: create random 12-character tokens (A–Z, 0–9), each with an optional label. You can
    copy, rename, regenerate or delete them. A token can't be deleted while emails are assigned to it.
  - **Sees**: which code sources a token shows on the main page. New tokens see Seeking Alpha only;
    tick PickAlphas to give a token both.
  - **Forwarder emails**: add the addresses that forward the codes. When adding one, assign an
    existing token or generate a new one, and change the assignment later from the dropdown.
    One token can be shared by several emails.
- **Main page** (`/`): the first Refresh asks for a token. By default
  (`RESTRICT_TO_ASSIGNED_EMAILS=false`) any valid token sees **every** forwarded Seeking Alpha code,
  with the forwarder's email shown on each. With `RESTRICT_TO_ASSIGNED_EMAILS=true`, a token only sees
  codes forwarded from **the emails assigned to it**. After a correct token, the browser keeps a signed cookie
  for `COOKIE_DAYS`. Regenerating or deleting a token immediately logs out every browser using it.

- **Links** (admin console): a sublink such as `/p/pickalphas` pins one code source (Seeking Alpha or
  PickAlphas) and one token. Open it in a browser (token asked once, then remembered) or call its API.

## API

Every request checks Gmail and returns the codes received in the last 10 minutes, newest first, with
timestamps. Send the token as a Bearer header:

```bash
curl -s -H "Authorization: Bearer YOUR_TOKEN" https://your-host/api/p/pickalphas/codes
# -> {"source":"PickAlphas","count":1,"latest":{"code":"292352","received":"2026-12-13T08:12:47+00:00",...},"items":[...]}
```

- `GET /api/p/{link}/codes`: codes for that link's source, using the link's token
- `GET /api/codes`: the main page's codes, i.e. the sources ticked under the token's **Sees** (Seeking Alpha by default)

**MCP server:** `POST /mcp` (Streamable HTTP, same Bearer token) offers the tools
`get_security_codes` and `wait_for_security_code`. Example for Claude Code:
`claude mcp add --transport http sesames https://your-host/mcp --header "Authorization: Bearer YOUR_TOKEN"`

Full documentation with response fields, errors and Python/JS examples is served at **`/docs`**.

Code sources are defined in `SOURCES` in `app.py`. Seeking Alpha accepts only forwarded emails;
PickAlphas accepts emails sent directly from `pickalphas.com` as well as forwarded ones.

## 1. Get `client_secret.json` (Google OAuth client)

gog needs your own Google Cloud OAuth client to read Gmail. This is free and takes about
5 minutes:

1. Go to <https://console.cloud.google.com/> and sign in (any Google account works; it does not
   have to be the Gmail account you will read).
2. **Create a project**: use the project picker at the top, then **New Project**. Give it a name
   such as `security-code-checker` and click **Create**, then select it.
3. **Enable the Gmail API**: go to **APIs & Services → Library**, search for **Gmail API** and
   click **Enable**.
4. **Configure the OAuth consent screen** (**APIs & Services → OAuth consent screen**, labelled
   "Google Auth Platform → Branding/Audience" in newer consoles):
   - User type: **External**, then **Create**.
   - Fill in the app name (e.g. `Security Code Checker`), the user support email and the
     developer contact email, then save.
   - Scopes: you can skip this; gog requests the scopes it needs.
   - **Test users / Audience**: click **Add users** and add `you@gmail.com`. While the app
     is in *Testing* mode, only listed test users can authorize it.
5. **Create the client**: go to **APIs & Services → Credentials → Create Credentials → OAuth
   client ID**.
   - Application type: **Desktop app**. The name can be anything.
   - Click **Create**, then **Download JSON**.
6. Save the downloaded file as `gog-data/client_secret.json` in this folder.

> **Testing mode caveat:** for apps left in *Testing* status, Google expires refresh tokens after
> **7 days**, so you would have to re-run step 3 below weekly. To avoid that, go to the OAuth consent
> screen / Audience page and click **Publish app** ("In production"). An unverified app that
> only you use works fine: during consent you'll see "Google hasn't verified this app". Click
> **Advanced → Go to … (unsafe)** to continue.

## 2. Configure

```bash
cp .env.example .env      # set GMAIL_ACCOUNT and GOG_KEYRING_PASSWORD
./manage_users.sh set admin   # create an admin-console user
docker compose build
```

## 3. Authorize gog (one time)

```bash
docker compose run --rm app gog auth credentials set /gog/client_secret.json
docker compose run --rm app gog auth add you@gmail.com --services gmail --readonly --manual
docker compose run --rm app gog auth list --check
```

`--manual` prints a URL. Open it in any browser, sign in as `you@gmail.com` and approve.
The browser then redirects to a `localhost` URL that won't load. That's expected: copy the full
URL from the address bar and paste it back into the terminal. Tokens are stored encrypted in
`./gog-data` with `GOG_KEYRING_PASSWORD`.

## Managing admin users

Admin users are stored in `.env` as `ADMIN_USERS`, with each password salted and hashed
(PBKDF2-SHA256, 600k iterations). Plaintext passwords are never stored.

```bash
./manage_users.sh list              # show usernames
./manage_users.sh set alice         # add alice, or change her password (prompts twice)
./manage_users.sh delete alice      # remove a user (the last one can't be deleted)
docker compose up -d                      # apply changes (recreates the container)
```

Changing a user's password or deleting the user logs out their existing admin sessions.

## 4. Run

```bash
docker compose up -d
```

- Admin console: <http://localhost:8091/admin>. Add forwarder emails and hand out the tokens.
- Main page: <http://localhost:8091/>

The site listens on all interfaces, so it is also reachable from the LAN at
`http://<host-lan-ip>:8091` (port `HOST_PORT`, default 8091). The container restarts automatically
(`restart: always`), including after a reboot.

## Reverse proxy (https://your-domain.example)

Point the proxy at `http://<host-lan-ip>:8091` and make it send the standard forwarding headers:

- `X-Forwarded-Proto: https` (required: cookies get the `Secure` flag only when the app sees this)
- `X-Forwarded-For`, `X-Forwarded-Host` (recommended)
- A read timeout of at least 90 seconds, because a Gmail check can take up to 60 seconds

Example nginx location:

```nginx
location / {
    proxy_pass http://<host-lan-ip>:8091;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Host $host;
    proxy_read_timeout 90s;
}
```

`COOKIE_SECURE=auto` (the default) marks cookies `Secure` on HTTPS requests only, so logins work
both through the domain and over plain LAN HTTP. `TRUSTED_PROXIES=1` means one proxy hop is
trusted; set it to `2` if there are two proxies (e.g. Cloudflare in front of nginx).

Data lives in two host folders: `./gog-data` (gog OAuth client and encrypted tokens) and
`./app-data` (SQLite database of forwarders/tokens and the cookie signing key). Back them up and
keep them private.
