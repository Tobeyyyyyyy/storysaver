# StoryKeep

StoryKeep is a small Python web app that uses Meta OAuth for a connected
Instagram professional account. It never asks for or stores Instagram or
Facebook passwords. Meta handles sign-in; the app keeps the access token only
in the running server's memory.

The app reads stories from the Instagram account connected to a Facebook Page.
It does not look up arbitrary accounts. Meta's Stories API only returns
available stories (normally within 24 hours), and some media URLs may be
unavailable due to Meta restrictions.

## Run locally

1. Create a Meta Business app and configure Facebook Login for Business.
2. Create a login configuration with `instagram_basic`, `pages_show_list`, and
   `pages_read_engagement` permissions.
3. Add `http://localhost:3000/auth/callback` as an allowed OAuth redirect URI.
4. Edit `.env` (copy `.env.example` first if it does not exist) and set
   `META_APP_ID`, `META_APP_SECRET`, and `META_CONFIG_ID`. Keep `.env` private;
   it is ignored by Git.
5. Run `python3 server.py`, then open <http://localhost:3000>.

The Instagram account must be a professional (business or creator) account
connected to a Facebook Page that the authorizing Facebook account can manage.
In development mode, the authorizing account may need to be an app tester or
have a role on the Meta app. Public use may require Meta App Review and
Advanced Access.

## Deploy

GitHub Pages is static hosting and cannot run this Python backend. Deploy
`server.py` and the static page together on a Python-capable host with HTTPS.
Set the Meta redirect URI to `https://your-domain/auth/callback` and register
that exact URI in the Meta app. Set `COOKIE_SECURE=1` in production.

The current session and Meta access token are held in server memory. They are
cleared when the server restarts, so users must reconnect. For a multi-instance
production deployment, use a persistent server-side session store and encrypt
tokens at rest; never put tokens or app secrets in browser storage or source
control.
