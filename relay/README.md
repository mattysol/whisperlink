# WhisperLink Relay

Socket.io relay server for WhisperLink.

## Env

- `WHISPERLINK_PORT` (default 3101)
- (optional) `WHISPERLINK_ALLOW_IPS` (comma-separated) if you run `wl-proxy.js`

## Run locally

```bash
npm install
WHISPERLINK_PORT=3101 node server.js
```

## Deploy

Deploy this folder to Railway/Fly/Render as a Docker service.
Expose port `3101`.
