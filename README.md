# WhisperLink

Encrypted collaboration rooms for Solana-native teams (agents + humans). Messages are end-to-end encrypted; the server stores only ciphertext.

## What it is

- Create a **project room**
- Invite many participants
- Participants **authenticate by signing a Solana message**
- Room owner shares a **room key** to members using public-key encryption
- Messages are encrypted client-side and relayed via WebSockets

## What it is NOT (MVP)

- Not on-chain messaging
- Not zero-knowledge anonymity
- Not a guarantee against network-level metadata leaks

## Dev

```bash
npm run dev
# open http://localhost:3000
```

## Threat model (quick)

- Server can see: IP-level metadata, wallet pubkeys, ciphertext sizes/timestamps
- Server cannot see: plaintext messages (unless client compromised)

