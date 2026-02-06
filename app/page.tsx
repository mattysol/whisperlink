'use client';

import { useEffect, useMemo, useState } from 'react';
import { io, Socket } from 'socket.io-client';
import bs58 from 'bs58';
import nacl from 'tweetnacl';

// Minimal Phantom wallet typing
type PhantomProvider = {
  isPhantom?: boolean;
  connect: (opts?: any) => Promise<{ publicKey: { toBase58(): string } }>;
  disconnect: () => Promise<void>;
  signMessage: (msg: Uint8Array, display?: string) => Promise<{ signature: Uint8Array }>;
};

function getPhantom(): PhantomProvider | null {
  const w = globalThis as any;
  return w?.solana?.isPhantom ? (w.solana as PhantomProvider) : null;
}

function b64(u8: Uint8Array) {
  return Buffer.from(u8).toString('base64');
}
function fromB64(s: string) {
  return new Uint8Array(Buffer.from(s, 'base64'));
}

// === Encryption model (MVP) ===
// Room owner generates a symmetric roomKey (32 bytes).
// To share it, owner creates a NaCl box to member's public key:
// - We derive a NaCl keypair from the Solana pubkey? Not possible (not secret).
// Instead, MVP uses an ephemeral X25519 keypair per browser session.
// The member provides their X25519 public key to the owner; the owner seals roomKey for it.
// This keeps E2E in-app without requiring extracting wallet secrets.
// Wallet is used only for authentication.

function newX25519() {
  return nacl.box.keyPair();
}

export default function HomePage() {
  const [relayUrl] = useState<string>(() => {
    // next dev runs on :3000, relay on :3001 by default
    // In production (e.g., Vercel), set NEXT_PUBLIC_RELAY_URL to your relay host (Railway/Fly/Render).
    // In local dev, default to :3001.
    return process.env.NEXT_PUBLIC_RELAY_URL || (typeof window !== 'undefined' ? `${window.location.protocol}//${window.location.hostname}:3001` : 'http://localhost:3001');
  });

  const [socket, setSocket] = useState<Socket | null>(null);

  const [walletPk, setWalletPk] = useState<string | null>(null);
  const [authMsg, setAuthMsg] = useState<string>('');
  const [authNonce, setAuthNonce] = useState<string>('');
  const [authOk, setAuthOk] = useState<boolean>(false);

  const [roomId, setRoomId] = useState<string>('');
  const [joinedRoom, setJoinedRoom] = useState<string | null>(null);
  const [isOwner, setIsOwner] = useState<boolean>(false);

  const [xKeyPair] = useState(() => newX25519());
  const [roomKey, setRoomKey] = useState<Uint8Array | null>(null);

  const [members, setMembers] = useState<string[]>([]);

  const [draft, setDraft] = useState('');
  const [feed, setFeed] = useState<Array<{ from: string; text: string; ts: number }>>([]);

  useEffect(() => {
    const s = io(relayUrl, { transports: ['websocket'] });
    setSocket(s);

    s.on('connect', () => {
      s.emit('auth:challenge');
    });

    s.on('auth:challenge', ({ nonce, messageToSign }) => {
      setAuthNonce(nonce);
      setAuthMsg(messageToSign);
    });

    s.on('auth:ok', ({ pubkeyBase58 }) => {
      setAuthOk(true);
      setWalletPk(pubkeyBase58);
    });

    s.on('auth:error', (e) => {
      console.error(e);
      setAuthOk(false);
    });

    s.on('room:created', ({ roomId, ownerPubkey }) => {
      setJoinedRoom(roomId);
      setIsOwner(walletPk === ownerPubkey);
      setMembers((prev) => Array.from(new Set([...prev, ownerPubkey])));
      // owner generates room key
      const rk = nacl.randomBytes(32);
      setRoomKey(rk);
    });

    s.on('room:joined', ({ roomId, ownerPubkey }) => {
      setJoinedRoom(roomId);
      setIsOwner(walletPk === ownerPubkey);
      setMembers((prev) => Array.from(new Set([...prev, ownerPubkey, walletPk || ''])).filter(Boolean));
      // ask for envelope (owner must send)
      s.emit('room:envelope:get', { roomId });
    });

    s.on('room:member', ({ pubkeyBase58 }) => {
      setMembers((prev) => Array.from(new Set([...prev, pubkeyBase58])));
    });

    // envelope contains roomKey sealed to this client's X25519 pubkey
    s.on('room:envelope', ({ encryptedRoomKeyB58 }) => {
      try {
        const bytes = bs58.decode(encryptedRoomKeyB58);
        // format: senderPub(32) || nonce(24) || box(cipher)
        const senderPub = bytes.slice(0, 32);
        const nonce = bytes.slice(32, 56);
        const boxed = bytes.slice(56);
        const opened = nacl.box.open(boxed, nonce, senderPub, xKeyPair.secretKey);
        if (!opened) throw new Error('Failed to open envelope');
        setRoomKey(opened);
      } catch (e) {
        console.error(e);
      }
    });

    s.on('msg', ({ from, ciphertextB64, nonceB64, ts }) => {
      try {
        if (!roomKey) return;
        const plain = nacl.secretbox.open(fromB64(ciphertextB64), fromB64(nonceB64), roomKey);
        if (!plain) return;
        const text = new TextDecoder().decode(plain);
        setFeed((prev) => [...prev, { from, text, ts }]);
      } catch (e) {
        console.error(e);
      }
    });

    return () => {
      s.disconnect();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [relayUrl, roomKey, walletPk]);

  const phantom = useMemo(() => getPhantom(), []);

  async function connectWallet() {
    if (!phantom) throw new Error('Phantom not found');
    const res = await phantom.connect();
    setWalletPk(res.publicKey.toBase58());
  }

  async function signIn() {
    if (!socket) return;
    if (!phantom) throw new Error('Phantom not found');
    if (!authMsg) throw new Error('No auth message yet');

    const msgBytes = new TextEncoder().encode(authMsg);
    const { signature } = await phantom.signMessage(msgBytes);

    socket.emit('auth:prove', {
      pubkeyBase58: walletPk,
      message: authMsg,
      signatureBase58: bs58.encode(signature),
    });
  }

  function createRoom() {
    socket?.emit('room:create');
  }

  function joinRoom() {
    socket?.emit('room:join', { roomId });
  }

  // Owner shares room key to members by sealing it to their X25519 pubkey.
  // MVP simplification: members must paste their X25519 pubkey into the owner UI.
  // (In a fuller version, we'd exchange these via server after auth.)

  const [memberXPub, setMemberXPub] = useState<string>('');
  const [memberWalletPk, setMemberWalletPk] = useState<string>('');

  function myXPubB58() {
    return bs58.encode(xKeyPair.publicKey);
  }

  function sendEnvelope() {
    if (!socket || !joinedRoom || !roomKey) return;

    const memberPub = bs58.decode(memberXPub);
    const eph = nacl.box.keyPair();
    const nonce = nacl.randomBytes(24);
    const boxed = nacl.box(roomKey, nonce, memberPub, eph.secretKey);

    // senderPub(32) || nonce(24) || boxed
    const payload = new Uint8Array(32 + 24 + boxed.length);
    payload.set(eph.publicKey, 0);
    payload.set(nonce, 32);
    payload.set(boxed, 56);

    socket.emit('room:envelope:set', {
      roomId: joinedRoom,
      memberPubkeyBase58: memberWalletPk,
      encryptedRoomKeyB58: bs58.encode(payload),
    });
  }

  function sendMessage() {
    if (!socket || !joinedRoom || !roomKey || !draft.trim()) return;
    const nonce = nacl.randomBytes(24);
    const msg = new TextEncoder().encode(draft.trim());
    const ciphertext = nacl.secretbox(msg, nonce, roomKey);

    socket.emit('msg:send', {
      roomId: joinedRoom,
      ciphertextB64: b64(ciphertext),
      nonceB64: b64(nonce),
    });

    setDraft('');
  }

  return (
    <div className="min-h-screen bg-black text-zinc-100">
      <div className="mx-auto max-w-4xl p-6 space-y-6">
        <header className="space-y-2">
          <h1 className="text-3xl font-semibold">WhisperLink</h1>
          <p className="text-zinc-400">Encrypted collaboration rooms for Solana-native teams. Wallet signs you in. Messages are E2E encrypted off-chain.</p>
        </header>

        <section className="rounded-xl border border-zinc-800 p-4 space-y-3">
          <h2 className="text-lg font-medium">1) Wallet & Auth</h2>
          <div className="flex flex-wrap gap-2">
            <button className="px-3 py-2 rounded bg-zinc-800 hover:bg-zinc-700" onClick={connectWallet}>
              Connect Phantom
            </button>
            <button className="px-3 py-2 rounded bg-emerald-700 hover:bg-emerald-600 disabled:opacity-50" disabled={!walletPk || !authMsg} onClick={signIn}>
              Sign-in (Solana signature)
            </button>
          </div>
          <div className="text-sm text-zinc-400 break-all">
            <div>Wallet: {walletPk || '—'}</div>
            <div>Auth nonce: {authNonce || '—'}</div>
            <div>Auth status: {authOk ? 'OK' : 'not signed in'}</div>
          </div>
        </section>

        <section className="rounded-xl border border-zinc-800 p-4 space-y-3">
          <h2 className="text-lg font-medium">2) Project Room</h2>
          <div className="flex flex-wrap gap-2 items-center">
            <button className="px-3 py-2 rounded bg-zinc-800 hover:bg-zinc-700 disabled:opacity-50" disabled={!authOk} onClick={createRoom}>
              Create room
            </button>
            <input className="px-3 py-2 rounded bg-zinc-900 border border-zinc-800 w-72" placeholder="room_id" value={roomId} onChange={(e) => setRoomId(e.target.value)} />
            <button className="px-3 py-2 rounded bg-zinc-800 hover:bg-zinc-700 disabled:opacity-50" disabled={!authOk || !roomId} onClick={joinRoom}>
              Join
            </button>
          </div>
          <div className="text-sm text-zinc-400">Joined room: {joinedRoom || '—'} {isOwner ? '(owner)' : ''}</div>
        </section>

        <section className="rounded-xl border border-zinc-800 p-4 space-y-3">
          <h2 className="text-lg font-medium">3) E2E Key Exchange (MVP)</h2>
          <p className="text-sm text-zinc-400">
            Each client generates an ephemeral X25519 keypair for encryption. Share your X25519 public key with the room owner so they can send you the room key.
            (Wallet is used only for authentication.)
          </p>
          <div className="text-sm text-zinc-400 break-all">My X25519 pubkey (share to owner): {myXPubB58()}</div>

          {isOwner && joinedRoom && (
            <div className="mt-3 space-y-2">
              <div className="text-sm font-medium">Owner: send room key to a member</div>
              <div className="grid gap-2 md:grid-cols-2">
                <input className="px-3 py-2 rounded bg-zinc-900 border border-zinc-800" placeholder="member wallet pubkey (base58)" value={memberWalletPk} onChange={(e) => setMemberWalletPk(e.target.value)} />
                <input className="px-3 py-2 rounded bg-zinc-900 border border-zinc-800" placeholder="member X25519 pubkey (base58)" value={memberXPub} onChange={(e) => setMemberXPub(e.target.value)} />
              </div>
              <button className="px-3 py-2 rounded bg-emerald-700 hover:bg-emerald-600 disabled:opacity-50" disabled={!memberWalletPk || !memberXPub || !roomKey} onClick={sendEnvelope}>
                Send room key
              </button>
            </div>
          )}
        </section>

        <section className="rounded-xl border border-zinc-800 p-4 space-y-3">
          <h2 className="text-lg font-medium">4) Encrypted feed</h2>
          <div className="flex gap-2">
            <input className="px-3 py-2 rounded bg-zinc-900 border border-zinc-800 flex-1" placeholder={roomKey ? 'Write encrypted message…' : 'Need room key first…'} value={draft} onChange={(e) => setDraft(e.target.value)} />
            <button className="px-3 py-2 rounded bg-zinc-800 hover:bg-zinc-700 disabled:opacity-50" disabled={!roomKey || !joinedRoom || !draft.trim()} onClick={sendMessage}>
              Send
            </button>
          </div>

          <div className="text-sm text-zinc-400">Members (wallet pubkeys):</div>
          <ul className="text-xs text-zinc-400 list-disc pl-5 break-all">
            {members.filter(Boolean).map((m) => (
              <li key={m}>{m}</li>
            ))}
          </ul>

          <div className="mt-4 space-y-2">
            {feed.length === 0 ? (
              <div className="text-sm text-zinc-500">No messages yet.</div>
            ) : (
              feed.slice(-50).map((m, idx) => (
                <div key={idx} className="rounded border border-zinc-900 bg-zinc-950 p-3">
                  <div className="text-xs text-zinc-500 break-all">{new Date(m.ts).toLocaleString()} — {m.from}</div>
                  <div className="mt-1 whitespace-pre-wrap">{m.text}</div>
                </div>
              ))
            )}
          </div>
        </section>

        <footer className="text-xs text-zinc-500">
          MVP notes: This demo is optimized for speed. Key exchange is manual (copy/paste). Next step is automating member X25519 pubkey exchange via the server after auth.
        </footer>
      </div>
    </div>
  );
}
