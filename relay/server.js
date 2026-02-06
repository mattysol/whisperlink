// WhisperLink minimal relay server (MVP)
// - Auth: Solana signed message (ed25519 verify)
// - Rooms: owner issues room key encrypted to member pubkeys
// - Messages: ciphertext only

const http = require('http');
const crypto = require('crypto');
const { Server } = require('socket.io');
const nacl = require('tweetnacl');
const bs58 = require('bs58');

function nowMs() { return Date.now(); }

function verifySolanaSignature({ pubkeyBase58, message, signatureBase58 }) {
  const pubkey = bs58.decode(pubkeyBase58);
  const sig = bs58.decode(signatureBase58);
  const msg = new TextEncoder().encode(message);
  return nacl.sign.detached.verify(msg, sig, pubkey);
}

// In-memory store (OK for hackathon MVP)
const rooms = new Map();
// roomId -> { roomId, ownerPubkey, createdAt, members:Set(pubkey), envelopes: Map(pubkey, encryptedRoomKeyB58) }

function randomId(prefix='') {
  return prefix + crypto.randomBytes(9).toString('hex');
}

const server = http.createServer();
const io = new Server(server, {
  cors: { origin: true, credentials: true }
});

io.on('connection', (socket) => {
  socket.data.authed = false;
  socket.data.pubkey = null;

  socket.on('auth:challenge', () => {
    const nonce = randomId('wl_');
    socket.data.nonce = nonce;
    socket.emit('auth:challenge', {
      nonce,
      messageToSign: `WhisperLink login\nnonce=${nonce}\nissuedAt=${new Date().toISOString()}`
    });
  });

  socket.on('auth:prove', ({ pubkeyBase58, message, signatureBase58 }) => {
    try {
      if (!socket.data.nonce || !message.includes(`nonce=${socket.data.nonce}`)) {
        return socket.emit('auth:error', { error: 'Bad nonce' });
      }
      const ok = verifySolanaSignature({ pubkeyBase58, message, signatureBase58 });
      if (!ok) return socket.emit('auth:error', { error: 'Signature verify failed' });

      socket.data.authed = true;
      socket.data.pubkey = pubkeyBase58;
      socket.emit('auth:ok', { pubkeyBase58 });
    } catch (e) {
      socket.emit('auth:error', { error: e?.message || 'Auth failed' });
    }
  });

  function requireAuth() {
    if (!socket.data.authed) {
      socket.emit('error', { error: 'Not authed' });
      return false;
    }
    return true;
  }

  socket.on('room:create', () => {
    if (!requireAuth()) return;

    const roomId = randomId('room_');
    rooms.set(roomId, {
      roomId,
      ownerPubkey: socket.data.pubkey,
      createdAt: nowMs(),
      members: new Set([socket.data.pubkey]),
      envelopes: new Map(),
    });

    socket.join(roomId);
    socket.emit('room:created', { roomId, ownerPubkey: socket.data.pubkey });
  });

  socket.on('room:join', ({ roomId }) => {
    if (!requireAuth()) return;

    const room = rooms.get(roomId);
    if (!room) return socket.emit('room:error', { error: 'Room not found' });

    room.members.add(socket.data.pubkey);
    socket.join(roomId);

    socket.emit('room:joined', {
      roomId,
      ownerPubkey: room.ownerPubkey,
      hasEnvelope: room.envelopes.has(socket.data.pubkey)
    });

    // Notify owner that a new member wants an envelope
    io.to(roomId).emit('room:member', { roomId, pubkeyBase58: socket.data.pubkey });
  });

  // Owner pushes encrypted room key envelope to a member
  socket.on('room:envelope:set', ({ roomId, memberPubkeyBase58, encryptedRoomKeyB58 }) => {
    if (!requireAuth()) return;
    const room = rooms.get(roomId);
    if (!room) return socket.emit('room:error', { error: 'Room not found' });
    if (room.ownerPubkey !== socket.data.pubkey) {
      return socket.emit('room:error', { error: 'Only owner can set envelopes' });
    }
    if (!room.members.has(memberPubkeyBase58)) {
      return socket.emit('room:error', { error: 'Member not in room' });
    }

    room.envelopes.set(memberPubkeyBase58, encryptedRoomKeyB58);

    // Only notify that member
    for (const s of io.sockets.sockets.values()) {
      if (s.data?.pubkey === memberPubkeyBase58) {
        s.emit('room:envelope', { roomId, encryptedRoomKeyB58 });
      }
    }

    socket.emit('room:envelope:ok', { roomId, memberPubkeyBase58 });
  });

  // Member requests their envelope
  socket.on('room:envelope:get', ({ roomId }) => {
    if (!requireAuth()) return;
    const room = rooms.get(roomId);
    if (!room) return socket.emit('room:error', { error: 'Room not found' });

    const env = room.envelopes.get(socket.data.pubkey);
    if (!env) return socket.emit('room:error', { error: 'No envelope yet' });

    socket.emit('room:envelope', { roomId, encryptedRoomKeyB58: env });
  });

  socket.on('msg:send', ({ roomId, ciphertextB64, nonceB64, senderHint }) => {
    if (!requireAuth()) return;
    const room = rooms.get(roomId);
    if (!room) return socket.emit('room:error', { error: 'Room not found' });
    if (!room.members.has(socket.data.pubkey)) return socket.emit('room:error', { error: 'Not a member' });

    // relay ciphertext only
    io.to(roomId).emit('msg', {
      roomId,
      from: socket.data.pubkey,
      senderHint: senderHint || null,
      ciphertextB64,
      nonceB64,
      ts: nowMs(),
    });
  });
});

const PORT = process.env.WHISPERLINK_PORT || 3101;
server.listen(PORT, () => {
  console.log(`WhisperLink relay listening on :${PORT}`);
});
