import assert from 'node:assert/strict';
import { test } from 'node:test';
import { SessionPeers } from '../src/peers.ts';

function fakePeer() {
  const controller = new AbortController();
  return { signal: controller.signal, dispose: async () => controller.abort() };
}

test('expired sessions have their Peer disposed and forgotten', () => {
  let now = 1_000;
  const peers = new SessionPeers(fakePeer, () => now);
  const short = peers.get('short', 2_000);
  const long = peers.get('long', 9_000);
  assert.equal(peers.size, 2);
  now = 2_000;
  peers.get('long', 9_000);
  assert.equal(short.signal.aborted, true);
  assert.equal(long.signal.aborted, false);
  assert.equal(peers.size, 1);
});

test('prune() disposes expired Peers even when no new get() arrives', () => {
  let now = 1_000;
  const peers = new SessionPeers(fakePeer, () => now);
  const short = peers.get('short', 2_000);
  const long = peers.get('long', 9_000);
  now = 2_000;
  peers.prune();
  assert.equal(short.signal.aborted, true);
  assert.equal(long.signal.aborted, false);
  assert.equal(peers.size, 1);
});

test('end() disposes one session and ignores unknown keys', () => {
  const peers = new SessionPeers(fakePeer);
  const a = peers.get('a', Number.MAX_SAFE_INTEGER);
  peers.end('missing');
  peers.end('a');
  assert.equal(a.signal.aborted, true);
  assert.equal(peers.size, 0);
  assert.notEqual(peers.get('a', Number.MAX_SAFE_INTEGER), a);
});
