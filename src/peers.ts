/** One dsh Peer per signed-in browser session, the way dsh's own token sign-in keeps one per login. */
import type { PeerScope } from './context.ts';

export class SessionPeers<P extends PeerScope = PeerScope> {
  private readonly peers = new Map<string, { peer: P; exp: number }>();
  private readonly create: () => P;
  private readonly now: () => number;

  constructor(create: () => P, now: () => number = Date.now) {
    this.create = create;
    this.now = now;
  }

  /**
   * The live Peer for a verified session, created on first use. A Peer dsh has
   * disposed is replaced, so one closed Peer never locks the session out.
   * @param key - identifies one issued session cookie.
   * @param exp - when that session expires; its Peer is disposed after it.
   */
  get(key: string, exp: number): P {
    this.prune();
    const known = this.peers.get(key);
    if (known !== undefined && !known.peer.signal.aborted) return known.peer;
    const peer = this.create();
    this.peers.set(key, { peer, exp });
    return peer;
  }

  /** Sign-out: dispose this session's Peer, which ends its live connections. */
  end(key: string): void {
    const known = this.peers.get(key);
    if (known === undefined) return;
    this.peers.delete(key);
    void known.peer.dispose().catch(() => {});
  }

  /** Number of sessions with a Peer (for tests). */
  get size(): number {
    return this.peers.size;
  }

  /** Dispose expired Peers and forget any Peers dsh already disposed. */
  prune(): void {
    const now = this.now();
    for (const [key, { peer, exp }] of this.peers) {
      if (peer.signal.aborted) this.peers.delete(key);
      else if (exp <= now) this.end(key);
    }
  }
}
