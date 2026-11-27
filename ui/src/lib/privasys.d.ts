// Types for the vendored Privasys auth client (window.Privasys), covering
// the surface the register uses.

/** The person's session with this register's client, the same in every tab. */
export interface Session {
    /** Access token for the configured audience (or the client's default). */
    token: string;
    method: 'wallet' | 'passkey' | 'social';
    /** When `token` expires, epoch ms. */
    expiresAt: number;
}

/** A response from the enclave, whichever way it travelled. */
export interface AppResponse {
    status: number;
    headers: Record<string, string>;
    body: Uint8Array;
    transport: 'sealed' | 'direct';
}

/** Liveness of a channel to the enclave. `ok`: requests flow.
 *  `reconnecting`: the SDK is re-establishing it silently. `signed-out`: it
 *  cannot continue; calling `app()` again (after `connect()` when the session
 *  ended) re-establishes the same channel object. */
export type ChannelState = 'ok' | 'reconnecting' | 'signed-out';

/** How the page reaches the register: sealed for a wallet session, direct
 *  (HTTPS with an audience token) otherwise. */
export interface AppChannel {
    readonly transport: 'sealed' | 'direct';
    request(method: string, path: string, body?: unknown, init?: RequestInit): Promise<AppResponse>;
    readonly state: ChannelState;
    onState(cb: (state: ChannelState) => void): () => void;
}

export interface AuthFrameConfig {
    /** The register's client at the identity provider. */
    clientId: string;
    appName: string;
    authOrigin?: string;
    brokerUrl?: string;
    /** Enclave hosts the wallet approves within the sign-in itself. */
    apps?: readonly string[];
    scope?: readonly string[];
    /** The audience of the session's token (`app:<id>` on a direct name). */
    audience?: string;
    container?: HTMLElement;
    presentation?: 'modal' | 'inline' | 'page';
    methods?: readonly ('wallet' | 'passkey' | 'social')[];
    /** Narrows the social providers shown, in this order; one provider renders a single button. */
    providers?: readonly ('github' | 'google' | 'microsoft' | 'linkedin')[];
    pitch?: { title?: string; description?: string; bullets?: string[]; logoUrl?: string };
    app?: { logoUrl?: string; displayName?: string };
}

export interface AuthFrame {
    /** Restores the session silently, or runs the gate. */
    connect(options?: { container?: HTMLElement }): Promise<Session>;
    /** The current session, null when signed out or not yet known. */
    readonly session: Session | null;
    /** Sign-in, renewal, sign-out and expiry, from any tab. */
    onSessionChange(cb: (session: Session | null) => void): () => void;
    /** The session's token, or one minted for `audience`. */
    token(audience?: string): Promise<string>;
    /** The channel to the enclave at `host`: sealed for a wallet session
     *  (resumed from the session's approval, or after one tap in the wallet,
     *  while `onApproval` is called), direct with a token for `audience`
     *  otherwise, or whatever the sign-in with `transport: 'direct'`. The
     *  same host gives the same channel. */
    app(host: string, opts?: { audience?: string; onApproval?: (reason: string | null) => void; transport?: 'direct' }): Promise<AppChannel>;
    /** Links a Privasys ID to a person signed in another way: opens the
     *  wallet in a modal and resolves with an ID token for the server to
     *  verify against this nonce. The current session stands. */
    linkIdentity(nonce: string): Promise<string>;
    /** Ends this client's session on this site, in every tab. */
    signOut(): Promise<void>;
    cancel(): void;
    destroy(): void;
}

declare global {
    interface Window {
        Privasys?: { AuthFrame: new (config: AuthFrameConfig) => AuthFrame };
    }
}
