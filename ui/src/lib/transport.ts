// How the browser talks to the register.
//
// On the platform the page reaches the enclave through the Privasys channel:
// sealed end to end for a wallet session (the network, the gateway and the
// host only ever carry ciphertext), or over TLS that ends in the enclave with
// a token for this app for any other session. Either way the enclave tells
// the register who is calling. The channel recovers itself when the enclave
// forgets it (idle, restart); the SessionProvider follows its liveness and
// asks the holder again when it cannot. A development instance takes a plain
// transport with a stand-in bearer token instead.

import type { AppChannel, AppResponse } from './privasys';

export class ApiError extends Error {
    constructor(
        public status: number,
        message: string,
        public detail?: string
    ) {
        super(message);
        this.name = 'ApiError';
    }
}

export interface Transport {
    readonly kind: 'sealed' | 'direct' | 'dev';
    /** The channel behind a platform transport (its liveness is what the
     *  footer shows and what recovery follows). */
    channel?: AppChannel;
    request<T>(method: string, path: string, body?: unknown): Promise<T>;
}

const REQUEST_TIMEOUT_MS = 30_000;
const decoder = new TextDecoder();

function parseBody(bytes: Uint8Array | undefined): unknown {
    const text = bytes && bytes.byteLength ? decoder.decode(bytes) : '';
    if (!text) return {};
    try {
        return JSON.parse(text);
    } catch {
        return { error: text };
    }
}

function errorOf(status: number, parsed: unknown): ApiError {
    const body = (parsed ?? {}) as { error?: string; detail?: string };
    return new ApiError(status, body.error || `HTTP ${status}`, body.detail);
}

/** The acting role rides in the query string: the register reads it from
 *  there as well as from a header, and a sealed request carries no headers
 *  of the page's own. */
function withRole(path: string, role: string): string {
    if (!role) return path;
    return `${path}${path.includes('?') ? '&' : '?'}role=${encodeURIComponent(role)}`;
}

/** The register on the platform, through the channel the auth client opened
 *  to it: sealed or direct, as the session allows. */
export function channelTransport(channel: AppChannel, role: () => string): Transport {
    return {
        get kind() {
            return channel.transport;
        },
        channel,
        async request<T>(method: string, path: string, body?: unknown): Promise<T> {
            const res = await new Promise<AppResponse>((resolve, reject) => {
                const t = setTimeout(
                    () => reject(new ApiError(0, 'The register is not responding. It may be restarting.')),
                    REQUEST_TIMEOUT_MS
                );
                channel.request(method, withRole(path, role()), body).then(
                    (r) => {
                        clearTimeout(t);
                        resolve(r);
                    },
                    (e: unknown) => {
                        clearTimeout(t);
                        reject(e instanceof Error ? e : new Error(String(e)));
                    }
                );
            });
            if (typeof res.status !== 'number') {
                throw new ApiError(0, 'The secure channel is not ready yet. Try again.');
            }
            const parsed = parseBody(res.body);
            if (res.status < 200 || res.status >= 300) throw errorOf(res.status, parsed);
            return parsed as T;
        }
    };
}

export function devTransport(token: string, role: () => string): Transport {
    return {
        kind: 'dev',
        async request<T>(method: string, path: string, body?: unknown): Promise<T> {
            const res = await fetch(withRole(path, role()), {
                method,
                headers: {
                    Authorization: `Bearer ${token}`,
                    ...(body !== undefined ? { 'Content-Type': 'application/json' } : {})
                },
                body: body !== undefined ? JSON.stringify(body) : undefined
            });
            const parsed = parseBody(new Uint8Array(await res.arrayBuffer()));
            if (!res.ok) throw errorOf(res.status, parsed);
            return parsed as T;
        }
    };
}
