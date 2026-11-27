// The signed-in session: the sign-in gate, the channel to the enclave, and
// who the caller is to this register.
//
// One AuthFrame for the life of the page. `connect()` restores the session
// silently or runs the sign-in; `app()` opens the channel to the register
// (sealed for a wallet session, direct otherwise), which recovers itself when
// the enclave forgets it. This provider only follows the channel's liveness:
// it asks the holder again, over the console, when the channel cannot
// continue, and never tears the console down on a transport blip.

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { authConfig, direct, sealed, signInProviders, appAudience } from './config';
import type { AuthFrame, ChannelState } from './privasys';
import { ApiError, channelTransport, devTransport, type Transport } from './transport';
import type { Me } from './types';

interface SessionValue {
    transport: Transport;
    me: Me;
    /** The role requests are made under; empty takes the register's default. */
    role: string;
    setRole: (role: string) => void;
    /** Liveness of the channel to the enclave (always ok on a development
     *  instance); 'approval-required' while the wallet is asked again. */
    sessionState: SessionState;
    refreshMe: () => Promise<void>;
    signOut: () => void;
}

export type SessionState = ChannelState | 'approval-required';

const SessionContext = createContext<SessionValue | null>(null);

export function useSession(): SessionValue {
    const v = useContext(SessionContext);
    if (!v) throw new Error('useSession outside SessionProvider');
    return v;
}

const TOKEN_KEY = 'register.token';
const ROLE_KEY = 'register.role';

function stored(key: string): string {
    try {
        return sessionStorage.getItem(key) ?? '';
    } catch {
        return '';
    }
}

function store(key: string, value: string): void {
    try {
        if (value) sessionStorage.setItem(key, value);
        else sessionStorage.removeItem(key);
    } catch {
        /* storage unavailable: the choice lasts for this page only */
    }
}

const PITCH = {
    title: 'A register that can prove what it holds.',
    description:
        'Every change is a signed transaction with an author and a reason. Every record comes with a proof ' +
        'you can check in your own browser, against a root the register cannot quietly rewrite.',
    bullets: [
        'Sealed browser-to-enclave transport. The network and the host see only ciphertext.',
        'The page you are about to use is part of the measured build, and anyone can check which build that is.',
        'Sign in with the Privasys Wallet. No passwords.'
    ]
};

/** On a direct adopter name the page's own TLS ends in the enclave, and
 *  people sign in with an identity they already have. */
const DIRECT_PITCH = {
    title: 'A register that can prove what it holds.',
    description:
        'Every change is a signed transaction with an author and a reason. Every record comes with a proof ' +
        'you can check in your own browser, against a root the register cannot quietly rewrite.',
    bullets: [
        'Your connection ends inside the enclave: the network and the host see only ciphertext.',
        'The page you are about to use is part of the measured build, and anyone can check which build that is.',
        'Sign in with your work account, or with a Privasys ID.'
    ]
};

/** The register runs on the platform, under one of its two sign-in modes. */
const onPlatform = sealed || direct;

type Phase = 'dev-pick' | 'connecting' | 'ready' | 'error';

function describe(e: unknown): string {
    const err = e as Error & { code?: string; detail?: string };
    if (err.code === 'cancelled') return 'Sign-in was cancelled.';
    if (err.code === 'timeout') return 'The sign-in was not completed in time. Try again.';
    if (err instanceof ApiError && err.detail) return `${err.message}: ${err.detail}`;
    return err.message || 'The connection to the register failed.';
}

export function SessionProvider({ children }: { children: ReactNode }) {
    const gateRef = useRef<HTMLDivElement>(null);
    const frameRef = useRef<AuthFrame | null>(null);
    const connecting = useRef(false);
    const recovering = useRef(false);
    const roleRef = useRef(stored(ROLE_KEY));
    const [phase, setPhase] = useState<Phase>(onPlatform || stored(TOKEN_KEY) ? 'connecting' : 'dev-pick');
    const [error, setError] = useState('');
    const [transport, setTransport] = useState<Transport | null>(null);
    const [me, setMe] = useState<Me | null>(null);
    const [role, setRoleState] = useState(roleRef.current);
    const [attempt, setAttempt] = useState(0);
    const [sessionState, setSessionState] = useState<SessionState>('ok');
    // The holder is being asked again (one tap in the wallet, or a new
    // sign-in): the gate shows over the console, which stays mounted.
    const [reapproving, setReapproving] = useState(false);

    const retry = useCallback(() => {
        setPhase('connecting');
        setAttempt((n) => n + 1);
    }, []);

    /** The one AuthFrame of this page, created on first use. */
    const frame = useCallback((): AuthFrame => {
        if (frameRef.current) return frameRef.current;
        const Frame = window.Privasys?.AuthFrame;
        if (!Frame) throw new Error('The Privasys sign-in client did not load. Reload the page.');
        const logoUrl = `${location.origin}/brand/privasys-logo.mini.svg`;
        const f = new Frame({
            authOrigin: authConfig.authOrigin,
            clientId: authConfig.clientId,
            appName: authConfig.appName,
            brokerUrl: authConfig.brokerUrl,
            // Who a person is to the register is the role someone granted them
            // here; their address and name, which the registration asks for,
            // ride on the first token after a sign-in and are recorded then.
            scope: ['openid', 'email', 'profile', 'offline_access'],
            container: gateRef.current ?? undefined,
            presentation: 'page',
            app: { displayName: 'Register', logoUrl },
            // On the platform hostname the wallet opens a sealed session to
            // the enclave. On a direct adopter name TLS already ends in the
            // enclave, so a federated sign-in suffices: the page then sends
            // an app token over its own origin and the runtime identifies
            // the caller.
            ...(direct
                ? { methods: ['social', 'wallet'] as const, audience: appAudience, ...(signInProviders.length ? { providers: signInProviders } : {}), pitch: { ...DIRECT_PITCH, logoUrl } }
                : {
                      // The wallet approves the register within the sign-in itself.
                      apps: [authConfig.appHost],
                      methods: ['wallet'] as const,
                      pitch: { ...PITCH, logoUrl }
                  })
        });
        frameRef.current = f;
        return f;
    }, []);

    const fetchMe = useCallback((t: Transport) => t.request<Me>('GET', '/api/v1/me'), []);

    // First connection: sign in (or restore silently) and learn who we are.
    useEffect(() => {
        if (phase !== 'connecting' || connecting.current) return;
        connecting.current = true;
        let cancelled = false;
        (async () => {
            try {
                let t: Transport;
                if (onPlatform) {
                    const f = frame();
                    await f.connect();
                    // A wallet session reaches the register sealed; a federated
                    // one, on a direct name, directly with a token for this app,
                    // which the runtime accepts for this app alone.
                    const channel = await f.app(authConfig.appHost, {
                        audience: appAudience,
                        // On a direct name the register takes direct calls only: a wallet
                        // sign-in there stays on HTTPS with a token for this app too.
                        ...(direct ? { transport: 'direct' as const } : {}),
                        onApproval: () => setSessionState('approval-required')
                    });
                    t = channelTransport(channel, () => roleRef.current);
                    setSessionState(channel.state);
                } else {
                    t = devTransport(stored(TOKEN_KEY), () => roleRef.current);
                }
                const who = await fetchMe(t);
                if (cancelled) return;
                setTransport(t);
                setMe(who);
                setPhase('ready');
            } catch (e) {
                if (cancelled) return;
                setError(describe(e));
                // A development token that was refused goes back to the
                // form it came from, which says why.
                setPhase(onPlatform ? 'error' : 'dev-pick');
            } finally {
                connecting.current = false;
            }
        })();
        return () => {
            cancelled = true;
        };
    }, [phase, attempt, frame, fetchMe]);

    // The channel cannot continue (the Privasys ID session ended, or the
    // enclave refused the stored approval): sign in again on the same frame
    // when the session ended, then open the channel again, which asks the
    // wallet for one tap when the app or platform changed. The channel
    // object, and so the transport, stays the same.
    const recover = useCallback(async () => {
        if (recovering.current) return;
        recovering.current = true;
        setReapproving(true);
        try {
            const f = frame();
            if (!f.session) await f.connect({ container: gateRef.current ?? undefined });
            const channel = await f.app(authConfig.appHost, {
                audience: appAudience,
                // On a direct name the register takes direct calls only: a wallet
                // sign-in there stays on HTTPS with a token for this app too.
                ...(direct ? { transport: 'direct' as const } : {}),
                onApproval: () => setSessionState('approval-required')
            });
            setSessionState(channel.state);
            if (transport) setMe(await fetchMe(transport));
        } catch (e) {
            setError(describe(e));
            setPhase('error');
        } finally {
            recovering.current = false;
            setReapproving(false);
        }
    }, [frame, transport, fetchMe]);

    // Follow the channel's liveness.
    useEffect(() => {
        const channel = transport?.channel;
        if (!channel) return;
        setSessionState(channel.state);
        return channel.onState((s) => {
            setSessionState(s);
            if (s === 'signed-out') void recover();
        });
    }, [transport, recover]);

    const refreshMe = useCallback(async () => {
        if (transport) setMe(await fetchMe(transport));
    }, [transport, fetchMe]);

    const setRole = useCallback(
        (next: string) => {
            roleRef.current = next;
            store(ROLE_KEY, next);
            setRoleState(next);
            void refreshMe();
        },
        [refreshMe]
    );

    const signOut = useCallback(() => {
        store(ROLE_KEY, '');
        if (!onPlatform) {
            store(TOKEN_KEY, '');
            location.reload();
            return;
        }
        const f = frameRef.current;
        (f ? f.signOut() : Promise.resolve()).finally(() => location.reload());
    }, []);

    const value = useMemo(
        () => (transport && me ? { transport, me, role, setRole, sessionState, refreshMe, signOut } : null),
        [transport, me, role, setRole, sessionState, refreshMe, signOut]
    );

    const gateShown = onPlatform && (phase !== 'ready' || reapproving);

    return (
        <>
            {/* The SDK renders its sign-in surface here. It stays mounted
                once signed in so nothing the SDK attached is torn down, and
                shows again, over the console, when the holder is needed. */}
            <div ref={gateRef} className={gateShown ? 'gate' : 'hidden'} />
            {sealed && phase === 'connecting' && (
                <div className="gate-hint">
                    Connecting to the register. If your phone shows a Privasys approval request, approve it there.
                </div>
            )}
            {direct && phase === 'connecting' && (
                <div className="gate-hint">Connecting to the register. Sign in with your work account, or your Privasys ID, when asked.</div>
            )}
            {phase === 'error' && (
                <div className="gate gate-card">
                    <div className="card">
                        <img src="/brand/privasys-logo.mini.svg" alt="" className="mark" />
                        <p>{error}</p>
                        <button className="primary" onClick={retry}>
                            Try again
                        </button>
                    </div>
                </div>
            )}
            {phase === 'dev-pick' && (
                <DevPicker
                    error={error}
                    onPick={(token, pickedRole) => {
                        store(TOKEN_KEY, token);
                        roleRef.current = pickedRole;
                        store(ROLE_KEY, pickedRole);
                        setRoleState(pickedRole);
                        setError('');
                        retry();
                    }}
                />
            )}
            {value && <SessionContext.Provider value={value}>{children}</SessionContext.Provider>}
        </>
    );
}

const PERSONAS = ['registrar', 'clerk', 'police', 'insurer', 'auditor', 'dpo', 'operator'];

/** The stand-in for sign-in on a development instance, which verifies
 *  nothing: it takes a token that names a subject and the identity-provider
 *  roles to pretend it carries. The register refuses to run this way on the
 *  platform. */
function DevPicker({ error, onPick }: { error: string; onPick: (token: string, role: string) => void }) {
    const [token, setToken] = useState(stored(TOKEN_KEY));
    const [role, setRole] = useState(stored(ROLE_KEY));
    return (
        <div className="gate gate-card">
            <form
                className="card"
                onSubmit={(e) => {
                    e.preventDefault();
                    if (token.trim()) onPick(token.trim(), role.trim());
                }}
            >
                <img src="/brand/privasys-logo.mini.svg" alt="" className="mark" />
                <h1>Register</h1>
                <p className="label">Development instance</p>
                <p className="note">
                    This register is not on the platform, so nobody signs in: it takes a stand-in token and believes
                    it. Pick a persona, or paste a token.
                </p>
                <div className="personas">
                    {PERSONAS.map((p) => (
                        <button type="button" key={p} onClick={() => onPick(`dev:${p}-1:${p[0].toUpperCase()}${p.slice(1)}:register:${p}`, '')}>
                            {p}
                        </button>
                    ))}
                </div>
                <input
                    id="token"
                    type="password"
                    placeholder="dev:<subject>:<name>:<roles>"
                    autoComplete="off"
                    spellCheck={false}
                    value={token}
                    onChange={(e) => setToken(e.target.value)}
                />
                <input
                    id="role"
                    type="text"
                    placeholder="Acting role (optional)"
                    autoComplete="off"
                    spellCheck={false}
                    value={role}
                    onChange={(e) => setRole(e.target.value)}
                />
                <button id="connect" className="primary">
                    Connect
                </button>
                {error && (
                    <p id="status-line" className="error">
                        {error}
                    </p>
                )}
            </form>
        </div>
    );
}
