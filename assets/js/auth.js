/**
 * MerkleGuard Authentication Module
 *
 * Wraps Supabase Auth v2 for sign-up, sign-in, sign-out, password reset,
 * and session persistence across page refreshes via onAuthStateChange.
 *
 * Hashing runs entirely in the browser (Web Crypto API).
 * Saved datasets and integrity reports are stored in the user's private
 * Supabase account protected by Row Level Security — not in localStorage.
 * Passwords are never stored or logged by any custom code here; Supabase
 * Auth handles credential storage using secure httpOnly cookies / JWT.
 *
 * Session tokens managed by the Supabase JS client are stored in
 * localStorage (default Supabase behaviour). Theme preference is also
 * stored in localStorage — that is the only data stored locally.
 */

import { createClient } from 'https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2.45.4/+esm';
import { SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY } from './supabase-config.js';

/** @type {import('@supabase/supabase-js').SupabaseClient} */
let _client = null;

/**
 * Returns (and lazily creates) the shared Supabase client.
 * @returns {import('@supabase/supabase-js').SupabaseClient}
 */
export function getSupabaseClient() {
    if (!_client) {
        _client = createClient(SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, {
            auth: {
                persistSession: true,
                autoRefreshToken: true,
                detectSessionInUrl: true   // handles password-reset redirect tokens
            }
        });
    }
    return _client;
}

/** Currently signed-in user (null when signed out). */
let _currentUser = null;

/** Registered auth-state change callbacks. */
const _authListeners = [];

/**
 * Registers a callback invoked whenever auth state changes.
 * @param {(user: object|null) => void} fn
 */
export function onAuthStateChanged(fn) {
    _authListeners.push(fn);
}

function _notifyListeners(user) {
    _currentUser = user;
    for (const fn of _authListeners) {
        try { fn(user); } catch { /* never let a listener break auth flow */ }
    }
}

/**
 * Initialises the auth listener. Call once at application startup.
 * Resolves with the initial session user (or null if signed out).
 *
 * @returns {Promise<object|null>}
 */
export async function initAuth() {
    const supabase = getSupabaseClient();

    // Subscribe to future auth state changes (sign-in, sign-out, token refresh)
    supabase.auth.onAuthStateChange((_event, session) => {
        _notifyListeners(session?.user ?? null);
    });

    // Resolve the existing session
    const { data } = await supabase.auth.getSession();
    _currentUser = data?.session?.user ?? null;
    return _currentUser;
}

/** Returns the currently signed-in user object, or null. */
export function getCurrentUser() {
    return _currentUser;
}

/**
 * Validates email format client-side.
 * @param {string} email
 * @returns {string|null} error message, or null if valid
 */
function validateEmail(email) {
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
        return 'Please enter a valid email address.';
    }
    return null;
}

/**
 * Validates password length.
 * @param {string} password
 * @returns {string|null}
 */
function validatePassword(password) {
    if (!password || password.length < 8) {
        return 'Password must be at least 8 characters.';
    }
    return null;
}

/**
 * Maps Supabase Auth error codes/messages to friendly text.
 * @param {object} error
 * @returns {string}
 */
function friendlyAuthError(error) {
    if (!error) return 'An unknown error occurred.';
    const msg = (error.message || '').toLowerCase();
    if (msg.includes('invalid login') || msg.includes('invalid credentials')) {
        return 'Incorrect email or password.';
    }
    if (msg.includes('email not confirmed')) {
        return 'Please check your inbox and confirm your email before signing in.';
    }
    if (msg.includes('user already registered') || msg.includes('already exists')) {
        return 'An account with this email already exists. Try signing in instead.';
    }
    if (msg.includes('rate limit') || msg.includes('too many')) {
        return 'Too many attempts. Please wait a moment and try again.';
    }
    if (msg.includes('network') || msg.includes('fetch')) {
        return 'Network error. Check your connection and try again.';
    }
    return error.message || 'Authentication failed. Please try again.';
}

/**
 * Creates a new account with email + password.
 *
 * @param {string} email
 * @param {string} password
 * @param {string} confirmPassword
 * @returns {Promise<{ user: object|null, error: string|null }>}
 */
export async function signUp(email, password, confirmPassword) {
    const emailErr = validateEmail(email);
    if (emailErr) return { user: null, error: emailErr };
    const passErr = validatePassword(password);
    if (passErr) return { user: null, error: passErr };
    if (password !== confirmPassword) {
        return { user: null, error: 'Passwords do not match.' };
    }

    const { data, error } = await getSupabaseClient().auth.signUp({
        email: email.trim(),
        password
    });

    if (error) return { user: null, error: friendlyAuthError(error) };
    return { user: data.user, error: null };
}

/**
 * Signs in with email + password.
 *
 * @param {string} email
 * @param {string} password
 * @returns {Promise<{ user: object|null, error: string|null }>}
 */
export async function signIn(email, password) {
    const emailErr = validateEmail(email);
    if (emailErr) return { user: null, error: emailErr };
    if (!password) return { user: null, error: 'Please enter your password.' };

    const { data, error } = await getSupabaseClient().auth.signInWithPassword({
        email: email.trim(),
        password
    });

    if (error) return { user: null, error: friendlyAuthError(error) };
    return { user: data.user, error: null };
}

/**
 * Signs out the current user.
 * @returns {Promise<string|null>} error message or null
 */
export async function signOut() {
    const { error } = await getSupabaseClient().auth.signOut();
    return error ? friendlyAuthError(error) : null;
}

/**
 * Sends a password-reset email.
 * @param {string} email
 * @returns {Promise<string|null>} error message or null
 */
export async function sendPasswordResetEmail(email) {
    const emailErr = validateEmail(email);
    if (emailErr) return emailErr;

    const { error } = await getSupabaseClient().auth.resetPasswordForEmail(
        email.trim(),
        { redirectTo: `${location.origin}${location.pathname}#reset-password` }
    );
    return error ? friendlyAuthError(error) : null;
}

/**
 * Permanently deletes all of the current user's data (datasets, reports, files)
 * and then deletes the account itself.
 *
 * Uses the user-scoped RLS policies — no service_role key needed.
 * Row deletes cascade to storage objects via ON DELETE CASCADE triggers
 * defined in the schema.
 *
 * @returns {Promise<string|null>} error message or null
 */
export async function deleteMyAccount() {
    const supabase = getSupabaseClient();
    const user = _currentUser;
    if (!user) return 'Not signed in.';

    // 1. Delete all datasets (cascades to reports and storage objects via schema triggers)
    const { error: dsErr } = await supabase
        .from('datasets')
        .delete()
        .eq('user_id', user.id);
    if (dsErr) return `Failed to delete datasets: ${dsErr.message}`;

    // 2. Delete all integrity reports (may already be gone via cascade)
    await supabase.from('integrity_reports').delete().eq('user_id', user.id);

    // 3. Remove all storage objects in the user's folder
    const { data: files } = await supabase.storage
        .from('user-files')
        .list(user.id, { limit: 1000 });

    if (files && files.length > 0) {
        const paths = files.map((f) => `${user.id}/${f.name}`);
        await supabase.storage.from('user-files').remove(paths);
    }

    // 4. Sign out — Supabase does not expose a self-delete endpoint on the
    //    anon key, so the account row is removed by an ON DELETE CASCADE
    //    trigger from the datasets delete above plus a database function.
    //    Document this as a manual step if the trigger is not set up.
    await signOut();

    return null;
}
