import React, { useState } from 'react';

export interface SupabaseAuthModalProps {
  mode: 'signup' | 'login';
  onModeChange: (nextMode: 'signup' | 'login') => void;
  onProvisioned: (apiKey: string) => void;
  onClose: () => void;
}

export const SupabaseAuthModal: React.FC<SupabaseAuthModalProps> = ({
  mode,
  onModeChange,
  onProvisioned,
  onClose,
}) => {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [orgName, setOrgName] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const supabaseUrl = ((import.meta.env.VITE_SUPABASE_URL as string | undefined) || '').replace(/\/+$/, '');
  const supabaseAnonKey = (import.meta.env.VITE_SUPABASE_ANON_KEY as string | undefined) || '';

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);

    if (!supabaseUrl || !supabaseAnonKey) {
      setError('Set VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY in your web environment to enable sign-up/sign-in.');
      return;
    }

    setLoading(true);
    try {
      const endpoint =
        mode === 'signup'
          ? `${supabaseUrl}/auth/v1/signup`
          : `${supabaseUrl}/auth/v1/token?grant_type=password`;

      const authRes = await fetch(endpoint, {
        method: 'POST',
        headers: {
          apikey: supabaseAnonKey,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ email: email.trim(), password }),
      });

      const authData = (await authRes.json().catch(() => ({}))) as {
        access_token?: string;
        session?: { access_token?: string };
        error_description?: string;
        msg?: string;
      };

      if (!authRes.ok) {
        throw new Error(authData.error_description || authData.msg || 'Authentication failed.');
      }

      const accessToken = authData.access_token || authData.session?.access_token;
      if (!accessToken) {
        setNotice('Account created. Check your email if confirmation is enabled, then sign in.');
        return;
      }

      const provRes = await fetch('/api/auth/provision-tenant', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ organizationName: orgName.trim() || undefined }),
      });

      const provData = (await provRes.json().catch(() => ({}))) as {
        apiKey?: string;
        message?: string;
      };

      if (!provRes.ok || !provData.apiKey) {
        throw new Error(provData.message || 'Failed to provision tenant and X-API-Key.');
      }

      onProvisioned(provData.apiKey);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to complete authentication.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
      <div className="w-full max-w-md rounded-xl border border-slate-700 bg-obsidian-900 p-6 text-slate-100 shadow-xl">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <div>
            <h2 className="text-base font-bold text-white">
              {mode === 'signup' ? 'Create AOSINT Account & Tenant' : 'Sign In to AOSINT'}
            </h2>
            <p className="text-[11px] text-slate-400">
              Emerging Defense Solutions · Supabase Auth &amp; API Key Provisioning
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded px-2 py-1 text-xs text-slate-400 hover:bg-obsidian-800 hover:text-white"
          >
            Close
          </button>
        </div>

        <div className="mt-3 flex gap-2">
          <button
            type="button"
            onClick={() => { setError(null); onModeChange('signup'); }}
            className={`flex-1 rounded-lg py-1.5 text-xs font-semibold ${
              mode === 'signup' ? 'bg-cyan-500 text-slate-950' : 'bg-obsidian-950 text-slate-400'
            }`}
          >
            Sign Up
          </button>
          <button
            type="button"
            onClick={() => { setError(null); onModeChange('login'); }}
            className={`flex-1 rounded-lg py-1.5 text-xs font-semibold ${
              mode === 'login' ? 'bg-cyan-500 text-slate-950' : 'bg-obsidian-950 text-slate-400'
            }`}
          >
            Sign In
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-4 space-y-3">
          {mode === 'signup' && (
            <div>
              <label className="block text-xs text-slate-300 mb-1">Organization / Workspace Name</label>
              <input
                type="text"
                value={orgName}
                onChange={(e) => setOrgName(e.target.value)}
                placeholder="SOC Operations or Team Name"
                className="w-full rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white"
              />
            </div>
          )}

          <div>
            <label className="block text-xs text-slate-300 mb-1">Email</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst@company.com"
              className="w-full rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white"
            />
          </div>

          <div>
            <label className="block text-xs text-slate-300 mb-1">Password</label>
            <input
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••"
              className="w-full rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white"
            />
          </div>

          {error && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-2.5 text-xs text-rose-200">
              {error}
            </div>
          )}
          {notice && (
            <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-2.5 text-xs text-emerald-200">
              {notice}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-lg bg-cyan-500 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-60"
          >
            {loading
              ? 'Provisioning Tenant & X-API-Key...'
              : mode === 'signup'
                ? 'Sign Up & Provision X-API-Key'
                : 'Sign In & Load X-API-Key'}
          </button>
        </form>
      </div>
    </div>
  );
};

export default SupabaseAuthModal;
