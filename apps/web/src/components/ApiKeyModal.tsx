import React, { useState } from 'react';
import { KeyRound, ShieldCheck, X } from 'lucide-react';

interface ApiKeyModalProps {
  currentKey: string;
  onSave: (key: string) => void;
  onClose?: () => void;
  error?: string | null;
}

export const ApiKeyModal: React.FC<ApiKeyModalProps> = ({
  currentKey,
  onSave,
  onClose,
  error,
}) => {
  const [value, setValue] = useState(currentKey);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (value.trim()) {
      onSave(value.trim());
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
      <div className="w-full max-w-md rounded-xl border border-slate-700 bg-obsidian-900 p-6 shadow-2xl">
        <div className="mb-4 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-400">
              <KeyRound className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-white">Connect Tenant X-API-Key</h2>
              <p className="text-xs text-slate-400">All requests authenticate against /api/v1</p>
            </div>
          </div>
          {onClose && (
            <button
              onClick={onClose}
              className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
              aria-label="Close"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
              Tenant API Key
            </label>
            <input
              type="password"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder="aosint_live_..."
              className="w-full rounded-lg border border-slate-700 bg-obsidian-950 px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder-slate-600 focus:border-cyan-500 focus:outline-none focus:ring-1 focus:ring-cyan-500"
              autoFocus
            />
            <p className="mt-1.5 text-xs text-slate-500">
              For local <code className="text-slate-300">wrangler dev</code>, use{' '}
              <code className="text-cyan-400">AOSINT_BOOTSTRAP_API_KEY</code> from{' '}
              <code className="text-slate-300">.dev.vars</code>.
            </p>
          </div>

          {error && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={!value.trim()}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <ShieldCheck className="h-4 w-4" />
            Authenticate Session
          </button>
        </form>
      </div>
    </div>
  );
};
