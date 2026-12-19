import React, { useState } from 'react';
import { createClient } from '@supabase/supabase-js';

const supabaseUrl = import.meta.env.VITE_SUPABASE_URL as string | undefined;
const supabaseAnonKey = import.meta.env.VITE_SUPABASE_ANON_KEY as string | undefined;
const supabase =
  supabaseUrl && supabaseAnonKey ? createClient(supabaseUrl, supabaseAnonKey) : null;

export function ForgotPasswordTrigger() {
  const [open, setOpen] = useState(false);
  const [email, setEmail] = useState('');
  const [sending, setSending] = useState(false);
  const [status, setStatus] = useState<{ type: 'error' | 'ok'; msg: string } | null>(null);

  const handleSendReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatus(null);

    if (!supabase) {
      setStatus({ type: 'error', msg: 'Supabase environment variables are not configured.' });
      return;
    }

    const trimmed = email.trim();
    if (!trimmed) {
      setStatus({ type: 'error', msg: 'Enter your email address.' });
      return;
    }

    setSending(true);
    const { error } = await supabase.auth.resetPasswordForEmail(trimmed, {
      redirectTo: `${window.location.origin}/?mode=reset-password`,
    });
    setSending(false);

    if (error) {
      setStatus({ type: 'error', msg: error.message });
    } else {
      setStatus({
        type: 'ok',
        msg: 'Reset link sent! Check your email inbox (and spam folder) to set a new password.',
      });
    }
  };

  return (
    <>
      <button
        type="button"
        onClick={() => {
          setStatus(null);
          setOpen(true);
        }}
        className="text-xs font-medium text-cyan-400 hover:text-cyan-300 underline underline-offset-2"
      >
        Forgot password?
      </button>

      {open && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm">
          <div className="w-full max-w-sm rounded-xl border border-slate-700 bg-slate-900 p-5 shadow-2xl space-y-4">
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-wider text-cyan-400">
                EDS 360 / AOSINT Auth
              </p>
              <h2 className="text-base font-bold text-slate-100">Reset Your Password</h2>
              <p className="text-xs text-slate-400 mt-1">
                Enter your account email and we will send you a secure reset link automatically.
              </p>
            </div>

            <form onSubmit={handleSendReset} className="space-y-3">
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@company.com"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                required
              />

              {status && (
                <p
                  className={`text-xs ${
                    status.type === 'error' ? 'text-rose-400' : 'text-emerald-400'
                  }`}
                >
                  {status.msg}
                </p>
              )}

              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setOpen(false)}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                >
                  Close
                </button>
                <button
                  type="submit"
                  disabled={sending}
                  className="rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
                >
                  {sending ? 'Sending...' : 'Send Reset Link'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </>
  );
}
