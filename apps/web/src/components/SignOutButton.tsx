import React, { useState } from 'react';
import { LogOut } from 'lucide-react';
import { createClient } from '@supabase/supabase-js';

const supabaseUrl = import.meta.env.VITE_SUPABASE_URL as string | undefined;
const supabaseAnonKey = import.meta.env.VITE_SUPABASE_ANON_KEY as string | undefined;
const supabase =
  supabaseUrl && supabaseAnonKey ? createClient(supabaseUrl, supabaseAnonKey) : null;

export function SignOutButton() {
  const [signingOut, setSigningOut] = useState(false);

  const handleSignOut = async () => {
    setSigningOut(true);
    try {
      if (supabase) {
        await supabase.auth.signOut();
      }
      // Clear any cached workspace/API key entries
      localStorage.removeItem('aosint_api_key');
      localStorage.removeItem('aosint_tenant');
      localStorage.removeItem('sb-' + (supabaseUrl?.split('//')[1]?.split('.')[0] ?? '') + '-auth-token');
    } catch {
      // Proceed to reload even if remote signOut throws
    } finally {
      window.location.href = '/';
    }
  };

  return (
    <button
      type="button"
      onClick={handleSignOut}
      disabled={signingOut}
      className="mt-2 flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700/80 bg-slate-900/90 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-rose-500/60 hover:bg-rose-950/40 hover:text-rose-300 disabled:opacity-50"
    >
      <LogOut className="h-3.5 w-3.5" />
      {signingOut ? 'Signing out...' : 'Sign Out'}
    </button>
  );
}
