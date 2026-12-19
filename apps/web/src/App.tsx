import { SignOutButton } from './components/SignOutButton';
import { ForgotPasswordTrigger } from './components/ForgotPasswordTrigger';
import { PasswordResetModal } from './components/PasswordResetModal';
import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Crosshair,
  FileText,
  Globe,
  KeyRound,
  Lock,
  Radio,
  Shield,
  Webhook,
} from 'lucide-react';
import type { TenantRecord } from '@aosint/core';
import { AosintApiClient } from './lib/apiClient';
import { ApiKeyModal } from './components/ApiKeyModal';
import { InvestigationSuite } from './components/InvestigationSuite';
import { GodsEyeGlobePanel } from './components/GodsEyeGlobePanel';
import { CollectorSuitePanel } from './components/CollectorSuitePanel';
import { KnowledgeBasePanel } from './components/KnowledgeBasePanel';
import { ExecutiveBriefPanel } from './components/ExecutiveBriefPanel';
import { PublicPortal, type TierId } from './components/PublicPortal';
import { SupabaseAuthModal } from './components/SupabaseAuthModal';
import { IntelligenceFeed } from './pages/IntelligenceFeed';
import { ApiWebhooks } from './pages/ApiWebhooks';
import { ThreatBriefs } from './pages/ThreatBriefs';
import { AdminSdlcMonitor } from './pages/AdminSdlcMonitor';
import { FeedsAndConnectorsPanel } from './components/FeedsAndConnectorsPanel';

type ActiveTab = 'feed' | 'globe' | 'dfir' | 'feeds' | 'api' | 'briefs' | 'kb' | 'tools' | 'sdlc';

const STORAGE_KEY = 'aosint_session_api_key';

function isFirstPartyTenant(tenant?: TenantRecord | null): boolean {
  if (!tenant) return false;
  const email = String((tenant as { contact_email?: string | null }).contact_email || '').toLowerCase();
  const name = String(tenant.name || '').toLowerCase();
  return (
    email.endsWith('@eds-360.com') ||
    email.endsWith('@emergingdefensesolutions.com') ||
    name.includes('eds-360.com') ||
    name.includes('emergingdefensesolutions.com') ||
    name.includes('emerging defense')
  );
}

function parseTierId(tenant?: TenantRecord | null): TierId {
  if (isFirstPartyTenant(tenant)) {
    return 'enterprise';
  }
  const normalized = (tenant?.plan || '').trim().toLowerCase();
  if (normalized === 'enterprise' || normalized === 'defense' || normalized === 'defense-enterprise') {
    return 'enterprise';
  }
  if (normalized === 'pro' || normalized === 'soc' || normalized === 'soc-threat-team' || normalized === 'team') {
    return 'pro';
  }
  return 'starter';
}

function planRank(tier: TierId): number {
  if (tier === 'enterprise') return 3;
  if (tier === 'pro') return 2;
  return 1;
}

export const App: React.FC = () => {
  const [apiKey, setApiKey] = useState<string>(() => sessionStorage.getItem(STORAGE_KEY) || '');
  const [showKeyModal, setShowKeyModal] = useState<boolean>(false);
  const [authModalMode, setAuthModalMode] = useState<'signup' | 'login' | null>(null);
  const [showPublicPortal, setShowPublicPortal] = useState<boolean>(() => !sessionStorage.getItem(STORAGE_KEY));
  const [authError, setAuthError] = useState<string | null>(null);
  const [tenant, setTenant] = useState<TenantRecord | null>(null);

  const [activeTab, setActiveTab] = useState<ActiveTab>('feed');
  const [selectedObservableIds, setSelectedObservableIds] = useState<string[]>([]);

  const client = useMemo(() => new AosintApiClient(apiKey), [apiKey]);

  const currentTier = useMemo<TierId>(() => parseTierId(tenant), [tenant]);
  const canUseWebhooksAndSiem = planRank(currentTier) >= planRank('pro');
  const canUseThreatBriefs = planRank(currentTier) >= planRank('pro');

  const paymentLinks = useMemo(
    () => ({
      starter:
        (import.meta.env.VITE_STRIPE_STARTER_LINK as string | undefined) ||
        'https://buy.stripe.com/7sY5kxeW24Owg3H54t5os0f',
      pro:
        (import.meta.env.VITE_STRIPE_PRO_LINK as string | undefined) ||
        'https://buy.stripe.com/3cIfZbg06fta9FjaoN5os0g',
      proYearly:
        (import.meta.env.VITE_STRIPE_PRO_YEARLY_LINK as string | undefined) ||
        'https://buy.stripe.com/28E7sFcNU1Ck04J40p5os0j',
      enterprise:
        (import.meta.env.VITE_STRIPE_ENTERPRISE_LINK as string | undefined) ||
        'https://buy.stripe.com/3cIcMZ7tA6WE3gVaoN5os0h',
      enterpriseYearly:
        (import.meta.env.VITE_STRIPE_ENTERPRISE_YEARLY_LINK as string | undefined) ||
        'https://buy.stripe.com/5kQbIV8xE6WE2cR2Wl5os0i',
    }),
    []
  );

  useEffect(() => {
    if (!apiKey) return;
    let cancelled = false;
    client
      .getTenantProfile()
      .then((res) => {
        if (cancelled) return;
        setTenant(res.tenant);
        setAuthError(null);
        setShowKeyModal(false);
        setAuthModalMode(null);
        setShowPublicPortal(false);
      })
      .catch((err) => {
        if (cancelled) return;
        setTenant(null);
        setAuthError(err instanceof Error ? err.message : 'Invalid X-API-Key.');
        setShowKeyModal(true);
      });
    return () => {
      cancelled = true;
    };
  }, [apiKey, client]);

  useEffect(() => {
    if (activeTab === 'api' && !canUseWebhooksAndSiem) {
      setActiveTab('feed');
    } else if (activeTab === 'briefs' && !canUseThreatBriefs) {
      setActiveTab('feed');
    }
  }, [activeTab, canUseWebhooksAndSiem, canUseThreatBriefs]);

  const handleSaveApiKey = (newKey: string) => {
    sessionStorage.setItem(STORAGE_KEY, newKey);
    setApiKey(newKey);
    setAuthModalMode(null);
    setShowPublicPortal(false);
  };

  const handleEnterWorkspace = (mode?: 'signup' | 'login' | 'demo') => {
    if (mode === 'signup' || mode === 'login') {
      setAuthModalMode(mode);
      return;
    }
    setShowPublicPortal(false);
    if (!apiKey || !tenant) {
      setShowKeyModal(true);
    }
  };

  const toggleSelectObservable = (id: string) => {
    if (!canUseThreatBriefs) return;
    setSelectedObservableIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  if (showPublicPortal && !tenant) {
    return (
      <div>
      <PasswordResetModal />
      <div className="fixed bottom-3 right-3 z-40 rounded-lg border border-slate-800 bg-slate-950/90 px-2.5 py-1.5 shadow-lg"><ForgotPasswordTrigger /></div>
        <PublicPortal
          paymentLinks={paymentLinks}
          tenantReferenceId={(tenant as { id?: string } | null)?.id}
          currentPlan={currentTier}
          onEnterWorkspace={(mode) => handleEnterWorkspace(mode)}
        />
        {authModalMode && (
          <SupabaseAuthModal
            mode={authModalMode}
            onModeChange={(m) => setAuthModalMode(m)}
            onProvisioned={handleSaveApiKey}
            onClose={() => setAuthModalMode(null)}
          />
        )}
        {showKeyModal && (
          <ApiKeyModal
            currentKey={apiKey}
            onSave={handleSaveApiKey}
            onClose={() => setShowKeyModal(false)}
            error={authError}
          />
        )}
      </div>
    );
  }

  return (
    <div className="flex min-h-screen bg-obsidian-950 text-slate-100">
      <PasswordResetModal />
      <div className="fixed bottom-3 right-3 z-40 rounded-lg border border-slate-800 bg-slate-950/90 px-2.5 py-1.5 shadow-lg"><ForgotPasswordTrigger /></div>
      <aside className="no-print hidden w-64 shrink-0 flex-col border-r border-slate-800 bg-obsidian-900 md:flex">
        <div className="flex items-center gap-3 border-b border-slate-800 px-5 py-4">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-400">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-wide text-white">AOSINT</div>
            <div className="text-[11px] text-slate-400">Emerging Defense Solutions</div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-3">
          <button
            onClick={() => setActiveTab('feed')}
            className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2.5 text-xs font-medium transition ${
              activeTab === 'feed'
                ? 'bg-cyan-500/15 text-cyan-300'
                : 'text-slate-400 hover:bg-obsidian-800 hover:text-white'
            }`}
          >
            <Radio className="h-4 w-4" />
            Live Intelligence Feed
          </button>            <button
              type="button"
              onClick={() => setActiveTab('globe')}
              className={`w-full flex items-center gap-2.5 rounded-lg px-3 py-2 text-left text-xs font-medium transition ${
                activeTab === 'globe'
                  ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                  : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
              }`}
            >
              <span>🌐</span>
              <span>God's Eye Globe</span>
            </button>


          <button
            onClick={() => setActiveTab('dfir')}
            className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2.5 text-xs font-medium transition ${
              activeTab === 'dfir'
                ? 'bg-cyan-500/15 text-cyan-300'
                : 'text-slate-400 hover:bg-obsidian-800 hover:text-white'
            }`}
          >
            <Crosshair className="h-4 w-4" />
            DFIR, APTs & GPOs
          </button>

          <button
            onClick={() => {
              if (canUseWebhooksAndSiem) {
                setActiveTab('api');
              } else {
                setShowPublicPortal(true);
              }
            }}
            className={`flex w-full items-center justify-between rounded-lg px-3 py-2.5 text-xs font-medium transition ${
              !canUseWebhooksAndSiem
                ? 'text-slate-500 hover:bg-obsidian-800/60'
                : activeTab === 'api'
                  ? 'bg-cyan-500/15 text-cyan-300'
                  : 'text-slate-400 hover:bg-obsidian-800 hover:text-white'
            }`}
          >
            <span className="flex items-center gap-2.5">
              <Webhook className="h-4 w-4" />
              API & Webhooks
            </span>
            {!canUseWebhooksAndSiem && <Lock className="h-3.5 w-3.5 text-amber-400" />}
          </button>

          <button
            onClick={() => {
              if (canUseThreatBriefs) {
                setActiveTab('briefs');
              } else {
                setShowPublicPortal(true);
              }
            }}
            className={`flex w-full items-center justify-between rounded-lg px-3 py-2.5 text-xs font-medium transition ${
              !canUseThreatBriefs
                ? 'text-slate-500 hover:bg-obsidian-800/60'
                : activeTab === 'briefs'
                  ? 'bg-cyan-500/15 text-cyan-300'
                  : 'text-slate-400 hover:bg-obsidian-800 hover:text-white'
            }`}
          >
            <span className="flex items-center gap-2.5">
              <FileText className="h-4 w-4" />
              Threat Briefs
            </span>
            {!canUseThreatBriefs ? (
              <Lock className="h-3.5 w-3.5 text-amber-400" />
            ) : (
              selectedObservableIds.length > 0 && (
                <span className="rounded-full bg-cyan-500 px-1.5 py-0.5 text-[10px] font-bold text-slate-950">
                  {selectedObservableIds.length}
                </span>
              )
            )}
          </button>

          <button
            onClick={() => setActiveTab('sdlc')}
            className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2.5 text-xs font-medium transition ${
              activeTab === 'sdlc'
                ? 'bg-cyan-500/15 text-cyan-300'
                : 'text-slate-400 hover:bg-obsidian-800 hover:text-white'
            }`}
          >
            <Activity className="h-4 w-4" />
            Admin & SDLC
          </button>
            <button
              type="button"
              onClick={() => setActiveTab('feeds')}
              className={`rounded-md px-2.5 py-1 text-xs ${
                activeTab === 'feeds' ? 'bg-cyan-500 text-slate-950 font-semibold' : 'text-slate-400'
              }`}
            >
              Feeds &amp; APIs
            </button>
        </nav>

        <div className="border-t border-slate-800 p-4 space-y-2.5">
          {tenant && (
            <div className="rounded-lg border border-slate-800 bg-obsidian-950 px-3 py-2">
              <div className="text-[10px] uppercase text-slate-500">Active Tenant</div>
              <div className="truncate text-xs font-semibold text-white">{tenant.name}</div>
              <div className="text-[10px] text-emerald-400">
                {currentTier.toUpperCase()} TIER · Cloudflare Edge
              </div>
            </div>
          )}

          <button
            onClick={() => setShowPublicPortal(true)}
            className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-slate-700 bg-obsidian-800 px-3 py-2 text-xs text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300"
          >
            <Globe className="h-3.5 w-3.5" />
            Plans & Public Portal
          </button>

          <button
            onClick={() => setShowKeyModal(true)}
            className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-slate-700 bg-obsidian-800 px-3 py-2 text-xs text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300"
          >
            <KeyRound className="h-3.5 w-3.5" />
            {apiKey ? 'Switch X-API-Key' : 'Connect X-API-Key'}
          </button>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="no-print flex items-center justify-between border-b border-slate-800 bg-obsidian-900 px-4 py-3 md:hidden">
          <div className="flex items-center gap-2">
            <Shield className="h-5 w-5 text-cyan-400" />
            <span className="text-sm font-bold text-white">AOSINT</span>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              onClick={() => setActiveTab('feed')}
              className={`rounded-md px-2.5 py-1 text-xs ${
                activeTab === 'feed' ? 'bg-cyan-500 text-slate-950 font-semibold' : 'text-slate-400'
              }`}
            >
              Feed
            </button>            <button
              type="button"
              onClick={() => setActiveTab('globe')}
              className={`w-full flex items-center gap-2.5 rounded-lg px-3 py-2 text-left text-xs font-medium transition ${
                activeTab === 'globe'
                  ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                  : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
              }`}
            >
              <span>🌐</span>
              <span>God's Eye Globe</span>
            </button>

            <button
              onClick={() => setActiveTab('dfir')}
              className={`rounded-md px-2.5 py-1 text-xs ${
                activeTab === 'dfir' ? 'bg-cyan-500 text-slate-950 font-semibold' : 'text-slate-400'
              }`}
            >
              DFIR
            </button>
            {canUseWebhooksAndSiem && (
              <button
                onClick={() => setActiveTab('api')}
                className={`rounded-md px-2.5 py-1 text-xs ${
                  activeTab === 'api' ? 'bg-cyan-500 text-slate-950 font-semibold' : 'text-slate-400'
                }`}
              >
                API
              </button>
            )}
            {canUseThreatBriefs && (
              <button
                onClick={() => setActiveTab('briefs')}
                className={`rounded-md px-2.5 py-1 text-xs ${
                  activeTab === 'briefs' ? 'bg-cyan-500 text-slate-950 font-semibold' : 'text-slate-400'
                }`}
              >
                Briefs
              </button>
            )}
            <button
              onClick={() => setActiveTab('sdlc')}
              className={`rounded-md px-2.5 py-1 text-xs ${
                activeTab === 'sdlc' ? 'bg-cyan-500 text-slate-950 font-semibold' : 'text-slate-400'
              }`}
            >
              SDLC
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('feeds')}
              className={`rounded-md px-2.5 py-1 text-xs ${
                activeTab === 'feeds' ? 'bg-cyan-500 text-slate-950 font-semibold' : 'text-slate-400'
              }`}
            >
              Feeds &amp; APIs
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 p-5 md:p-7">
          {!apiKey || !tenant ? (
            <div className="flex min-h-[60vh] flex-col items-center justify-center text-center">
              <Shield className="mb-3 h-12 w-12 text-cyan-500/40" />
              <h2 className="text-lg font-semibold text-white">Authenticate with Tenant X-API-Key</h2>
              <p className="mt-1 max-w-md text-xs text-slate-400">
                AOSINT operates in dual-mode: every analyst view consumes versioned /api/v1 endpoints secured by your tenant API key.
              </p>
              <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
                <button
                  onClick={() => setAuthModalMode('login')}
                  className="rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
                >
                  Sign In / Sign Up
                </button>
                <button
                  onClick={() => setShowKeyModal(true)}
                  className="rounded-lg border border-slate-700 bg-obsidian-800 px-4 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/50"
                >
                  Paste X-API-Key
                </button>
                <button
                  onClick={() => setShowPublicPortal(true)}
                  className="rounded-lg border border-slate-700 bg-obsidian-800 px-4 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/50"
                >
                  View Public Portal
                </button>
              </div>
            </div>
          ) : (
            <>
              {activeTab === 'feed' && (
                <IntelligenceFeed
                  client={client}
                  selectedIds={selectedObservableIds}
                  onToggleSelect={toggleSelectObservable}
                  onSelectMany={setSelectedObservableIds}
                  onClearSelection={() => setSelectedObservableIds([])}
                  onGenerateBriefFromSelection={() => {
                    if (canUseThreatBriefs) {
                      setActiveTab('briefs');
                    } else {
                      setShowPublicPortal(true);
                    }
                  }}
                />
              )}
              {activeTab === 'globe' && <GodsEyeGlobePanel />}
          {activeTab === 'dfir' && (
                <InvestigationSuite
                  client={client}
                  currentTier={currentTier}
                  tenantName={tenant.name}
                  onRequestUpgrade={() => setShowPublicPortal(true)}
                />
              )}
              {activeTab === 'api' && canUseWebhooksAndSiem && <ApiWebhooks client={client} />}
              {activeTab === 'kb' && <KnowledgeBasePanel />}
          {activeTab === 'tools' && <CollectorSuitePanel />}
          {activeTab === 'briefs' && <ExecutiveBriefPanel />}
          {false && canUseThreatBriefs && (
                <ThreatBriefs
                  client={client}
                  selectedObservableIds={selectedObservableIds}
                  onToggleSelectObservable={toggleSelectObservable}
                />
              )}
              {activeTab === 'sdlc' && (
                <AdminSdlcMonitor
                  client={client}
                  tenant={tenant}
                  effectiveTier={currentTier}
                />
              )}
              {activeTab === 'feeds' && <FeedsAndConnectorsPanel client={client} />}
            </>
          )}
        </main>
      </div>

      {authModalMode && (
        <SupabaseAuthModal
          mode={authModalMode}
          onModeChange={(m) => setAuthModalMode(m)}
          onProvisioned={handleSaveApiKey}
          onClose={() => setAuthModalMode(null)}
        />
      )}

      {showKeyModal && (
        <ApiKeyModal
          currentKey={apiKey}
          onSave={handleSaveApiKey}
          onClose={tenant ? () => setShowKeyModal(false) : undefined}
          error={authError}
        />
      )}
    </div>
  );
};











