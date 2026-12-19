import React, { useState } from 'react';

export type PublicTab = 'overview' | 'pricing' | 'faq' | 'privacy' | 'terms';
export type BillingCadence = 'monthly' | 'yearly';
export type TierId = 'starter' | 'pro' | 'enterprise';

export interface StripePaymentLinks {
  starter?: string;
  pro?: string;
  proYearly?: string;
  enterprise?: string;
  enterpriseYearly?: string;
}

export interface PublicPortalProps {
  onEnterWorkspace: (mode: 'signup' | 'login' | 'demo', selectedPlan?: TierId) => void;
  paymentLinks?: StripePaymentLinks;
  tenantReferenceId?: string;
  currentPlan?: TierId;
  onStartCheckout?: (
    planId: TierId,
    customerEmail?: string,
    cadence?: BillingCadence
  ) => Promise<void> | void;
}

interface TierSpec {
  id: TierId;
  name: string;
  monthlyPriceLabel: string;
  yearlyPriceLabel: string;
  monthlySavingsText: string;
  yearlySavingsText: string;
  badge: string;
  description: string;
  includedFeatures: string[];
  excludedHigherTierFeatures: string[];
  cta: string;
  highlighted?: boolean;
}

const TIERS: TierSpec[] = [
  {
    id: 'starter',
    name: 'Analyst Starter',
    monthlyPriceLabel: '$0',
    yearlyPriceLabel: '$0',
    monthlySavingsText: 'No monthly fee ($0/yr)',
    yearlySavingsText: 'No annual fee ($0/yr)',
    badge: 'Tier 1 · Entry & Evaluation',
    description:
      'Designed for individual analysts and teams evaluating normalized OSINT observables, API pull queries, and basic webhook/Discord alert relays before upgrading to watchlists or SIEM automation.',
    includedFeatures: [
      'REST API read access to /api/v1/observables (capped page size)',
      'Ransomwatch & ThreatFeed normalized observables',
      'Automatic URL/onion defanging & credential secret redaction',
      'Single webhook / Discord relay compatibility',
    ],
    excludedHigherTierFeatures: [
      'Not included: Custom domain, email, sector, actor & tag watchlists (SOC & Threat Team+)',
      'Not included: SIEM/SOAR push & pull connectors & PowerShell automation (SOC & Threat Team+)',
      'Not included: Custom feed adapters & dedicated worker scaling (Defense & Enterprise)',
    ],
    cta: 'Select Analyst Starter',
  },
  {
    id: 'pro',
    name: 'SOC & Threat Team',
    monthlyPriceLabel: '$299',
    yearlyPriceLabel: '$239',
    monthlySavingsText: 'Standard monthly ($3,588.00/yr if billed monthly)',
    yearlySavingsText: 'Save $720.00/yr (20% off · $2,868.00 billed annually)',
    badge: 'Tier 2 · Most Popular for SOCs',
    description:
      'Built for active SOCs and threat teams operationalizing watchlists, two-way SIEM/SOAR push and pull workflows (Splunk HEC, Sentinel, XSOAR, webhooks), and PowerShell investigation scripts.',
    includedFeatures: [
      'Everything in Analyst Starter',
      'Full watchlist enrichment (domains, emails, sectors, actors, tags)',
      'Two-way SIEM/SOAR push & pull (Splunk HEC, Sentinel, XSOAR, custom)',
      'PowerShell scripts for SIEM queries, pivots & Nessus correlation',
      'Higher observable query limits & scheduled sync triggers',
    ],
    excludedHigherTierFeatures: [
      'Not included: Custom feed adapters & dedicated worker concurrency (Defense & Enterprise)',
      'Not included: Custom multi-environment enterprise onboarding & SLA (Defense & Enterprise)',
    ],
    cta: 'Select SOC & Threat Team',
    highlighted: true,
  },
  {
    id: 'enterprise',
    name: 'Defense & Enterprise',
    monthlyPriceLabel: '$2,500',
    yearlyPriceLabel: '$2,000',
    monthlySavingsText: 'Standard monthly ($30,000.00/yr if billed monthly)',
    yearlySavingsText: 'Save $6,000.00/yr (20% off · $24,000.00 billed annually)',
    badge: 'Tier 3 · Enterprise & Defense',
    description:
      'Tailored for defense, MSSP, and enterprise security operations requiring custom feed adapters, dedicated collector/worker scaling, multi-environment SIEM/cloud integration, and Emerging Defense Solutions support.',
    includedFeatures: [
      'Everything in SOC & Threat Team',
      'Custom feed adapters & tailored ingestion pipelines',
      'Dedicated Edge/BullMQ collector & worker scaling',
      'Multi-environment SIEM, EDR/log & cloud integration support',
      'Priority Emerging Defense Solutions onboarding & SLA options',
    ],
    excludedHigherTierFeatures: [
      'All platform capabilities and tiers unlocked',
    ],
    cta: 'Select Defense & Enterprise',
  },
];

const FAQS = [
  {
    q: 'Who owns and operates this platform?',
    a: 'This platform is a product owned and operated by Emerging Defense Solutions. All collection pipelines, billing webhooks, documentation, and policies are governed by Emerging Defense Solutions.',
  },
  {
    q: 'How are features separated across tiers?',
    a: 'Each tier unlocks specific capabilities: Analyst Starter covers basic feed reads and relays; SOC & Threat Team adds watchlists, SIEM/SOAR push/pull, and PowerShell tooling; Defense & Enterprise adds custom adapters, worker scaling, and dedicated enterprise support.',
  },
  {
    q: 'How much do I save with yearly billing?',
    a: 'Yearly billing saves 20% compared to 12 monthly payments: SOC & Threat Team is $2,868.00/yr ($239/mo effective, saving $720.00/yr vs. $3,588.00), and Defense & Enterprise is $24,000.00/yr ($2,000/mo effective, saving $6,000.00/yr vs. $30,000.00).',
  },
  {
    q: 'How are indicators and breach records protected?',
    a: 'URLs and onion links are defanged, indicators are canonicalized, and sensitive credential values in breach metadata are stripped or redacted before storage and delivery.',
  },
];

function buildStripePaymentUrl(
  baseUrl: string,
  options: { clientReferenceId?: string; email?: string; cadence: BillingCadence }
): string {
  try {
    const url = new URL(baseUrl);
    url.searchParams.set('billing_interval', options.cadence);
    if (options.clientReferenceId) {
      url.searchParams.set('client_reference_id', options.clientReferenceId);
    }
    if (options.email) {
      url.searchParams.set('prefilled_email', options.email.trim());
    }
    return url.toString();
  } catch {
    return baseUrl;
  }
}

export const PublicPortal: React.FC<PublicPortalProps> = ({
  onEnterWorkspace,
  paymentLinks,
  tenantReferenceId,
  currentPlan,
  onStartCheckout,
}) => {
  const [activeTab, setActiveTab] = useState<PublicTab>('overview');
  const [cadence, setCadence] = useState<BillingCadence>('monthly');
  const [openFaqIndex, setOpenFaqIndex] = useState<number | null>(0);
  const [questionText, setQuestionText] = useState('');
  const [questionEmail, setQuestionEmail] = useState('');
  const [questionSubmitted, setQuestionSubmitted] = useState(false);
  const [checkoutEmail, setCheckoutEmail] = useState('');
  const [busyPlan, setBusyPlan] = useState<TierId | null>(null);

  const resolveLinkForTier = (tierId: TierId): string | undefined => {
    if (tierId === 'starter') return paymentLinks?.starter;
    if (tierId === 'pro') {
      return cadence === 'yearly'
        ? paymentLinks?.proYearly || paymentLinks?.pro
        : paymentLinks?.pro || paymentLinks?.proYearly;
    }
    return cadence === 'yearly'
      ? paymentLinks?.enterpriseYearly || paymentLinks?.enterprise
      : paymentLinks?.enterprise || paymentLinks?.enterpriseYearly;
  };

  const handleSelectPlan = async (tier: TierSpec) => {
    const directLink = resolveLinkForTier(tier.id);

    if (directLink) {
      const targetUrl = buildStripePaymentUrl(directLink, {
        clientReferenceId: tenantReferenceId,
        email: checkoutEmail || undefined,
        cadence,
      });
      window.location.assign(targetUrl);
      return;
    }

    if (tier.id === 'starter') {
      onEnterWorkspace('signup', tier.id);
      return;
    }

    if (onStartCheckout) {
      try {
        setBusyPlan(tier.id);
        await onStartCheckout(tier.id, checkoutEmail || undefined, cadence);
      } finally {
        setBusyPlan(null);
      }
      return;
    }

    setActiveTab('faq');
  };

  const handleQuestionSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!questionText.trim()) return;
    setQuestionSubmitted(true);
    setQuestionText('');
  };

  return (
    <div style={{ fontFamily: 'system-ui, -apple-system, sans-serif', color: '#e6edf3', background: '#0b0f17', minHeight: '100vh' }}>
      <header style={{ borderBottom: '1px solid #1f2937', padding: '16px 24px', display: 'flex', flexWrap: 'wrap', gap: '12px', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <div style={{ fontWeight: 700, fontSize: '18px' }}>AOSINT Threat Intelligence Platform</div>
          <div style={{ fontSize: '12px', color: '#9ca3af' }}>
            A product owned and operated by <strong>Emerging Defense Solutions</strong>
          </div>
        </div>

        <nav style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center' }}>
          {(['overview', 'pricing', 'faq', 'privacy', 'terms'] as PublicTab[]).map((tab) => (
            <button
              key={tab}
              type="button"
              onClick={() => setActiveTab(tab)}
              style={{
                padding: '6px 12px',
                borderRadius: '6px',
                border: '1px solid #374151',
                background: activeTab === tab ? '#1f2937' : 'transparent',
                color: '#e6edf3',
                cursor: 'pointer',
                textTransform: 'capitalize',
              }}
            >
              {tab === 'faq' ? 'FAQ & Ask' : tab}
            </button>
          ))}
          <button
            type="button"
            onClick={() => onEnterWorkspace('login')}
            style={{ padding: '6px 12px', borderRadius: '6px', border: '1px solid #4b5563', background: '#111827', color: '#fff', cursor: 'pointer' }}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => onEnterWorkspace('signup')}
            style={{ padding: '6px 12px', borderRadius: '6px', border: 'none', background: '#2563eb', color: '#fff', fontWeight: 600, cursor: 'pointer' }}
          >
            Sign Up
          </button>
        </nav>
      </header>

      <main style={{ maxWidth: '1160px', margin: '0 auto', padding: '32px 24px' }}>
        {activeTab === 'overview' && (
          <section>
            <div style={{ padding: '24px', borderRadius: '12px', border: '1px solid #1f2937', background: '#111827', marginBottom: '24px' }}>
              <div style={{ fontSize: '12px', color: '#60a5fa', fontWeight: 600, marginBottom: '8px' }}>
                EMERGING DEFENSE SOLUTIONS · OSINT & SIEM INTELLIGENCE
              </div>
              <h1 style={{ margin: '0 0 12px', fontSize: '28px' }}>
                Automated Threat Collection, Watchlists & Two-Way SIEM Integration
              </h1>
              <p style={{ margin: '0 0 20px', color: '#cbd5e1', lineHeight: 1.6 }}>
                Collect, normalize, defang, and route observables across Ransomwatch, breach metadata, and threat feeds—with HMAC-signed webhook relays and push/pull support for Splunk, Microsoft Sentinel, Cortex XSOAR, cloud platforms, and custom tooling.
              </p>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '12px' }}>
                <button
                  type="button"
                  onClick={() => setActiveTab('pricing')}
                  style={{ padding: '10px 16px', borderRadius: '8px', border: 'none', background: '#2563eb', color: '#fff', fontWeight: 600, cursor: 'pointer' }}
                >
                  Compare Tiers &amp; Pricing
                </button>
                <button
                  type="button"
                  onClick={() => onEnterWorkspace('signup')}
                  style={{ padding: '10px 16px', borderRadius: '8px', border: '1px solid #374151', background: 'transparent', color: '#e6edf3', cursor: 'pointer' }}
                >
                  Connect API Key / Workspace
                </button>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '16px' }}>
              <div style={{ padding: '18px', borderRadius: '10px', border: '1px solid #1f2937', background: '#111827' }}>
                <h3 style={{ marginTop: 0 }}>Feed Collection &amp; OPSEC</h3>
                <p style={{ color: '#9ca3af', fontSize: '14px', lineHeight: 1.5 }}>
                  Scheduled and on-demand collectors normalize indicators, defang URLs, redact sensitive secrets, and deduplicate sightings.
                </p>
              </div>
              <div style={{ padding: '18px', borderRadius: '10px', border: '1px solid #1f2937', background: '#111827' }}>
                <h3 style={{ marginTop: 0 }}>Watchlists &amp; Alert Relays</h3>
                <p style={{ color: '#9ca3af', fontSize: '14px', lineHeight: 1.5 }}>
                  Tag and filter matches by domain, email, sector, actor, or tag, and deliver HMAC-signed events to Discord or webhooks.
                </p>
              </div>
              <div style={{ padding: '18px', borderRadius: '10px', border: '1px solid #1f2937', background: '#111827' }}>
                <h3 style={{ marginTop: 0 }}>SIEM &amp; SOAR Push / Pull</h3>
                <p style={{ color: '#9ca3af', fontSize: '14px', lineHeight: 1.5 }}>
                  Pull filtered observables via REST API or push events to Splunk HEC, Microsoft Sentinel, XSOAR, or custom endpoints.
                </p>
              </div>
            </div>
          </section>
        )}

        {activeTab === 'pricing' && (
          <section>
            <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '16px', marginBottom: '20px' }}>
              <div>
                <h2 style={{ margin: '0 0 6px' }}>Subscription Tiers, Savings &amp; Feature Access</h2>
                <p style={{ margin: 0, color: '#9ca3af', fontSize: '14px' }}>
                  Compare Monthly vs. Yearly billing (20% savings on annual plans) and see what each tier unlocks or restricts.
                </p>
              </div>

              <div style={{ display: 'inline-flex', padding: '4px', borderRadius: '8px', border: '1px solid #374151', background: '#111827' }}>
                <button
                  type="button"
                  onClick={() => setCadence('monthly')}
                  style={{
                    padding: '7px 14px',
                    borderRadius: '6px',
                    border: 'none',
                    background: cadence === 'monthly' ? '#2563eb' : 'transparent',
                    color: '#fff',
                    fontWeight: 600,
                    fontSize: '13px',
                    cursor: 'pointer',
                  }}
                >
                  Monthly Billing
                </button>
                <button
                  type="button"
                  onClick={() => setCadence('yearly')}
                  style={{
                    padding: '7px 14px',
                    borderRadius: '6px',
                    border: 'none',
                    background: cadence === 'yearly' ? '#2563eb' : 'transparent',
                    color: '#fff',
                    fontWeight: 600,
                    fontSize: '13px',
                    cursor: 'pointer',
                  }}
                >
                  Yearly Billing (Save 20%)
                </button>
              </div>
            </div>

            <div style={{ marginBottom: '22px' }}>
              <label style={{ display: 'block', fontSize: '13px', color: '#cbd5e1', marginBottom: '6px' }}>
                Work Email (prefills Stripe payment page when entered)
              </label>
              <input
                type="email"
                value={checkoutEmail}
                onChange={(e) => setCheckoutEmail(e.target.value)}
                placeholder="analyst@company.com"
                style={{ padding: '8px 12px', borderRadius: '6px', border: '1px solid #374151', background: '#111827', color: '#fff', width: '340px', maxWidth: '100%' }}
              />
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '18px' }}>
              {TIERS.map((tier) => {
                const priceDisplay =
                  cadence === 'monthly' ? tier.monthlyPriceLabel : tier.yearlyPriceLabel;
                const savingsDisplay =
                  cadence === 'monthly' ? tier.monthlySavingsText : tier.yearlySavingsText;
                const isCurrent = currentPlan === tier.id;

                return (
                  <div
                    key={tier.id}
                    style={{
                      padding: '22px',
                      borderRadius: '12px',
                      border: tier.highlighted ? '2px solid #3b82f6' : '1px solid #1f2937',
                      background: '#111827',
                      display: 'flex',
                      flexDirection: 'column',
                      justifyContent: 'space-between',
                    }}
                  >
                    <div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', gap: '8px', marginBottom: '6px' }}>
                        <span style={{ fontSize: '11px', fontWeight: 700, color: tier.highlighted ? '#60a5fa' : '#9ca3af', textTransform: 'uppercase' }}>
                          {tier.badge}
                        </span>
                        {isCurrent && (
                          <span style={{ fontSize: '11px', fontWeight: 700, color: '#34d399' }}>
                            ACTIVE TIER
                          </span>
                        )}
                      </div>

                      <h3 style={{ margin: '0 0 8px', fontSize: '20px' }}>{tier.name}</h3>
                      <div style={{ fontSize: '28px', fontWeight: 700, marginBottom: '4px' }}>
                        {priceDisplay}{' '}
                        <span style={{ fontSize: '13px', color: '#9ca3af', fontWeight: 400 }}>
                          {cadence === 'monthly' ? 'per month' : 'per month (billed yearly)'}
                        </span>
                      </div>

                      <div style={{ padding: '8px 10px', borderRadius: '8px', background: '#0b0f17', border: '1px solid #1f2937', fontSize: '12px', color: '#34d399', marginBottom: '12px', fontWeight: 600 }}>
                        {savingsDisplay}
                      </div>

                      <p style={{ color: '#cbd5e1', fontSize: '13px', lineHeight: 1.55, margin: '0 0 14px' }}>
                        {tier.description}
                      </p>

                      <div style={{ fontSize: '12px', fontWeight: 700, color: '#e6edf3', marginBottom: '6px' }}>
                        Included in {tier.name}:
                      </div>
                      <ul style={{ paddingLeft: '18px', color: '#cbd5e1', fontSize: '13px', lineHeight: 1.6, margin: '0 0 14px' }}>
                        {tier.includedFeatures.map((f) => (
                          <li key={f}>{f}</li>
                        ))}
                      </ul>

                      <div style={{ fontSize: '12px', fontWeight: 700, color: '#fbbf24', marginBottom: '6px' }}>
                        Tier Boundaries:
                      </div>
                      <ul style={{ paddingLeft: '18px', color: '#9ca3af', fontSize: '12px', lineHeight: 1.55, margin: 0 }}>
                        {tier.excludedHigherTierFeatures.map((ex) => (
                          <li key={ex}>{ex}</li>
                        ))}
                      </ul>
                    </div>

                    <button
                      type="button"
                      disabled={busyPlan === tier.id}
                      onClick={() => handleSelectPlan(tier)}
                      style={{
                        marginTop: '18px',
                        padding: '11px 14px',
                        borderRadius: '8px',
                        border: 'none',
                        background: tier.highlighted ? '#2563eb' : '#374151',
                        color: '#fff',
                        fontWeight: 600,
                        cursor: 'pointer',
                      }}
                    >
                      {busyPlan === tier.id ? 'Redirecting...' : tier.cta}
                    </button>
                  </div>
                );
              })}
            </div>
          </section>
        )}

        {activeTab === 'faq' && (
          <section>
            <h2 style={{ marginTop: 0 }}>Frequently Asked Questions</h2>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', marginBottom: '28px' }}>
              {FAQS.map((item, idx) => {
                const isOpen = openFaqIndex === idx;
                return (
                  <div key={item.q} style={{ border: '1px solid #1f2937', borderRadius: '8px', background: '#111827' }}>
                    <button
                      type="button"
                      onClick={() => setOpenFaqIndex(isOpen ? null : idx)}
                      style={{ width: '100%', textAlign: 'left', padding: '14px 16px', background: 'transparent', border: 'none', color: '#e6edf3', fontWeight: 600, cursor: 'pointer' }}
                    >
                      {item.q}
                    </button>
                    {isOpen && (
                      <div style={{ padding: '0 16px 14px', color: '#cbd5e1', fontSize: '14px', lineHeight: 1.6 }}>
                        {item.a}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            <div style={{ padding: '20px', borderRadius: '10px', border: '1px solid #1f2937', background: '#111827' }}>
              <h3 style={{ marginTop: 0 }}>Ask a Question</h3>
              {questionSubmitted ? (
                <p style={{ color: '#34d399' }}>
                  Your question has been recorded for Emerging Defense Solutions support review.
                </p>
              ) : (
                <form onSubmit={handleQuestionSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '12px', maxWidth: '520px' }}>
                  <input
                    type="email"
                    value={questionEmail}
                    onChange={(e) => setQuestionEmail(e.target.value)}
                    placeholder="Your email (optional)"
                    style={{ padding: '8px 12px', borderRadius: '6px', border: '1px solid #374151', background: '#0b0f17', color: '#fff' }}
                  />
                  <textarea
                    rows={3}
                    required
                    value={questionText}
                    onChange={(e) => setQuestionText(e.target.value)}
                    placeholder="Ask about feeds, SIEM push/pull, watchlists, or subscriptions..."
                    style={{ padding: '8px 12px', borderRadius: '6px', border: '1px solid #374151', background: '#0b0f17', color: '#fff' }}
                  />
                  <button
                    type="submit"
                    style={{ alignSelf: 'flex-start', padding: '8px 16px', borderRadius: '6px', border: 'none', background: '#2563eb', color: '#fff', fontWeight: 600, cursor: 'pointer' }}
                  >
                    Submit Question
                  </button>
                </form>
              )}
            </div>
          </section>
        )}

        {activeTab === 'privacy' && (
          <section style={{ maxWidth: '780px', lineHeight: 1.65, color: '#cbd5e1' }}>
            <h2 style={{ marginTop: 0 }}>Privacy Policy</h2>
            <p>
              This service is owned and operated by <strong>Emerging Defense Solutions</strong>. We process account authentication details, workspace watchlist configurations, API usage metadata, and normalized threat intelligence observables necessary to operate the service.
            </p>
            <p>
              Observables ingested from external feeds are defanged and sensitive credential values in breach metadata are stripped or redacted prior to persistence. We do not sell customer account credentials or private watchlist configurations.
            </p>
          </section>
        )}

        {activeTab === 'terms' && (
          <section style={{ maxWidth: '780px', lineHeight: 1.65, color: '#cbd5e1' }}>
            <h2 style={{ marginTop: 0 }}>Terms of Use</h2>
            <p>
              By accessing or using this platform—owned and operated by <strong>Emerging Defense Solutions</strong>—you agree to use threat intelligence feeds, APIs, and connectors strictly for authorized security monitoring, defense, research, and compliance purposes.
            </p>
            <p>
              You are responsible for safeguarding your API keys, webhook secrets, and downstream SIEM/SOAR credentials, and for complying with applicable laws and acceptable use policies. Subscriptions renew according to the selected billing cadence unless canceled prior to renewal.
            </p>
          </section>
        )}
      </main>

      <footer style={{ borderTop: '1px solid #1f2937', padding: '20px 24px', textAlign: 'center', fontSize: '13px', color: '#9ca3af' }}>
        © {new Date().getFullYear()} Emerging Defense Solutions. All rights reserved. Owned and operated by Emerging Defense Solutions.
      </footer>
    </div>
  );
};

export default PublicPortal;
