import { Hono } from 'hono';
import type { MiddlewareHandler } from 'hono';
import { WorkerEnv } from '../env';
import type { AppEnv } from '../middleware/apiKeyAuth';

export const billingRoutes = new Hono<{ Bindings: WorkerEnv }>();

export type SubscriptionPlan = 'starter' | 'pro' | 'enterprise';

const PLAN_RANK: Record<SubscriptionPlan, number> = {
  starter: 1,
  pro: 2,
  enterprise: 3,
};

const FIRST_PARTY_DOMAINS = ['eds-360.com', 'emergingdefensesolutions.com'];

export function isFirstPartyDomainEmail(value?: string | null): boolean {
  if (!value) return false;
  const lowered = value.trim().toLowerCase();
  return FIRST_PARTY_DOMAINS.some(
    (domain) => lowered.endsWith(`@${domain}`) || lowered === domain || lowered.includes(domain)
  );
}

export function resolveEffectivePlan(tenant?: {
  plan?: string | null;
  contact_email?: string | null;
  contactEmail?: string | null;
  email?: string | null;
  name?: string | null;
} | null): SubscriptionPlan {
  if (
    isFirstPartyDomainEmail(tenant?.contact_email) ||
    isFirstPartyDomainEmail(tenant?.contactEmail) ||
    isFirstPartyDomainEmail(tenant?.email) ||
    isFirstPartyDomainEmail(tenant?.name)
  ) {
    return 'enterprise';
  }
  return normalizePlan(tenant?.plan);
}

export function normalizePlan(rawPlan?: string | null): SubscriptionPlan {
  const normalized = (rawPlan || '').trim().toLowerCase();
  if (normalized === 'enterprise' || normalized === 'defense' || normalized === 'defense-enterprise') {
    return 'enterprise';
  }
  if (normalized === 'pro' || normalized === 'soc' || normalized === 'soc-threat-team' || normalized === 'team') {
    return 'pro';
  }
  return 'starter';
}

export function hasRequiredPlan(userPlan: string | undefined | null, minimumPlan: SubscriptionPlan): boolean {
  return PLAN_RANK[normalizePlan(userPlan)] >= PLAN_RANK[minimumPlan];
}

/**
 * Middleware to enforce minimum subscription tier on protected /api/v1 routes.
 */
export function requireMinimumPlan(minimumPlan: SubscriptionPlan): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const tenant = c.get('tenant') as {
      plan?: string;
      contact_email?: string | null;
      contactEmail?: string | null;
      email?: string | null;
      name?: string | null;
    } | undefined;
    const currentPlan = resolveEffectivePlan(tenant);
    if (!hasRequiredPlan(currentPlan, minimumPlan)) {
      return c.json(
        {
          error: 'PLAN_UPGRADE_REQUIRED',
          currentPlan,
          requiredPlan: minimumPlan,
          message: `This capability requires the ${minimumPlan.toUpperCase()} tier or higher.`,
          owner: 'Emerging Defense Solutions',
        },
        403
      );
    }
    await next();
  };
}
