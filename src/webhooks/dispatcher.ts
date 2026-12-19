import { DataRepositoryClient } from '../storage/supabaseClient';
import { StoredObservableRecord } from '../types/observable';
import {
  WebhookDeliveryRecord,
  WebhookEventType,
  WebhookRecord,
} from '../types/platform';
import { defangDeep, scrubCredentials } from '../utils/opsec';
import { signWebhookPayload } from '../utils/webCrypto';

/**
 * Validates an outbound webhook URL with SSRF protections:
 * - Requires http(s) protocol (https recommended; blocks file://, gopher://, etc.)
 * - Rejects localhost, loopback, RFC1918 private networks, link-local / cloud metadata IPs.
 */
export function validateWebhookUrl(rawUrl: string, allowHttpLocalhost = false): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Invalid webhook URL format.');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Webhook URL must use https:// (or http:// in test mode).');
  }

  const host = parsed.hostname.toLowerCase();

  if (allowHttpLocalhost && (host === 'localhost' || host === '127.0.0.1')) {
    return parsed;
  }

  if (parsed.protocol !== 'https:') {
    throw new Error('Webhook URL must use https:// in production.');
  }

  const blockedHosts = new Set(['localhost', '0.0.0.0', '::1', '[::1]', 'metadata.google.internal']);
  if (blockedHosts.has(host) || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error('Webhook destination host is not allowed (SSRF protection).');
  }

  // Block RFC1918, loopback, and link-local (169.254.0.0/16 cloud metadata) IPv4 literals
  const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const [a, b] = [Number(ipv4Match[1]), Number(ipv4Match[2])];
    const isPrivate =
      a === 10 ||
      a === 127 ||
      a === 0 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254);
    if (isPrivate) {
      throw new Error('Webhook destination IP is in a private or link-local range (SSRF protection).');
    }
  }

  return parsed;
}

export function webhookMatchesObservable(
  webhook: WebhookRecord,
  event: WebhookEventType,
  obs: StoredObservableRecord
): boolean {
  if (!webhook.active) return false;
  if (!webhook.events.includes(event)) return false;
  if (obs.confidence < webhook.min_confidence) return false;

  if (webhook.filter_types?.length > 0 && !webhook.filter_types.includes(obs.type)) {
    return false;
  }

  if (webhook.filter_tags?.length > 0) {
    const obsTags = new Set((obs.tags || []).map((t) => t.toLowerCase()));
    const hasMatch = webhook.filter_tags.some((ft) => obsTags.has(ft.toLowerCase()));
    if (!hasMatch) return false;
  }

  if (webhook.filter_actors?.length > 0) {
    const actor = String(obs.actor || obs.metadata?.actor || '').toLowerCase();
    const hasActor = webhook.filter_actors.some((fa) => actor.includes(fa.toLowerCase()));
    if (!hasActor) return false;
  }

  return true;
}

export interface DeliveryAttemptResult {
  delivery: WebhookDeliveryRecord;
  signatureHeader: string;
}

/**
 * Sends a single signed webhook HTTP POST request using Web Standard fetch + SubtleCrypto
 * and records the audit entry in Supabase's `webhook_deliveries` table.
 */
export async function deliverWebhookPayload(
  client: DataRepositoryClient,
  webhook: WebhookRecord,
  event: string,
  payloadData: Record<string, unknown>,
  options: {
    observableId?: string;
    attempt?: number;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
  } = {}
): Promise<DeliveryAttemptResult> {
  const safePayload = defangDeep(scrubCredentials(payloadData));
  const body = JSON.stringify({
    event,
    delivered_at: new Date().toISOString(),
    tenant_id: webhook.tenant_id,
    data: safePayload,
  });

  const unixTs = Math.floor(Date.now() / 1000);
  const signatureHeader = await signWebhookPayload(webhook.signing_secret, unixTs, body);

  const startedAt = Date.now();
  let statusCode: number | undefined;
  let success = false;
  let errorMsg: string | undefined;

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options.timeoutMs ?? 8000);

  try {
    const fetchFn = options.fetchImpl ?? globalThis.fetch;
    const response = await fetchFn(webhook.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'AOSINT-Webhook-Dispatcher/1.0',
        'X-AOSINT-Event': event,
        'X-AOSINT-Signature': signatureHeader,
      },
      body,
      signal: controller.signal,
    });
    statusCode = response.status;
    success = response.ok;
    if (!response.ok) {
      errorMsg = `HTTP ${response.status}: ${(await response.text()).slice(0, 300)}`;
    }
  } catch (err) {
    errorMsg = err instanceof Error ? err.message : String(err);
  } finally {
    clearTimeout(timeout);
  }

  const latencyMs = Date.now() - startedAt;

  const delivery = await client.create<WebhookDeliveryRecord>('webhook_deliveries', {
    webhook_id: webhook.id,
    tenant_id: webhook.tenant_id,
    event,
    observable_id: options.observableId,
    status_code: statusCode,
    latency_ms: latencyMs,
    attempt: options.attempt ?? 1,
    success,
    error: errorMsg,
    created_at: new Date().toISOString(),
  });

  return { delivery, signatureHeader };
}

/**
 * Evaluates all active webhooks for a tenant (or global broadcast) and dispatches matching alerts.
 */
export async function dispatchMatchingWebhooks(
  client: DataRepositoryClient,
  events: WebhookEventType[],
  observable: StoredObservableRecord,
  fetchImpl?: typeof fetch
): Promise<DeliveryAttemptResult[]> {
  if (events.length === 0) return [];

  const allWebhooks = await client.list<WebhookRecord>('webhooks', { active: true });
  const scopedWebhooks = allWebhooks.filter(
    (wh) => observable.tenant_id === 'global' || wh.tenant_id === observable.tenant_id
  );

  const deliveries: DeliveryAttemptResult[] = [];

  for (const wh of scopedWebhooks) {
    const matchedEvent = events.find((ev) => webhookMatchesObservable(wh, ev, observable));
    if (!matchedEvent) continue;

    const result = await deliverWebhookPayload(
      client,
      wh,
      matchedEvent,
      { observable },
      { observableId: observable.id, fetchImpl }
    );
    deliveries.push(result);
  }

  return deliveries;
}
