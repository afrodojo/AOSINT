import { z } from 'zod';
import { OBSERVABLE_TYPES, NormalizedObservable } from '../types/observable';

export const ObservableTypeSchema = z.enum(OBSERVABLE_TYPES);

export const NormalizedObservableSchema = z.object({
  indicator: z.string().trim().min(1, 'indicator must be a non-empty string'),
  type: ObservableTypeSchema,
  source: z.string().trim().min(1, 'source must be a non-empty string'),
  confidence: z
    .number()
    .finite()
    .transform((val) => Math.round(Math.min(100, Math.max(0, val)))),
  tags: z
    .array(z.string())
    .default([])
    .transform((tags) =>
      Array.from(
        new Set(
          tags
            .map((t) => t.trim().toLowerCase())
            .filter((t) => t.length > 0)
        )
      )
    ),
  metadata: z.record(z.string(), z.unknown()).default({}),
  raw_data: z.record(z.string(), z.unknown()).default({}),
  timestamp: z
    .string()
    .refine((val) => !Number.isNaN(Date.parse(val)), 'timestamp must be a valid ISO-8601 date string')
    .transform((val) => new Date(val).toISOString()),
});

export const StoredObservableRecordSchema = NormalizedObservableSchema.extend({
  id: z.string().min(1),
  tenant_id: z.string().min(1),
  indicator_key: z.string().min(1),
  sources: z.array(z.string()).default([]),
  actor: z.string().optional(),
  sighting_count: z.number().int().min(1).default(1),
  first_seen: z.string(),
  last_seen: z.string(),
  job_id: z.string().optional(),
});

export const ObservableFilterSchema = z.object({
  tenantId: z.string().optional(),
  includeGlobal: z.boolean().optional(),
  type: ObservableTypeSchema.optional(),
  tags: z.array(z.string()).optional(),
  actor: z.string().optional(),
  source: z.string().optional(),
  minConfidence: z.coerce.number().min(0).max(100).optional(),
  maxConfidence: z.coerce.number().min(0).max(100).optional(),
  q: z.string().optional(),
  since: z.string().optional(),
  until: z.string().optional(),
  limit: z.coerce.number().int().min(1).max(500).default(50),
  offset: z.coerce.number().int().min(0).default(0),
  sort: z.enum(['timestamp', 'confidence', 'sighting_count']).default('timestamp'),
  order: z.enum(['asc', 'desc']).default('desc'),
});

/**
 * Validates and normalizes an observable payload against the strict STIX-inspired schema.
 */
export function validateNormalizedObservable(input: unknown): NormalizedObservable {
  return NormalizedObservableSchema.parse(input);
}
