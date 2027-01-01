import type { PlanLimits, Org } from './types.js';

export const PLAN_LIMITS: Record<Org['plan'], PlanLimits> = {
  free: {
    plan: 'free',
    monthlyPriceUsd: 0,
    maxAgents: 5,
    maxExecutionsPerMonth: 1000,
    maxEvidenceRetentionDays: 30,
    gatewayRequestsPerMinute: 60,
    ssoEnabled: false,
    scimEnabled: false,
    federationEnabled: false,
    advancedEvidenceRetention: false,
  },
  developer: {
    plan: 'developer',
    monthlyPriceUsd: 49,
    maxAgents: 25,
    maxExecutionsPerMonth: 25000,
    maxEvidenceRetentionDays: 90,
    gatewayRequestsPerMinute: 300,
    ssoEnabled: false,
    scimEnabled: false,
    federationEnabled: true,
    advancedEvidenceRetention: false,
  },
  startup: {
    plan: 'startup',
    monthlyPriceUsd: 299,
    maxAgents: 100,
    maxExecutionsPerMonth: 250000,
    maxEvidenceRetentionDays: 180,
    gatewayRequestsPerMinute: 1200,
    ssoEnabled: true,
    scimEnabled: true,
    federationEnabled: true,
    advancedEvidenceRetention: true,
  },
  business: {
    plan: 'business',
    monthlyPriceUsd: 1499,
    maxAgents: 1000,
    maxExecutionsPerMonth: 2500000,
    maxEvidenceRetentionDays: 365,
    gatewayRequestsPerMinute: 5000,
    ssoEnabled: true,
    scimEnabled: true,
    federationEnabled: true,
    advancedEvidenceRetention: true,
  },
  enterprise: {
    plan: 'enterprise',
    monthlyPriceUsd: 0, // Custom contract pricing
    maxAgents: 100000,
    maxExecutionsPerMonth: 100000000,
    maxEvidenceRetentionDays: 2555,
    gatewayRequestsPerMinute: 50000,
    ssoEnabled: true,
    scimEnabled: true,
    federationEnabled: true,
    advancedEvidenceRetention: true,
  },
};

export function currentMonthKey(date = new Date()): string {
  return date.toISOString().slice(0, 7);
}

export interface BillingProviderAdapter {
  name: string;
  enabled: boolean;
  createInvoice(orgId: string, plan: Org['plan'], period: string, amountUsd: number): {
    status: 'CREATED' | 'DISABLED';
    externalId?: string;
    note: string;
  };
  handleWebhook(payload: Record<string, unknown>, signature?: string): {
    accepted: boolean;
    reason: string;
    eventType?: string;
  };
}

/**
 * Local/disabled billing adapter: never fabricates payment success.
 */
export class DisabledBillingProvider implements BillingProviderAdapter {
  name = 'disabled';
  enabled = false;
  createInvoice(orgId: string, _plan: Org['plan'], _period: string, _amountUsd: number) {
    return {
      status: 'DISABLED' as const,
      note: `Billing provider disabled for org ${orgId}; configure merchant credentials to activate payments.`,
    };
  }
  handleWebhook(_payload: Record<string, unknown>, _signature?: string) {
    return {
      accepted: false,
      reason: 'billing_provider_disabled',
    };
  }
}

export class MockBillingProvider implements BillingProviderAdapter {
  name = 'mock-billing';
  enabled = true;
  createInvoice(orgId: string, _plan: Org['plan'], period: string, _amountUsd: number) {
    return {
      status: 'CREATED' as const,
      externalId: `mock_inv_${orgId}_${period.replace('-', '')}`,
      note: 'Local mock invoice generated for development/testing only. No real charge was made.',
    };
  }
  handleWebhook(payload: Record<string, unknown>, signature?: string) {
    if (signature !== 'mock-signature') {
      return { accepted: false, reason: 'invalid_signature' };
    }
    const eventType = typeof payload.type === 'string' ? payload.type : 'unknown';
    return {
      accepted: true,
      reason: 'ok',
      eventType,
    };
  }
}
