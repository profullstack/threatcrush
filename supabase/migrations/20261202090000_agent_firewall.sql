-- Agent firewall: per-org policies and the log of every check.
--
-- A policy is plain English (judged by a model), a regex, or an override of a
-- built-in rule. `owner` scopes a policy to one end user of a platform key
-- (c0mpute passes the CoinPay `sub` as context.owner); NULL applies to every
-- check in the org. Events never hold payload values: rule ids, reasons that
-- name the kind and JSON path only, sizes and timings.

CREATE TABLE IF NOT EXISTS firewall_policies (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  owner TEXT CHECK (owner IS NULL OR length(owner) BETWEEN 1 AND 200),
  name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 120),
  kind TEXT NOT NULL CHECK (kind IN ('natural', 'pattern', 'builtin')),
  text TEXT NOT NULL CHECK (length(text) BETWEEN 1 AND 2000),
  action TEXT NOT NULL DEFAULT 'block' CHECK (action IN ('flag', 'redact', 'block', 'off')),
  direction TEXT CHECK (direction IS NULL OR direction IN ('call', 'result')),
  tools TEXT[] NOT NULL DEFAULT '{}',
  on_error TEXT NOT NULL DEFAULT 'flag' CHECK (on_error IN ('allow', 'flag', 'block')),
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_by UUID REFERENCES user_profiles(id) ON DELETE SET NULL,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_firewall_policies_org ON firewall_policies (org_id, created_at);

CREATE TABLE IF NOT EXISTS firewall_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  agent_key_id UUID REFERENCES agent_keys(id) ON DELETE SET NULL,
  user_id UUID REFERENCES user_profiles(id) ON DELETE SET NULL,
  owner TEXT,
  session TEXT,
  source TEXT,
  agent TEXT,
  direction TEXT NOT NULL CHECK (direction IN ('call', 'result')),
  tool TEXT NOT NULL,
  verdict TEXT NOT NULL CHECK (verdict IN ('allow', 'flag', 'redact', 'block')),
  reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
  rule_ids TEXT[] NOT NULL DEFAULT '{}',
  findings JSONB NOT NULL DEFAULT '[]'::jsonb,
  payload_bytes INTEGER NOT NULL DEFAULT 0,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  llm_provider TEXT,
  llm_model TEXT,
  llm_tokens INTEGER NOT NULL DEFAULT 0,
  llm_cached BOOLEAN NOT NULL DEFAULT FALSE,
  cost_usd NUMERIC(18,12) NOT NULL DEFAULT 0,
  incident_id UUID REFERENCES incidents(id) ON DELETE SET NULL,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_firewall_events_org_time ON firewall_events (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_firewall_events_org_verdict ON firewall_events (org_id, verdict, created_at DESC);
-- Incident rate limit: one per rule per session per 10 minutes.
CREATE INDEX IF NOT EXISTS idx_firewall_events_incidents ON firewall_events (org_id, session, created_at DESC) WHERE incident_id IS NOT NULL;

ALTER TABLE firewall_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE firewall_events ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON firewall_policies FROM anon, authenticated;
REVOKE ALL ON firewall_events FROM anon, authenticated;
-- Service role only (lib/firewall/*.ts applies the role rules). New tables get
-- no service_role grant on this self-hosted Supabase, so grant what is used.
GRANT SELECT, INSERT, UPDATE, DELETE ON firewall_policies TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON firewall_events TO service_role;

-- Block events raise incidents with source 'firewall'.
ALTER TABLE incidents DROP CONSTRAINT IF EXISTS incidents_source_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_source_check
  CHECK (source IN ('investigate', 'watchdog', 'daemon', 'manual', 'firewall'));
