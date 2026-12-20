-- Public client for the extension's device grant. The id is public and
-- identifies the requested permissions. It does not authenticate an install.
INSERT INTO oauth_clients (client_id, client_name, client_uri, redirect_uris)
VALUES ('tc_browser_extension', 'ThreatCrush browser extension', 'https://threatcrush.com',
        ARRAY['https://threatcrush.com/oauth/extension/callback'])
ON CONFLICT (client_id) DO NOTHING;

-- Separate from CLI sessions. A device code can only become an extension
-- grant, never a full account session. Only the service role can decide it.
CREATE TABLE IF NOT EXISTS oauth_device_codes (
  device_hash TEXT PRIMARY KEY,
  user_code_hash TEXT NOT NULL UNIQUE,
  user_id UUID REFERENCES user_profiles(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_device_codes_expires ON oauth_device_codes(expires_at);
ALTER TABLE oauth_device_codes ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON oauth_device_codes FROM anon, authenticated;
