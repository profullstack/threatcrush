-- Spam Watch (modules/spam-watch) rides the generic module_subscriptions table
-- (20261017220000), so it needs no schema of its own. This grants the house
-- org (Profullstack) full access, like its Link Watch comp row. Idempotent: a
-- second run inserts nothing, and it skips silently where that org does not
-- exist (a fresh self-hosted install).

insert into public.module_subscriptions (org_id, module, source, plan, months, amount_usd, status, period_start, period_end, note)
select o.id, 'spam-watch', 'comp', 'comp', 1200, 0, 'confirmed', now(), '2126-01-01T00:00:00Z', 'house org: full access'
from public.organizations o
where o.id = 'b117883a-51b1-4c31-b3ed-8e45eda21f36'
  and not exists (
    select 1 from public.module_subscriptions s
    where s.org_id = o.id and s.module = 'spam-watch' and s.source = 'comp'
  );
