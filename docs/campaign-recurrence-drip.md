# Campaign recurrence and drip sequencing

## Status and boundary

This document describes the migration-free domain slice in
`internal/campaign/recurrence.go` and `internal/campaign/drip.go`. The slice
is implemented and race-tested. It is not a claim that recurrence or drip is
available through the HTTP API, PostgreSQL repository, scheduler worker or web
application.

The existing `campaign.schedules` and `campaign.steps` tables can retain the
canonical rule and step definitions, but they are **not sufficient for a
recurrence runtime**. The current scheduler consumes a schedule once: it moves
the campaign from `scheduled` to `reserving`, marks the schedule `completed`
and clears `next_run_at`. Recipient snapshot items also carry one shared
dispatch state, so reusing them cannot distinguish two occurrences safely.
There is no occurrence/run ledger, per-occurrence step state or durable
idempotency boundary. Consequently this domain slice must remain unavailable
through the API and worker.

No new migration, role, RPC or grant is introduced by this slice. The required
additive migration is reviewer-blocked as described under “Schema blocker and
approval boundary”. Production enablement also requires the bounded integration
work listed below and one clean RLS/API/browser acceptance record.

## Recurrence contract

`RecurringSchedule` preserves wall-clock intent as:

- an IANA timezone;
- an exact local start date;
- an exact `HH:MM` local time;
- a daily, weekly or monthly rule;
- a positive interval;
- both a maximum occurrence count and an absolute UTC cutoff.

The rule is deliberately finite:

- maximum 1,000 occurrences;
- maximum ten years between the first instant and cutoff;
- maximum result page of 100 instants;
- daily interval at most 365, weekly at most 52 and monthly at most 12;
- weekly weekdays and monthly month-days must be nonempty and unique;
- fields that do not apply to the selected frequency are rejected.

Occurrences are UTC instants, ordered and strictly after the supplied cursor.
The cursor is exclusive, which makes replay-safe pagination possible. Weekly
interval blocks are anchored on `StartDate`; selected weekdays before that
date are never emitted. A monthly day that does not exist, such as day 31 in
February, is skipped and is not shifted.

`ResolveLocal` is authoritative for daylight-saving boundaries. It enumerates
real IANA zone periods around the requested wall time; it does not assume every
offset transition is one hour. A nonexistent wall time fails closed. An
ambiguous wall time deterministically selects the actual earliest UTC instant,
including 30-minute overlaps such as `Australia/Lord_Howe`. The application
must not let a database, browser or host timezone library silently choose a
different policy.

Before persistence, weekday and month-day lists must use
`CanonicalWeekdays` and `CanonicalMonthDays`. The caller receives detached
copies; mutating a returned slice cannot alter the rule.

## Drip contract

`NewDripPlan` copies and orders steps, then enforces:

- one to 50 steps;
- contiguous sequences beginning at one;
- an immutable template-version ID in canonical lowercase UUID form;
- step one delay exactly zero and condition exactly `always`;
- later delays from one minute through 90 days;
- a closed condition vocabulary.

Supported condition kinds are `always`, `delivered`, `not_delivered`,
`clicked`, `not_clicked`, `replied` and `not_replied`. Signals must come
from authoritative server-side DLR, redirect or MO projections. Client input
must never directly set a recipient signal.

Condition evaluation returns exactly one of `pending`, `eligible` or
`ineligible`; a boolean `false` never ambiguously means both “not eligible” and
“not known yet”. Positive conditions become eligible as soon as the matching
authoritative event exists. Their missing-event result becomes ineligible only
after the corresponding observation window is closed. When the matching event
is absent, negative conditions remain pending until that closure; a matching
event makes them ineligible immediately:

- `not_delivered` requires a terminal delivery result;
- `not_clicked` requires a closed click window;
- `not_replied` requires a closed reply window.

`ScheduledAt` compiles the tenant calendar once, snapshots its caller-owned
holiday map and reuses that validated form for every step. At most 512 holiday
dates are accepted. It accumulates delays in sequence and moves every step
forward to the tenant calendar's next legal minute. Quiet hours and holidays
therefore apply independently at each step. `TenantCalendar.NextAllowed`
rounds a sub-minute instant forward and never schedules before the requested
instant. It jumps directly to the next local date or quiet-window endpoint;
it neither probes minute by minute nor revalidates the calendar per probe. A
finite 370-day search/jump budget fails closed if no legal minute is found.

## Persistence mapping

The future adapter may use the existing definition tables without broadening
their privileges, but must not treat them as the occurrence runtime ledger:

| Domain field | Existing column | Encoding |
|---|---|---|
| timezone | `campaign.schedules.timezone` | exact IANA name |
| start date/local time | `campaign.schedules.local_schedule` | canonical versioned JSON object |
| recurrence rule | `campaign.schedules.recurrence_rule` | canonical versioned JSON text, never free-form SQL or cron |
| next UTC instant | `campaign.schedules.next_run_at` | derived value, not user-authoritative |
| step sequence | `campaign.steps.sequence` | contiguous positive integer |
| relative delay | `campaign.steps.delay_seconds` | exact integer seconds |
| condition | `campaign.steps.condition_ast` | closed, versioned condition JSON |
| template snapshot | `campaign.steps.template_version_id` | immutable tenant-bound FK |

Use an explicit envelope such as
`{"schema":"campaign.recurrence.v1",...}` and
`{"schema":"campaign.drip-condition.v1",...}`. Unknown schemas, fields,
condition operators or noncanonical encodings must fail closed. Do not execute
or translate a stored free-form cron/RRULE/string.

The current schema allows only one recipient snapshot per campaign. Therefore
every recurrence of that campaign reuses the same frozen recipients, variables,
template/policy/price versions and variant assignments. A “refresh dynamic
segment each run” feature is a different product and schema decision; do not
silently reinterpret recurrence as a mutable audience.

## Schema blocker and approval boundary

Migration `056` must add an occurrence/run ledger and per-occurrence dispatch
state without rewriting or weakening the existing one-shot tables. At minimum,
the future design must bind every row to deployment, tenant, campaign, schedule,
planned instant and fencing epoch; enforce one durable run per planned instant;
record claim/lease/finalization state; isolate recipient and drip-step progress
per occurrence; and make retry after ambiguous commit converge. All new tables
must use `ENABLE ROW LEVEL SECURITY` plus `FORCE ROW LEVEL SECURITY`. Claim,
finalize and dispatch transitions require narrowly scoped `SECURITY DEFINER`
functions with fixed `search_path`, explicit context/fencing checks and
least-privilege grants. Those database security objects are reviewer-controlled
and are intentionally absent here.

Exact approval text to authorize that separate work:

> 056 migration’ında deployment/tenant/campaign/schedule ve fencing epoch’e bağlı additive occurrence/run ledger tablolarını, planned instant başına idempotency uniqueness’ini, per-occurrence recipient ve drip-step dispatch durumunu, FORCE RLS politikalarını, fixed-search-path ve context/fencing kontrollü SECURITY DEFINER claim/finalize/dispatch RPC’lerini ve least-privilege grant’lerini eklemeyi onaylıyorum.

Until that exact approval is received and the resulting migration passes fresh
migration, FORCE-RLS, cross-tenant, concurrent-claim and ambiguous-commit tests,
do not add a fallback worker, recycle the one-shot item state or report
recurrence/drip as production-capable.

## Required integration work

Another AI implementing the remaining slice must complete all of these items:

1. Add strict OpenAPI request/response schemas for recurrence and drip plans,
   including finite bounds, canonical enums and structured validation errors.
2. Parse user wall-clock input through the domain types before writing
   `campaign.schedules` or `campaign.steps`.
3. Add tenant/deployment-bound repository methods. Every write must use the
   authenticated scope and optimistic campaign version; no tenant ID may be
   trusted from the body.
4. Persist the schedule, steps, campaign transition and audit/outbox event in
   one transaction. A partial write must not be reported as success.
5. After approved migration `056` exists, extend the primary-only fenced
   scheduler to claim a due occurrence with an idempotency key derived from
   deployment, tenant, campaign, schedule and planned instant.
6. Recompute the next occurrence from the canonical rule inside the same
   transaction that finalizes the current claim. Duplicate claims must converge
   on one run.
7. Resolve DLR/click/MO signals from server-owned projections. Negative
   conditions remain pending until the matching window-closed event exists.
8. Re-run RET, suppression, message-class authorization, budget and route
   eligibility at dispatch time; a frozen snapshot never bypasses a current
   legal block.
9. Add web forms that show local time, UTC projection, timezone, next runs,
   send-window shifts and the immutable-audience warning.
10. Cover RLS cross-tenant attacks, DST gap/overlap, month-day skipping,
    cursor replay, concurrent claims, pause/resume/cancel, quiet-hour shift,
    negative-signal timing and browser accessibility.

Do not expose the feature as available until persistence, worker wiring and the
above acceptance tests all pass on one immutable revision.
