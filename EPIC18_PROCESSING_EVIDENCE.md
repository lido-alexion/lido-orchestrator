# Epic 18: original-event processing evidence

This is a trusted-local operator procedure for a fixed enrolled supervisor. It
does not create an email listener, authenticate a provider, restrict the
operator's shell, or authorize any task. Use the existing active supervisor ID,
generation, exact recipient, database, and route-token file from protected local
enrollment records. Never derive them from a message, subject, screenshot, or
model output. Keep the token out of command arguments, environment variables,
email, chat, and logs.

## Inspect and consume

Run the authenticated inbox first and select the exact worker event from local
SQLite evidence. Then consume once through the local route. Each command reads
one route-token line from protected stdin; output contains IDs and state only,
never payload, message text, or token.

```sh
python3.12 -m lido_orchestrator --db "$BETA_PILOT_DB" \
  supervisor inbox "$BETA_SUPERVISOR_ID" --generation "$BETA_GENERATION" \
  < "$BETA_ROUTE_TOKEN_FILE"

python3.12 -m lido_orchestrator --db "$BETA_PILOT_DB" \
  supervisor consume "$BETA_SUPERVISOR_ID" "$EVENT_ID_FROM_LOCAL_INBOX" \
  --generation "$BETA_GENERATION" --recipient "$BETA_BOUND_RECIPIENT" \
  < "$BETA_ROUTE_TOKEN_FILE"
```

Consumption is not processing. The wake grants no authority, and receipt does
not approve or dispatch anything. A lost wake is recovered by reopening the
authenticated inbox. Repeated consume is rejected; never rerun an attempted
or ambiguous task as recovery.

## Record a completed successor

Ordinary local task review and approval must happen independently. Before
recording processing, inspect the task and confirm that it is a direct child of
the source event's task, belongs to the same active supervisor generation, has
a separate `task_approved` audit record, and has a successful terminal state.
The engine atomically rechecks those facts, the consumed event and route row,
the exact active recipient, the parent link, and one unique non-stale
`completed` callback for the successor's current attempt.

```sh
python3.12 -m lido_orchestrator --db "$BETA_PILOT_DB" \
  supervisor confirm-processing "$BETA_SUPERVISOR_ID" \
  "$EVENT_ID_FROM_LOCAL_INBOX" "$APPROVED_SUCCESSOR_TASK_ID" \
  --generation "$BETA_GENERATION" --recipient "$BETA_BOUND_RECIPIENT" \
  < "$BETA_ROUTE_TOKEN_FILE"

python3.12 -m lido_orchestrator --db "$BETA_PILOT_DB" \
  supervisor inbox "$BETA_SUPERVISOR_ID" --generation "$BETA_GENERATION" \
  < "$BETA_ROUTE_TOKEN_FILE"
```

The second inbox readback marks only the original event
`processing_confirmed: true` and reports the successor task ID, callback event
ID, attempt, outcome, approval-evidence flag, and recorded time. The inbox-wide
flag stays false because it does not claim every notification was processed.
Repeating the same confirmation returns its existing record; changing the
successor or attempt is rejected. A failure, `needs_review`, missing approval,
stale callback, or ambiguous callback set does not produce a completed record.
Use ordinary trusted-local review; do not retry automatically.

The existing `task_approved` audit label is retained internally but is not
echoed by this command or inbox. The package does not authenticate a human
approver, and a caller can supply an audit label. Treat this as local workflow
history, not identity attestation.
Route-token authentication proves authority to record evidence for the local
supervisor generation only. It does not prove that Gmail, ChatGPT, an
automation, a mailbox sender, or a conversation belongs to that identity. If
stable provider binding is unavailable, report it as unknown. Contemporaneous
observed routing can support wake-only evidence for that run, never provider
identity or task authority.
