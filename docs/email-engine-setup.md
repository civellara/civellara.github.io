# AgentCoPilot email engine deployment

The email campaign centre is intentionally safe-by-default. Draft creation and audience imports do not send email.

## Required Cloudflare Worker secrets

Add these as Worker secrets (never commit them or put them in browser code):

- `RESEND_API_KEY`: Resend API key with permission to send email and inspect sender domains.
- `EMAIL_UNSUBSCRIBE_SECRET`: a long random secret used to sign per-recipient unsubscribe tokens.
- `RESEND_WEBHOOK_SECRET`: optional until delivery webhooks are enabled; use the signing secret supplied by Resend.

## Required Worker variables

- `EMAIL_FROM`: verified sender, for example `AgentCoPilot <updates@your-domain.example>`.
- `EMAIL_REPLY_TO`: optional monitored reply address.
- `EMAIL_SENDING_ENABLED`: leave `false` until sender verification and test delivery are complete; set to `true` only when ready.
- `REGISTERED_USER_SYNC_COMPLETE`: leave `false` until every existing Firebase Authentication account has been reconciled into the Worker email registry. This prevents prospect-acquisition campaigns from reaching legacy members whose accounts have not yet signed in since the sync feature was added.

## Resend setup

1. Add a domain you control in Resend.
2. Publish the exact SPF, DKIM and any other DNS records Resend provides.
3. Wait until Resend reports the domain as verified.
4. Create the API key and add it to Cloudflare as `RESEND_API_KEY`.
5. Set `EMAIL_FROM` to an address on that verified domain.
6. Configure a Resend webhook pointing to `https://agentcopilot-html.miaj66355.workers.dev/api/webhooks/resend` and store its signing secret as `RESEND_WEBHOOK_SECRET`.

A Cloudflare `workers.dev` hostname is suitable for hosting the API, but it is not a domain you control for sender authentication.

## Campaign safeguards

- Prospect imports require documented permission and skip registered and suppressed addresses.
- Registered-member campaigns require explicit marketing opt-in.
- Campaigns must be approved before they can be queued or scheduled.
- Recipient consent and suppression are checked again immediately before each delivery.
- Unsubscribe requests suppress the address and remove its marketing consent.
- Bounces and complaints are added to the suppression table.
- Scheduled campaigns are processed in batches by the five-minute Worker Cron trigger.

Use the owner-only reconciliation panel in Email Campaign Centre to import the existing Firebase Authentication user email export in batches of up to 500. Tick the completion box only on the final batch after checking the export is complete. The Worker records this confirmation in D1; alternatively, the `REGISTERED_USER_SYNC_COMPLETE` variable can be used as a controlled override. Do not mark the directory complete until the full existing user list has been reconciled. Do not send campaigns to scraped, purchased or guessed addresses.
