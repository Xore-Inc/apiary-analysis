# auth-events-worker (#3592, #3587 phase E group 2)

`hp-auth-events-worker` from the Compose project `auth-events-worker` as a stack
pinned to the homeserver (`node.labels.sensor == true`). It runs the GHCR build
of `auth-events-worker/` by digest. It writes `auth-failure-events` through
`elasticsearch:9200` on the `apiary-es` overlay, and it polls Keycloak as
`keycloak:8080` on the overlay `keycloak_egress`, which the Keycloak stack owns.
Only this service joins it, so Keycloak is not updated.

## Secrets (once, from stdin, never on a command line)

On the homeserver:

```bash
sudo sed -n 's/^AUTH_EVENTS_ES_PASSWORD=//p' /var/dockge/stacks/auth-events-worker/.env | tr -d '\n' | docker secret create auth-events-worker_es_password_v1 -
sudo cat /var/dockge/stacks/auth-events-worker-secrets/client-secret | docker secret create auth-events-worker_client_secret_v1 -
```

## Progress

The worker reads failed sign-ins in time windows, oldest first. A window is
confirmed when Keycloak's answer holds all of it and Elasticsearch has
acknowledged every event; only then does `last_time_ms` in
`auth-events-worker-state/_doc/checkpoint` move to its end. Every poll reads
the ten minutes before it again (`AUTH_EVENTS_OVERLAP_SECONDS`) for events that
appear late, once, also when it takes several cycles. `next_ms` in the same
document is the place inside that stretch, so a worker that is restarted often
still gets through it; to have everything after a time read again, write a
document with only `last_time_ms`. The event id is the document id, so nothing
is stored twice.

`auth-events-worker-state/_doc/progress` holds totals since the worker started:

| Field | Meaning |
|---|---|
| `last_contact_at` | Keycloak last answered |
| `confirmed_until` | every event up to here is stored |
| `oldest_unconfirmed_age_seconds` | how far that is behind; above a few minutes while `last_contact_at` is new, the worker reads but cannot store |
| `complete` | the last cycle got up to the present |
| `events_stored_total`, `events_already_stored_total` | new events, and events read again |
| `events_reduced_total` | Elasticsearch refused the whole event; its time, id, type and realm are stored with `reduced: true` |
| `events_retried_total`, `events_unconfirmed_total` | items sent again, and items given up for that cycle (the next one reads them again) |

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](https://github.com/Xore-Inc/APIARY/blob/main/docs/BACKEND-DEPLOY.md),
"Rollback".
