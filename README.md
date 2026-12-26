# notification-service

## 1. Purpose and responsibility

Delivers the platform's nudges (ADR-022): every service publishes `nudge.ready` (`{recipient, text, topic, expiresAt, url}`); this service keeps them as Hub cards and sends them as Web Push to the person's devices — never in their quiet hours (held for the morning message), only for the topics they keep on.

## 2. Repository classification

**Service/API** (`REP-CLS-01`).

## 3. Technology/runtime prerequisites

Java 25, Spring Boot 4.2, Gradle (wrapper), PostgreSQL 18+, RabbitMQ 4. Web Push with the JDK only (RFC 8291 + RFC 8292).

## 4. Local setup

```
./gradlew build
```

## 5–6. Run and canonical commands

As travel-service: `./gradlew bootRun`, `./gradlew test` (needs Docker), `./gradlew bootJar`, `docker build -t notification-service .`.

## 7. Configuration contract

`SPRING_DATASOURCE_*`, `SPRING_RABBITMQ_*`, `SPRING_SECURITY_OAUTH2_RESOURCESERVER_JWT_*`, `IDENTITY_SERVICE_URL`; `VAPID_PUBLIC` / `VAPID_PRIVATE` (base64url raw P-256 point / scalar; without them push is off and nudges are Hub cards only), `VAPID_SUBJECT` (`mailto:` contact sent to push services).

## 8. Main system boundaries and owned interfaces

| Endpoint | Answer |
|---|---|
| `GET /profile` | `{profile: {quietFrom, quietTo, morning, topics, homeCity, zone}, vapidPublicKey, devices}` |
| `PUT /profile` | save (times HH:MM; topics FOOD, SHOPPING, FINANCE, TRAVEL) |
| `POST /subscriptions` `{endpoint, keys}` / `DELETE /subscriptions` `{endpoint}` | this device on/off (browser push services only) |
| `GET /cards`, `POST /cards/{id}/dismiss` | Hub cards |
| `POST /test` | a test push to all of the person's devices |

Events: consumes `nudge.ready.v1` from the `shopping`, `finance` and `travel` exchanges (queue `notification.nudge-ready`) and `identity.deleted.v1`. Reached through `api-gateway` (`/api/notifications/**`). Owns the `notification` database.

## 9–12

ADR-020, ADR-022, ADR-023. CI as the other services. Runbook: a nudge in `notification.nudge-ready.dlq` failed 5 times. No deviations.
