# CLAUDE.md

Purpose: **Notifications** (Platform) — the one place that delivers nudges (ADR-022): consumes `nudge.ready` from every service, applies each person's quiet hours and topics, sends Web Push to their devices and keeps Hub cards.

Classification: Service/API (`REP-CLS-01`). Java 25 + Spring Boot (ADR-002).

Canonical commands: `./gradlew test`, `./gradlew build`; `docker build -t notification-service .`. Tests need Docker.

Governed by: `000_ENGINEERING_PLAYBOOK.md`, `020_REPOSITORY_STANDARD.md`; project ADR-020 (Web Push), ADR-022, ADR-023.

Constraints and hazards:

- Public repository — VAPID keys only in the `notification-vapid` Secret.
- Web Push crypto is our own code (`WebPush`, JDK only) and must keep passing RFC 8291's example (`WebPushTest`); change it only with that test green.
- The server POSTs to subscription endpoints: only browser push services are accepted (no SSRF); nudge links stay inside the app (`safeUrl`).
- Nothing is pushed in quiet hours; held nudges go out with the morning message. Topics off = dropped.
- Services decide *what*, this decides *when and how*; never product logic here.
