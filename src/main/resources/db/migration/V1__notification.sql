-- How each person wants to be told (Profile page); a person without a row has the defaults.
CREATE TABLE notification.profile (
    identity_id uuid PRIMARY KEY,
    quiet_from  time NOT NULL DEFAULT '22:00',
    quiet_to    time NOT NULL DEFAULT '08:00',
    morning     time NOT NULL DEFAULT '08:00',
    topics      text[] NOT NULL DEFAULT '{FOOD,SHOPPING,FINANCE,TRAVEL}',
    home_city   text CHECK (length(home_city) <= 100),
    zone        text NOT NULL DEFAULT 'Europe/Sofia'
);

-- One row per device that allowed notifications (the browser's push subscription).
CREATE TABLE notification.subscription (
    subscription_id uuid PRIMARY KEY DEFAULT uuidv7(),
    identity_id     uuid NOT NULL,
    endpoint        text NOT NULL UNIQUE,
    p256dh          text NOT NULL,
    auth            text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX subscription_by_person ON notification.subscription (identity_id);

-- A nudge from a service (nudge.ready, ADR-022), id = the event id (a repeated event is stored once).
-- held: arrived in quiet hours, pushed with the morning message. Shown as a Hub card until dismissed or expired.
CREATE TABLE notification.nudge (
    nudge_id     uuid PRIMARY KEY,
    identity_id  uuid NOT NULL,
    topic        text NOT NULL,
    text         text NOT NULL CHECK (length(text) <= 500),
    url          text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    held         boolean NOT NULL DEFAULT false,
    pushed_at    timestamptz,
    dismissed_at timestamptz
);
CREATE INDEX nudge_by_person ON notification.nudge (identity_id, created_at DESC);
