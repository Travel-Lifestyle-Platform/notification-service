package dev.lifestyle.notification;

import java.nio.charset.StandardCharsets;
import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.format.DateTimeParseException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import tools.jackson.databind.json.JsonMapper;

/**
 * The one place that delivers nudges (ADR-022): services say what is worth knowing, this decides when and how — never
 * in quiet hours, only for topics the person keeps on, as a Web Push to their devices and a Hub card.
 */
@Service
class Notifications {

	static final Set<String> TOPICS = Set.of("FOOD", "SHOPPING", "FINANCE", "TRAVEL");

	record Profile(String quietFrom, String quietTo, String morning, List<String> topics, String homeCity, String zone) {
	}

	record Card(UUID id, String topic, String text, String url, Instant createdAt) {
	}

	record Subscription(String endpoint, Keys keys) {
	}

	record Keys(String p256dh, String auth) {
	}

	/** {@code nudge.ready} data (ADR-022/023). */
	record Nudge(UUID recipient, String text, String topic, Instant expiresAt, String url, String key) {
	}

	private static final Logger log = LoggerFactory.getLogger(Notifications.class);

	private final JdbcClient db;

	private final WebPush push;

	private final JsonMapper json;

	private final Clock clock;

	Notifications(JdbcClient db, WebPush push, JsonMapper json, Clock clock) {
		this.db = db;
		this.push = push;
		this.json = json;
		this.clock = clock;
	}

	// --- profile ------------------------------------------------------------------------------------------------

	Profile profile(UUID identityId) {
		return db.sql("SELECT quiet_from, quiet_to, morning, topics, home_city, zone FROM notification.profile WHERE identity_id = ?")
			.param(identityId).query(this::profileRow).optional()
			.orElse(new Profile("22:00", "08:00", "08:00", List.of("FOOD", "SHOPPING", "FINANCE", "TRAVEL"), null, "Europe/Sofia"));
	}

	void saveProfile(UUID identityId, Profile p) {
		LocalTime from = time(p.quietFrom(), "quiet hours start");
		LocalTime to = time(p.quietTo(), "quiet hours end");
		LocalTime morning = time(p.morning(), "morning message");
		List<String> topics = p.topics() == null ? List.of() : p.topics();
		if (!TOPICS.containsAll(topics)) {
			throw new IllegalArgumentException("Unknown topic.");
		}
		String city = p.homeCity() == null || p.homeCity().isBlank() ? null : p.homeCity().trim();
		if (city != null && city.length() > 100) {
			throw new IllegalArgumentException("A city name has up to 100 characters.");
		}
		String zone = p.zone() == null ? "Europe/Sofia" : p.zone();
		try {
			ZoneId.of(zone);
		}
		catch (Exception e) {
			throw new IllegalArgumentException("Unknown time zone.");
		}
		db.sql("""
				INSERT INTO notification.profile (identity_id, quiet_from, quiet_to, morning, topics, home_city, zone)
				VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (identity_id) DO UPDATE SET quiet_from = excluded.quiet_from, quiet_to = excluded.quiet_to,
				morning = excluded.morning, topics = excluded.topics, home_city = excluded.home_city, zone = excluded.zone
				""").params(identityId, from, to, morning, topics.toArray(String[]::new), city, zone).update();
	}

	// --- devices ------------------------------------------------------------------------------------------------

	void subscribe(UUID identityId, Subscription s) {
		if (s == null || s.endpoint() == null || s.keys() == null || s.keys().p256dh() == null || s.keys().auth() == null
				|| !push.allowed(s.endpoint()) || s.endpoint().length() > 2000) {
			throw new IllegalArgumentException("This browser's push subscription is not one we can use.");
		}
		db.sql("""
				INSERT INTO notification.subscription (identity_id, endpoint, p256dh, auth) VALUES (?, ?, ?, ?)
				ON CONFLICT (endpoint) DO UPDATE SET identity_id = excluded.identity_id, p256dh = excluded.p256dh, auth = excluded.auth
				""").params(identityId, s.endpoint(), s.keys().p256dh(), s.keys().auth()).update();
	}

	void unsubscribe(UUID identityId, String endpoint) {
		db.sql("DELETE FROM notification.subscription WHERE identity_id = ? AND endpoint = ?").params(identityId, endpoint).update();
	}

	int devices(UUID identityId) {
		return db.sql("SELECT count(*) FROM notification.subscription WHERE identity_id = ?").param(identityId).query(Integer.class).single();
	}

	// --- nudges -------------------------------------------------------------------------------------------------

	/**
	 * A nudge arrives: dropped if its topic is off; held in quiet hours; otherwise pushed now. Repeated events change nothing.
	 * With a key it replaces the person's earlier card with that key; with a key and no text it only takes that card away.
	 */
	@Transactional
	void receive(UUID eventId, Nudge n) {
		boolean withdraw = n.key() != null && (n.text() == null || n.text().isBlank());
		if (n.recipient() == null || (n.text() == null && !withdraw) || n.topic() == null || !TOPICS.contains(n.topic())
				|| (n.key() != null && n.key().length() > 200)) {
			throw new IllegalArgumentException("not a nudge");
		}
		if (n.key() != null) {
			db.sql("UPDATE notification.nudge SET dismissed_at = now() WHERE identity_id = ? AND nudge_key = ? AND dismissed_at IS NULL AND nudge_id <> ?")
				.params(n.recipient(), n.key(), eventId).update();
		}
		if (withdraw) {
			return;
		}
		Profile p = profile(n.recipient());
		if (!p.topics().contains(n.topic())) {
			return;
		}
		Instant expires = n.expiresAt() != null ? n.expiresAt() : clock.instant().plusSeconds(86_400);
		if (!expires.isAfter(clock.instant())) {
			return;
		}
		boolean quiet = quiet(p, clock.instant());
		String text = n.text().length() > 500 ? n.text().substring(0, 500) : n.text();
		int fresh = db.sql("""
				INSERT INTO notification.nudge (nudge_id, identity_id, topic, text, url, expires_at, held, nudge_key)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
				""").params(eventId, n.recipient(), n.topic(), text, safeUrl(n.url()), java.sql.Timestamp.from(expires), quiet, n.key()).update();
		if (fresh == 1 && !quiet) {
			pushTo(n.recipient(), title(n.topic()), text, safeUrl(n.url()));
			db.sql("UPDATE notification.nudge SET pushed_at = now() WHERE nudge_id = ?").param(eventId).update();
		}
	}

	/** Every minute: nudges held through quiet hours go out together once it is morning for that person. */
	@Scheduled(fixedDelayString = "${notification.delivery-delay}")
	void morning() {
		List<UUID> people = db.sql("SELECT DISTINCT identity_id FROM notification.nudge WHERE held AND pushed_at IS NULL AND expires_at > now()")
			.query(UUID.class).list();
		for (UUID person : people) {
			Profile p = profile(person);
			LocalTime now = LocalTime.ofInstant(clock.instant(), ZoneId.of(p.zone()));
			if (quiet(p, clock.instant()) || now.isBefore(LocalTime.parse(p.morning()))) {
				continue;
			}
			List<String> texts = db.sql("SELECT text FROM notification.nudge WHERE identity_id = ? AND held AND pushed_at IS NULL AND expires_at > now() ORDER BY created_at")
				.param(person).query(String.class).list();
			String body = texts.size() == 1 ? texts.getFirst() : texts.size() + " things for today: " + String.join(" · ", texts);
			pushTo(person, "Good morning", body, "/");
			db.sql("UPDATE notification.nudge SET pushed_at = now() WHERE identity_id = ? AND held AND pushed_at IS NULL").param(person).update();
		}
	}

	List<Card> cards(UUID identityId) {
		return db.sql("""
				SELECT nudge_id, topic, text, url, created_at FROM notification.nudge
				WHERE identity_id = ? AND dismissed_at IS NULL AND expires_at > now() ORDER BY created_at DESC LIMIT 20
				""").param(identityId)
			.query((rs, n) -> new Card(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4),
				rs.getTimestamp(5).toInstant())).list();
	}

	void dismiss(UUID identityId, UUID id) {
		if (db.sql("UPDATE notification.nudge SET dismissed_at = now() WHERE identity_id = ? AND nudge_id = ?").params(identityId, id).update() == 0) {
			throw new Errors.NotFound();
		}
	}

	/** "Send me a test": how a notification will look, on every device of this person. */
	int test(UUID identityId) {
		return pushTo(identityId, "Lifestyle Platform", "Notifications work on this device.", "/profile");
	}

	@Transactional
	void deleteAll(UUID identityId) {
		for (String table : List.of("nudge", "subscription", "profile")) {
			db.sql("DELETE FROM notification." + table + " WHERE identity_id = ?").param(identityId).update();
		}
	}

	// --- helpers ------------------------------------------------------------------------------------------------

	/** Quiet hours may cross midnight (22:00–08:00). */
	static boolean quiet(Profile p, Instant at) {
		LocalTime now = LocalTime.ofInstant(at, ZoneId.of(p.zone()));
		LocalTime from = LocalTime.parse(p.quietFrom());
		LocalTime to = LocalTime.parse(p.quietTo());
		if (from.equals(to)) {
			return false;
		}
		return from.isBefore(to) ? !now.isBefore(from) && now.isBefore(to) : !now.isBefore(from) || now.isBefore(to);
	}

	/** Pushes to every device; devices the push service no longer knows are forgotten. Returns how many accepted it. */
	private int pushTo(UUID identityId, String title, String body, String url) {
		if (!push.enabled()) {
			return 0;
		}
		Map<String, Object> message = new LinkedHashMap<>();
		message.put("title", title);
		message.put("body", body);
		message.put("url", url == null ? "/" : url);
		byte[] payload = json.writeValueAsString(message).getBytes(StandardCharsets.UTF_8);
		int sent = 0;
		for (var s : db.sql("SELECT endpoint, p256dh, auth FROM notification.subscription WHERE identity_id = ?").param(identityId)
			.query((rs, n) -> new String[] { rs.getString(1), rs.getString(2), rs.getString(3) }).list()) {
			try {
				WebPush.Sent answer = push.send(s[0], s[1], s[2], payload);
				if (answer.gone()) {
					db.sql("DELETE FROM notification.subscription WHERE endpoint = ?").param(s[0]).update();
				}
				else if (answer.status() < 300) {
					sent++;
				}
				else {
					log.warn("push refused: HTTP {}", answer.status());
				}
			}
			catch (Exception e) {
				log.warn("push failed: {}", e.toString());
			}
		}
		return sent;
	}

	/** Only links inside the app: a nudge cannot send anyone elsewhere. */
	static String safeUrl(String url) {
		return url != null && url.startsWith("/") && !url.startsWith("//") && url.length() <= 200 ? url : "/";
	}

	private static String title(String topic) {
		return switch (topic) {
			case "FOOD" -> "Food";
			case "SHOPPING" -> "Shopping";
			case "FINANCE" -> "Finance";
			default -> "Travel";
		};
	}

	private static LocalTime time(String value, String what) {
		try {
			return LocalTime.parse(value);
		}
		catch (DateTimeParseException | NullPointerException e) {
			throw new IllegalArgumentException("Give the " + what + " as HH:MM.");
		}
	}

	private Profile profileRow(ResultSet rs, int n) throws SQLException {
		Array topics = rs.getArray(4);
		return new Profile(rs.getTime(1).toLocalTime().toString(), rs.getTime(2).toLocalTime().toString(), rs.getTime(3).toLocalTime().toString(),
			Arrays.asList((String[]) topics.getArray()), rs.getString(5), rs.getString(6));
	}

}
