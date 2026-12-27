package dev.lifestyle.notification;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.interfaces.ECPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.springframework.amqp.core.MessageBuilder;
import org.springframework.amqp.core.MessageProperties;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

/** Real tokens, Postgres, RabbitMQ and push encryption; a local stand-in plays the browser's push service. */
@SpringBootTest(properties = { "identity.cache=PT0S", "notification.delivery-delay=PT1H" })
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
class NotificationApiTest {

	static final String ISSUER = "http://auth.test/application/o/platform-web/";

	static final String AUDIENCE = "platform-web";

	static final KeyPair KEYS = rsa();

	/** Pushes received by the stand-in: "path|authorization|content-encoding|bytes". */
	static final List<String> PUSHED = new CopyOnWriteArrayList<>();

	static final AtomicInteger PORT = new AtomicInteger();

	@DynamicPropertySource
	static void fakes(DynamicPropertyRegistry registry) throws Exception {
		byte[] jwks = new JWKSet(new RSAKey.Builder((RSAPublicKey) KEYS.getPublic()).keyID("test").build()).toString().getBytes();
		HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		server.createContext("/jwks", ex -> send(ex, 200, new String(jwks)));
		server.createContext("/me", ex -> send(ex, 200, "{\"identityId\":\"" + UUID.nameUUIDFromBytes(subject(ex).getBytes()) + "\"}"));
		server.createContext("/push/", ex -> {
			byte[] body = ex.getRequestBody().readAllBytes();
			PUSHED.add(ex.getRequestURI().getPath() + "|" + ex.getRequestHeaders().getFirst("Authorization") + "|"
					+ ex.getRequestHeaders().getFirst("Content-Encoding") + "|" + body.length);
			send(ex, ex.getRequestURI().getPath().endsWith("/gone") ? 410 : 201, "");
		});
		server.start();
		PORT.set(server.getAddress().getPort());
		String base = "http://127.0.0.1:" + PORT.get();
		String[] vapid = WebPush.newKeys();
		registry.add("identity.url", () -> base);
		registry.add("notification.vapid-public", () -> vapid[0]);
		registry.add("notification.vapid-private", () -> vapid[1]);
		registry.add("notification.extra-push-host", () -> "127.0.0.1:" + PORT.get());
		registry.add("spring.security.oauth2.resourceserver.jwt.jwk-set-uri", () -> base + "/jwks");
		registry.add("spring.security.oauth2.resourceserver.jwt.issuer-uri", () -> ISSUER);
		registry.add("spring.security.oauth2.resourceserver.jwt.audiences", () -> AUDIENCE);
	}

	@Autowired
	MockMvc mvc;

	@Autowired
	JdbcClient db;

	@Autowired
	RabbitTemplate rabbit;

	@Autowired
	Notifications notifications;

	@Test
	void profileHasDefaultsAndCanBeChanged() throws Exception {
		Person p = new Person();
		mvc.perform(get("/profile")).andExpect(status().isUnauthorized());
		p.call(get("/profile")).andExpect(jsonPath("$.profile.quietFrom").value("22:00")).andExpect(jsonPath("$.profile.morning").value("08:00"))
			.andExpect(jsonPath("$.profile.topics.length()").value(4)).andExpect(jsonPath("$.vapidPublicKey").isNotEmpty());
		p.json(put("/profile"), "{\"quietFrom\":\"23:30\",\"quietTo\":\"07:00\",\"morning\":\"07:30\",\"topics\":[\"FINANCE\"],\"homeCity\":\"Plovdiv\"}")
			.andExpect(status().isNoContent());
		p.call(get("/profile")).andExpect(jsonPath("$.profile.quietFrom").value("23:30")).andExpect(jsonPath("$.profile.homeCity").value("Plovdiv"))
			.andExpect(jsonPath("$.profile.topics[0]").value("FINANCE"));
		p.json(put("/profile"), "{\"quietFrom\":\"25:00\",\"quietTo\":\"07:00\",\"morning\":\"07:30\",\"topics\":[]}").andExpect(status().isBadRequest());
		p.json(put("/profile"), "{\"quietFrom\":\"22:00\",\"quietTo\":\"07:00\",\"morning\":\"07:30\",\"topics\":[\"GAMES\"]}").andExpect(status().isBadRequest());
	}

	@Test
	void onlyRealPushServicesCanBeSubscribed() throws Exception {
		Person p = new Person();
		p.json(post("/subscriptions"), sub("https://evil.example.com/x")).andExpect(status().isBadRequest());
		p.json(post("/subscriptions"), sub("http://identity-service/internal")).andExpect(status().isBadRequest());
		p.json(post("/subscriptions"), sub(endpoint("a"))).andExpect(status().isNoContent());
		p.call(get("/profile")).andExpect(jsonPath("$.devices").value(1));
	}

	@Test
	void nudgeOutsideQuietHoursIsPushedEncryptedAndShownAsACard() throws Exception {
		Person p = new Person();
		p.never();
		String path = "/push/" + UUID.randomUUID();
		p.json(post("/subscriptions"), sub("http://127.0.0.1:" + PORT.get() + path)).andExpect(status().isNoContent());
		UUID event = UUID.randomUUID();
		p.nudge(event, "FINANCE", "Is rent paid?");
		p.nudge(event, "FINANCE", "Is rent paid?"); // delivered twice
		await(() -> PUSHED.stream().anyMatch(s -> s.startsWith(path)));
		Thread.sleep(500);
		List<String> mine = PUSHED.stream().filter(s -> s.startsWith(path)).toList();
		assertThat(mine).hasSize(1);
		String[] parts = mine.getFirst().split("\\|");
		assertThat(parts[1]).startsWith("vapid t=").contains(", k=");
		assertThat(parts[2]).isEqualTo("aes128gcm");
		assertThat(Integer.parseInt(parts[3])).isGreaterThan(86 + 16); // header + ciphertext with tag
		String cards = p.call(get("/cards")).andExpect(jsonPath("$.length()").value(1)).andExpect(jsonPath("$[0].text").value("Is rent paid?"))
			.andReturn().getResponse().getContentAsString();
		p.call(post("/cards/" + JsonPath.read(cards, "$[0].id") + "/dismiss")).andExpect(status().isNoContent());
		p.call(get("/cards")).andExpect(jsonPath("$.length()").value(0));
		new Person().call(post("/cards/" + event + "/dismiss")).andExpect(status().isNotFound());
	}

	@Test
	void topicsOffAreDroppedAndQuietHoursWaitForTheMorning() throws Exception {
		Person p = new Person();
		// Quiet from an hour ago to an hour from now (whatever the time of day): everything is held.
		java.time.LocalTime now = java.time.LocalTime.now(java.time.ZoneOffset.UTC).withSecond(0).withNano(0);
		p.json(put("/profile"), "{\"quietFrom\":\"" + now.minusHours(1) + "\",\"quietTo\":\"" + now.plusHours(1)
				+ "\",\"morning\":\"00:00\",\"topics\":[\"FINANCE\",\"TRAVEL\"],\"zone\":\"UTC\"}")
			.andExpect(status().isNoContent());
		String path = "/push/" + UUID.randomUUID();
		p.json(post("/subscriptions"), sub("http://127.0.0.1:" + PORT.get() + path)).andExpect(status().isNoContent());
		p.nudge(UUID.randomUUID(), "SHOPPING", "Time to buy: milk"); // topic off
		p.nudge(UUID.randomUUID(), "FINANCE", "Is rent paid?");
		p.nudge(UUID.randomUUID(), "TRAVEL", "Time to book Rome.");
		await(() -> db.sql("SELECT count(*) FROM notification.nudge WHERE identity_id = ?").param(p.identityId).query(Long.class).single() == 2);
		notifications.morning();
		assertThat(PUSHED.stream().filter(s -> s.startsWith(path))).isEmpty();
		// Quiet hours over: the morning message carries both.
		p.never();
		notifications.morning();
		notifications.morning();
		assertThat(PUSHED.stream().filter(s -> s.startsWith(path))).hasSize(1);
		p.call(get("/cards")).andExpect(jsonPath("$.length()").value(2));
	}

	@Test
	void aNudgeWithTheSameKeyReplacesTheCardAndOneWithoutTextTakesItAway() throws Exception {
		Person p = new Person();
		p.never();
		p.nudge(UUID.randomUUID(), "SHOPPING", "Time to buy: milk, bread", "due:today");
		await(() -> db.sql("SELECT count(*) FROM notification.nudge WHERE identity_id = ?").param(p.identityId).query(Long.class).single() == 1);
		p.nudge(UUID.randomUUID(), "SHOPPING", "Time to buy: bread", "due:today");
		await(() -> db.sql("SELECT count(*) FROM notification.nudge WHERE identity_id = ?").param(p.identityId).query(Long.class).single() == 2);
		p.call(get("/cards")).andExpect(jsonPath("$.length()").value(1)).andExpect(jsonPath("$[0].text").value("Time to buy: bread"));
		p.nudge(UUID.randomUUID(), "SHOPPING", null, "due:today");
		await(() -> db.sql("SELECT count(*) FROM notification.nudge WHERE identity_id = ? AND dismissed_at IS NULL").param(p.identityId)
			.query(Long.class).single() == 0);
		p.call(get("/cards")).andExpect(jsonPath("$.length()").value(0));
	}

	@Test
	void devicesThePushServiceForgotAreRemoved() throws Exception {
		Person p = new Person();
		p.never();
		p.json(post("/subscriptions"), sub("http://127.0.0.1:" + PORT.get() + "/push/" + UUID.randomUUID() + "/gone")).andExpect(status().isNoContent());
		p.call(post("/test")).andExpect(jsonPath("$.devices").value(0));
		p.call(get("/profile")).andExpect(jsonPath("$.devices").value(0));
	}

	@Test
	void identityDeletedRemovesEverything() throws Exception {
		Person p = new Person();
		p.never();
		p.json(post("/subscriptions"), sub(endpoint("del"))).andExpect(status().isNoContent());
		rabbit.send("identity", "identity.deleted.v1", MessageBuilder.withBody(("{\"identityId\":\"" + p.identityId + "\"}").getBytes())
			.setContentType(MessageProperties.CONTENT_TYPE_JSON).build());
		await(() -> db.sql("SELECT count(*) FROM notification.profile WHERE identity_id = ?").param(p.identityId).query(Long.class).single() == 0
				&& db.sql("SELECT count(*) FROM notification.subscription WHERE identity_id = ?").param(p.identityId).query(Long.class).single() == 0);
	}

	@Test
	void quietHoursCrossMidnight() {
		var p = new Notifications.Profile("22:00", "08:00", "08:00", List.of(), null, "UTC");
		assertThat(Notifications.quiet(p, Instant.parse("2027-01-01T23:00:00Z"))).isTrue();
		assertThat(Notifications.quiet(p, Instant.parse("2027-01-01T07:59:00Z"))).isTrue();
		assertThat(Notifications.quiet(p, Instant.parse("2027-01-01T08:00:00Z"))).isFalse();
		assertThat(Notifications.safeUrl("https://evil.example.com")).isEqualTo("/");
		assertThat(Notifications.safeUrl("//evil.example.com")).isEqualTo("/");
		assertThat(Notifications.safeUrl("/finance")).isEqualTo("/finance");
	}

	// --- helpers ------------------------------------------------------------------------------------------------

	private class Person {

		final String subject = UUID.randomUUID().toString();

		final UUID identityId = UUID.nameUUIDFromBytes(subject.getBytes());

		ResultActions call(MockHttpServletRequestBuilder request) throws Exception {
			return mvc.perform(request.header("Authorization", "Bearer " + token(subject)));
		}

		ResultActions json(MockHttpServletRequestBuilder request, String body) throws Exception {
			return call(request.contentType(MediaType.APPLICATION_JSON).content(body));
		}

		/** No quiet hours at all, morning at midnight. */
		void never() throws Exception {
			json(put("/profile"), "{\"quietFrom\":\"00:00\",\"quietTo\":\"00:00\",\"morning\":\"00:00\",\"topics\":[\"FOOD\",\"SHOPPING\",\"FINANCE\",\"TRAVEL\"],\"zone\":\"UTC\"}")
				.andExpect(status().isNoContent());
		}

		void nudge(UUID eventId, String topic, String text) {
			nudge(eventId, topic, text, null);
		}

		void nudge(UUID eventId, String topic, String text, String key) {
			String body = "{\"eventId\":\"" + eventId + "\",\"type\":\"nudge.ready\",\"version\":1,\"identityId\":\"" + identityId
					+ "\",\"data\":{\"recipient\":\"" + identityId + "\",\"text\":" + (text == null ? "null" : "\"" + text + "\"")
					+ ",\"topic\":\"" + topic + "\",\"expiresAt\":\"" + Instant.now().plusSeconds(3600) + "\",\"url\":\"/finance\""
					+ (key == null ? "" : ",\"key\":\"" + key + "\"") + "}}";
			rabbit.send("finance", "nudge.ready.v1", MessageBuilder.withBody(body.getBytes(StandardCharsets.UTF_8))
				.setContentType(MessageProperties.CONTENT_TYPE_JSON).build());
		}

	}

	/** A browser-like subscription: a real P-256 key and a 16-byte auth secret. */
	static String sub(String endpoint) throws Exception {
		KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
		g.initialize(new ECGenParameterSpec("secp256r1"));
		String p256dh = Base64.getUrlEncoder().withoutPadding().encodeToString(WebPush.encode((ECPublicKey) g.generateKeyPair().getPublic()));
		String auth = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[16]);
		return "{\"endpoint\":\"" + endpoint + "\",\"keys\":{\"p256dh\":\"" + p256dh + "\",\"auth\":\"" + auth + "\"}}";
	}

	static String endpoint(String name) {
		return "https://fcm.googleapis.com/fcm/send/" + name + UUID.randomUUID();
	}

	interface Check {

		boolean ok() throws Exception;

	}

	static void await(Check check) throws Exception {
		Instant until = Instant.now().plus(Duration.ofSeconds(10));
		while (Instant.now().isBefore(until)) {
			if (check.ok()) {
				return;
			}
			Thread.sleep(100);
		}
		throw new AssertionError("timed out");
	}

	static String subject(HttpExchange ex) {
		try {
			return SignedJWT.parse(ex.getRequestHeaders().getFirst("Authorization").substring(7)).getJWTClaimsSet().getSubject();
		}
		catch (Exception e) {
			return "";
		}
	}

	static void send(HttpExchange ex, int status, String body) throws java.io.IOException {
		byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
		ex.getResponseHeaders().add("Content-Type", "application/json");
		ex.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
		if (bytes.length > 0) {
			ex.getResponseBody().write(bytes);
		}
		ex.close();
	}

	static String token(String subject) throws Exception {
		JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(ISSUER).audience(AUDIENCE).subject(subject).claim("scope", "openid")
			.issueTime(new Date()).expirationTime(Date.from(Instant.now().plusSeconds(300))).build();
		SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("test").build(), claims);
		jwt.sign(new RSASSASigner((RSAPrivateKey) KEYS.getPrivate()));
		return jwt.serialize();
	}

	static KeyPair rsa() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
			generator.initialize(2048);
			return generator.generateKeyPair();
		}
		catch (Exception e) {
			throw new IllegalStateException(e);
		}
	}

}
