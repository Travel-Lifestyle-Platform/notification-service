package dev.lifestyle.notification;

import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Web Push with the JDK only: message encryption per RFC 8291 (aes128gcm) and the server's VAPID signature per
 * RFC 8292. Checked against RFC 8291's own example (WebPushTest). Without keys configured, push is off and nudges are
 * Hub cards only.
 */
@Component
class WebPush {

	/** The push service's answer: 404/410 mean the subscription is gone and should be deleted. */
	record Sent(int status) {

		boolean gone() {
			return status == 404 || status == 410;
		}

	}

	// Push services of the browsers; anything else is refused at subscribe time (the server would POST there).
	private static final Set<String> PUSH_HOSTS = Set.of("fcm.googleapis.com", "updates.push.services.mozilla.com", "web.push.apple.com");

	private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

	private static final Base64.Decoder D64 = Base64.getUrlDecoder();

	private static final ECParameterSpec P256 = p256();

	private final SecureRandom random = new SecureRandom();

	private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

	private final String publicKey;

	private final ECPrivateKey privateKey;

	private final String subject;

	private final String extraHost;

	WebPush(@Value("${notification.vapid-public:}") String publicKey, @Value("${notification.vapid-private:}") String privateKey,
			@Value("${notification.vapid-subject}") String subject) {
		this(publicKey, privateKey, subject, "");
	}

	/** {@code extraHost}: tests only — a local stand-in push service ("127.0.0.1:port"), plain http allowed for it. */
	@org.springframework.beans.factory.annotation.Autowired
	WebPush(@Value("${notification.vapid-public:}") String publicKey, @Value("${notification.vapid-private:}") String privateKey,
			@Value("${notification.vapid-subject}") String subject, @Value("${notification.extra-push-host:}") String extraHost) {
		this.publicKey = publicKey;
		this.privateKey = privateKey.isBlank() ? null : privateKey(D64.decode(privateKey));
		this.subject = subject;
		this.extraHost = extraHost;
	}

	boolean enabled() {
		return privateKey != null && !publicKey.isBlank();
	}

	String publicKey() {
		return publicKey;
	}

	boolean allowed(String endpoint) {
		try {
			URI uri = URI.create(endpoint);
			if (!extraHost.isBlank() && extraHost.equals(uri.getHost() + ":" + uri.getPort())) {
				return true;
			}
		}
		catch (IllegalArgumentException e) {
			return false;
		}
		return allowedEndpoint(endpoint);
	}

	static boolean allowedEndpoint(String endpoint) {
		try {
			URI uri = URI.create(endpoint);
			String host = uri.getHost();
			return "https".equals(uri.getScheme()) && host != null
					&& (PUSH_HOSTS.contains(host) || host.endsWith(".push.apple.com") || host.endsWith(".notify.windows.com"));
		}
		catch (IllegalArgumentException e) {
			return false;
		}
	}

	Sent send(String endpoint, String p256dh, String auth, byte[] payload) throws Exception {
		byte[] body = encrypt(D64.decode(p256dh), D64.decode(auth), payload, ephemeral(), salt());
		URI uri = URI.create(endpoint);
		HttpRequest request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(15))
			.header("Authorization", "vapid t=" + vapid(uri.getScheme() + "://" + uri.getHost()) + ", k=" + publicKey)
			.header("Content-Encoding", "aes128gcm").header("Content-Type", "application/octet-stream").header("TTL", "86400")
			.header("Urgency", "normal").POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
		return new Sent(http.send(request, HttpResponse.BodyHandlers.discarding()).statusCode());
	}

	/** RFC 8292: a short ES256 JWT for the push service's origin. */
	String vapid(String audience) throws GeneralSecurityException {
		String header = B64.encodeToString("{\"typ\":\"JWT\",\"alg\":\"ES256\"}".getBytes(StandardCharsets.UTF_8));
		String claims = B64.encodeToString(("{\"aud\":\"" + audience + "\",\"exp\":" + Instant.now().plusSeconds(12 * 3600).getEpochSecond()
				+ ",\"sub\":\"" + subject + "\"}").getBytes(StandardCharsets.UTF_8));
		Signature signer = Signature.getInstance("SHA256withECDSAinP1363Format");
		signer.initSign(privateKey);
		signer.update((header + "." + claims).getBytes(StandardCharsets.US_ASCII));
		return header + "." + claims + "." + B64.encodeToString(signer.sign());
	}

	/**
	 * RFC 8291 section 3: ECDH with the browser's key, HKDF with its auth secret, one aes128gcm record (RFC 8188) whose
	 * header carries the salt and our ephemeral public key.
	 */
	static byte[] encrypt(byte[] uaPublic, byte[] authSecret, byte[] plaintext, KeyPair as, byte[] salt) throws GeneralSecurityException {
		byte[] asPublic = encode((ECPublicKey) as.getPublic());
		KeyAgreement ecdh = KeyAgreement.getInstance("ECDH");
		ecdh.init(as.getPrivate());
		ecdh.doPhase(publicKey(uaPublic), true);
		byte[] ecdhSecret = ecdh.generateSecret();

		byte[] prkKey = hmac(authSecret, ecdhSecret);
		byte[] keyInfo = concat("WebPush: info\0".getBytes(StandardCharsets.US_ASCII), uaPublic, asPublic);
		byte[] ikm = hmac(prkKey, concat(keyInfo, new byte[] { 1 }));
		byte[] prk = hmac(salt, ikm);
		byte[] cek = Arrays.copyOf(hmac(prk, "Content-Encoding: aes128gcm\0\1".getBytes(StandardCharsets.US_ASCII)), 16);
		byte[] nonce = Arrays.copyOf(hmac(prk, "Content-Encoding: nonce\0\1".getBytes(StandardCharsets.US_ASCII)), 12);

		Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
		aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(cek, "AES"), new GCMParameterSpec(128, nonce));
		byte[] ciphertext = aes.doFinal(concat(plaintext, new byte[] { 2 })); // 0x02: last record

		return ByteBuffer.allocate(16 + 4 + 1 + asPublic.length + ciphertext.length).put(salt).putInt(4096).put((byte) asPublic.length)
			.put(asPublic).put(ciphertext).array();
	}

	/** A new pair of VAPID keys, base64url: {public (65-byte point), private (32 bytes)}. */
	static String[] newKeys() throws GeneralSecurityException {
		KeyPair pair = ephemeralStatic();
		byte[] d = ((ECPrivateKey) pair.getPrivate()).getS().toByteArray();
		byte[] raw = new byte[32];
		System.arraycopy(d, Math.max(0, d.length - 32), raw, Math.max(0, 32 - d.length), Math.min(32, d.length));
		return new String[] { B64.encodeToString(encode((ECPublicKey) pair.getPublic())), B64.encodeToString(raw) };
	}

	static byte[] encode(ECPublicKey key) {
		byte[] out = new byte[65];
		out[0] = 4;
		fixed(key.getW().getAffineX(), out, 1);
		fixed(key.getW().getAffineY(), out, 33);
		return out;
	}

	static ECPublicKey publicKey(byte[] point) throws GeneralSecurityException {
		if (point.length != 65 || point[0] != 4) {
			throw new GeneralSecurityException("not an uncompressed P-256 point");
		}
		ECPoint w = new ECPoint(new BigInteger(1, Arrays.copyOfRange(point, 1, 33)), new BigInteger(1, Arrays.copyOfRange(point, 33, 65)));
		return (ECPublicKey) KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(w, P256));
	}

	static ECPrivateKey privateKey(byte[] d) {
		try {
			return (ECPrivateKey) KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(new BigInteger(1, d), P256));
		}
		catch (GeneralSecurityException e) {
			throw new IllegalStateException("bad VAPID private key", e);
		}
	}

	private KeyPair ephemeral() throws GeneralSecurityException {
		return ephemeralStatic();
	}

	private static KeyPair ephemeralStatic() throws GeneralSecurityException {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp256r1"));
		return generator.generateKeyPair();
	}

	private byte[] salt() {
		byte[] salt = new byte[16];
		random.nextBytes(salt);
		return salt;
	}

	private static void fixed(BigInteger value, byte[] out, int offset) {
		byte[] b = value.toByteArray();
		int len = Math.min(b.length, 32);
		System.arraycopy(b, b.length - len, out, offset + 32 - len, len);
	}

	private static byte[] hmac(byte[] key, byte[] data) throws GeneralSecurityException {
		Mac mac = Mac.getInstance("HmacSHA256");
		mac.init(new SecretKeySpec(key, "HmacSHA256"));
		return mac.doFinal(data);
	}

	private static byte[] concat(byte[]... parts) {
		int length = 0;
		for (byte[] p : parts) {
			length += p.length;
		}
		ByteBuffer buffer = ByteBuffer.allocate(length);
		for (byte[] p : parts) {
			buffer.put(p);
		}
		return buffer.array();
	}

	private static ECParameterSpec p256() {
		try {
			AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
			parameters.init(new ECGenParameterSpec("secp256r1"));
			return parameters.getParameterSpec(ECParameterSpec.class);
		}
		catch (GeneralSecurityException e) {
			throw new IllegalStateException(e);
		}
	}

}
