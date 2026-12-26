package dev.lifestyle.notification;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.Signature;
import java.util.Base64;

import org.junit.jupiter.api.Test;

/** RFC 8291 Appendix A, value for value: our encryption must produce exactly the RFC's message. */
class WebPushTest {

	static byte[] b64(String s) {
		return Base64.getUrlDecoder().decode(s.replace(" ", ""));
	}

	@Test
	void encryptsExactlyLikeTheRfcExample() throws Exception {
		byte[] asPublic = b64("BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8");
		KeyPair as = new KeyPair(WebPush.publicKey(asPublic), WebPush.privateKey(b64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")));
		byte[] uaPublic = b64("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4");
		byte[] body = WebPush.encrypt(uaPublic, b64("BTBZMqHH6r4Tts7J_aSIgg"), b64("V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24"), as,
			b64("DGv6ra1nlYgDCS1FRnbzlw"));
		byte[] expected = concat(
			b64("DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"),
			b64("8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ"));
		assertArrayEquals(expected, body);
		assertArrayEquals(asPublic, WebPush.encode(WebPush.publicKey(asPublic)));
	}

	@Test
	void vapidTokenIsSignedWithOurKey() throws Exception {
		String[] keys = WebPush.newKeys();
		WebPush push = new WebPush(keys[0], keys[1], "mailto:owner@example.com");
		assertTrue(push.enabled());
		String jwt = push.vapid("https://fcm.googleapis.com");
		String[] parts = jwt.split("\\.");
		assertEquals(3, parts.length);
		String claims = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
		assertTrue(claims.contains("\"aud\":\"https://fcm.googleapis.com\"") && claims.contains("\"sub\":\"mailto:owner@example.com\""));
		Signature verify = Signature.getInstance("SHA256withECDSAinP1363Format");
		verify.initVerify(WebPush.publicKey(Base64.getUrlDecoder().decode(keys[0])));
		verify.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
		assertTrue(verify.verify(Base64.getUrlDecoder().decode(parts[2])));
		assertFalse(new WebPush("", "", "mailto:x@example.com").enabled());
	}

	@Test
	void onlyBrowserPushServicesAreAccepted() {
		assertTrue(WebPush.allowedEndpoint("https://fcm.googleapis.com/fcm/send/abc"));
		assertTrue(WebPush.allowedEndpoint("https://web.push.apple.com/QGx"));
		assertTrue(WebPush.allowedEndpoint("https://updates.push.services.mozilla.com/wpush/v2/x"));
		assertFalse(WebPush.allowedEndpoint("http://fcm.googleapis.com/fcm/send/abc"));
		assertFalse(WebPush.allowedEndpoint("https://identity-service/internal"));
		assertFalse(WebPush.allowedEndpoint("https://evil.example.com/fcm.googleapis.com"));
	}

	private static byte[] concat(byte[] a, byte[] b) {
		byte[] out = new byte[a.length + b.length];
		System.arraycopy(a, 0, out, 0, a.length);
		System.arraycopy(b, 0, out, a.length, b.length);
		return out;
	}

}
