package dev.lifestyle.notification;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
class NotificationController {

	record Endpoint(String endpoint) {
	}

	private final Notifications notifications;

	private final WebPush push;

	private final People people;

	NotificationController(Notifications notifications, WebPush push, People people) {
		this.notifications = notifications;
		this.push = push;
		this.people = people;
	}

	/** The profile plus what the browser needs to subscribe (the public VAPID key; empty when push is off). */
	@GetMapping("/profile")
	Map<String, Object> profile(@AuthenticationPrincipal Jwt jwt) {
		UUID me = people.identityId(jwt);
		return Map.of("profile", notifications.profile(me), "vapidPublicKey", push.enabled() ? push.publicKey() : "",
			"devices", notifications.devices(me));
	}

	@PutMapping("/profile")
	ResponseEntity<Void> saveProfile(@AuthenticationPrincipal Jwt jwt, @RequestBody Notifications.Profile profile) {
		notifications.saveProfile(people.identityId(jwt), profile);
		return ResponseEntity.noContent().build();
	}

	@PostMapping("/subscriptions")
	ResponseEntity<Void> subscribe(@AuthenticationPrincipal Jwt jwt, @RequestBody Notifications.Subscription subscription) {
		notifications.subscribe(people.identityId(jwt), subscription);
		return ResponseEntity.noContent().build();
	}

	@DeleteMapping("/subscriptions")
	ResponseEntity<Void> unsubscribe(@AuthenticationPrincipal Jwt jwt, @RequestBody Endpoint body) {
		notifications.unsubscribe(people.identityId(jwt), body.endpoint());
		return ResponseEntity.noContent().build();
	}

	@GetMapping("/cards")
	List<Notifications.Card> cards(@AuthenticationPrincipal Jwt jwt) {
		return notifications.cards(people.identityId(jwt));
	}

	@PostMapping("/cards/{id}/dismiss")
	ResponseEntity<Void> dismiss(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID id) {
		notifications.dismiss(people.identityId(jwt), id);
		return ResponseEntity.noContent().build();
	}

	@PostMapping("/test")
	Map<String, Integer> test(@AuthenticationPrincipal Jwt jwt) {
		return Map.of("devices", notifications.test(people.identityId(jwt)));
	}

}
