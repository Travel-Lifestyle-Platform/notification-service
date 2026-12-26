package dev.lifestyle.notification;

import java.util.UUID;

import org.springframework.amqp.rabbit.annotation.RabbitListener;
import org.springframework.stereotype.Component;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * nudge.ready from every service (ADR-022, ADR-023) and "Delete with data". Queues and bindings come from the broker
 * definitions in platform-infrastructure.
 */
@Component
class Events {

	static final String NUDGES = "notification.nudge-ready";

	static final String DELETIONS = "notification.identity-deleted";

	private final Notifications notifications;

	private final JsonMapper json;

	Events(Notifications notifications, JsonMapper json) {
		this.notifications = notifications;
		this.json = json;
	}

	@RabbitListener(queues = NUDGES)
	void nudge(byte[] body) {
		JsonNode event = json.readTree(body);
		notifications.receive(UUID.fromString(event.required("eventId").asString()),
			json.treeToValue(event.required("data"), Notifications.Nudge.class));
	}

	@RabbitListener(queues = DELETIONS)
	void deleted(byte[] body) {
		notifications.deleteAll(UUID.fromString(json.readTree(body).required("identityId").asString()));
	}

}
