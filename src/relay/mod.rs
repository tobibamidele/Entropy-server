use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::time::{sleep, Duration};
use rand::{thread_rng, Rng};
use serde_json::{json, Value};
use crate::config::ServerConfig;
use crate::db::redis::RedisManager;
use crate::server::registry::{Registry, MessageSender};
use crate::security::noise::TrafficNormalizer;
use crate::telemetry::metrics::Metrics;
use tracing::warn;

pub struct MessageRelay {
    registry: Arc<Registry>,
    redis: Arc<RedisManager>,
    config: Arc<ServerConfig>,
    metrics: Arc<Metrics>,
}

#[derive(Debug, Default)]
pub struct RoutingInfo {
    pub msg_type: String,
    pub to: String,
    pub valid: bool,
}

#[derive(Debug, Clone)]
pub struct QueuedMessage {
    pub msg: axum::extract::ws::Message,
    pub is_media: bool,
}

impl MessageRelay {
    pub fn new(
        registry: Arc<Registry>,
        redis: Arc<RedisManager>,
        config: Arc<ServerConfig>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self { registry, redis, config, metrics }
    }

    pub fn extract_routing(&self, message_json: &str) -> RoutingInfo {
        let val: Value = match serde_json::from_str(message_json) {
            Ok(v) => v,
            Err(_) => return RoutingInfo::default(),
        };

        let msg_type = val.get("type").and_then(|t| t.as_str()).unwrap_or("").to_string();
        let to = val.get("target_hash")
            .or_else(|| val.get("to"))
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .to_string();

        RoutingInfo {
            msg_type,
            to,
            valid: true,
        }
    }

    pub async fn relay_message(&self, message_json: &str, sender_id: &str) {
        self.metrics.increment_counter("message_total", 1.0);
        
        if message_json.len() > self.config.max_message_size {
            self.metrics.increment_counter("message_error_total", 1.0);
            warn!("Message size limit exceeded: {} bytes", message_json.len());
            return;
        }

        let routing = self.extract_routing(message_json);
        if !routing.valid { return; }

        // Ping/dummy: echo a dummy ack to the sender and stop
        if matches!(
            routing.msg_type.as_str(),
            "ping" | "dummy" | "dummy_pacing"
        ){
            if let Some(sender_tx) = self.registry.get_connection(sender_id) {
                self.handle_dummy(sender_tx).await;
            }
            return;
        }

        let obj = match serde_json::from_str::<Value>(message_json) {
            Ok(Value::Object(o)) => o,
            _ => return,
        };

        // we won't forward the raw identity hash of the sender.
        // instead, include the *blinded* sender ID so the recipient cannot trivially
        // correlate this message with the sender's identity without the server salt.

        let blinded_sender = self.registry.blind_id(sender_id);

        let mut clean_msg = json!({"sender": blinded_sender});

        // allowlisted key => anything not here is stripped
        const ALLOWED_KEYS: &[&str] = &[
            "type",
            "fragmentId",
            "index",
            "total",
            "data",
            "bundle",
            "body",
            "content",
            "id",
            "pow",
            "payload",
            "pq_ciphertext",
            "sender_identity_key",
            "ephemeral_key",
            "target_hash",
        ];
        for key in ALLOWED_KEYS {
            if let Some(v) = obj.get(*key) {
                clean_msg[*key] = v.clone();
            }
        }

        let is_media = routing.msg_type == "msg_fragment";
        TrafficNormalizer::pad_json(&mut clean_msg);
        let final_json = serde_json::to_string(&clean_msg).unwrap_or_default();

        if routing.to.is_empty() { return; }

        // recipient flood guard
        let rcv_limit = self
            .redis
            .check_rate_limit(&format!("rcv:{}", routing.to), 1000, 10, 1)
            .await
            .unwrap_or(crate::db::redis::RateLimitResult {
                allowed: true,
                current: 0,
                limit: 1000,
                reset_after_sec: 0,
            });
        if !rcv_limit.allowed {
            self.metrics.increment_counter("recipient_flood_blocked", 1.0);
            return;
        }

        if let Some(recipient_tx) = self.registry.get_connection(&routing.to) {
            // local delivery with random jitter (10-50 ms). (resisting timing attacks)
            let delay = thread_rng().gen_range(10..50u64);
            let msg = QueuedMessage {
                msg: axum::extract::ws::Message::Text(final_json.into()),
                is_media,
            };
            tokio::spawn(async move {
                sleep(Duration::from_millis(delay)).await;
                let _ = recipient_tx.send(msg);
            });
        } else {
            // remote / offline delivery
            let _ = self.redis.publish_message(&routing.to, &final_json).await;
            let stored = self
                .redis
                .store_offline_message(&routing.to, &final_json)
                .await
                .unwrap_or(false);

            if let Some(sender_tx) = self.registry.get_connection(sender_id) {
                let mut response = if stored {
                    json!({
                        "type": "delivery_status",
                        "target": routing.to,
                        "status": "relayed",
                    })
                } else {
                    self.metrics.increment_counter("storage_failure", 1.0);
                    json!({
                        "type": "error",
                        "code": "storage_failed",
                        "message": "Recipient offline and storage unavailable",
                    })
                };

                TrafficNormalizer::pad_json(&mut response);
                let ack_str = serde_json::to_string(&response).unwrap_or_default();
                let delay = thread_rng().gen_range(10..50u64);
                tokio::spawn(async move {
                    sleep(Duration::from_millis(delay)).await;
                    let _ = sender_tx.send(QueuedMessage { 
                        msg: axum::extract::ws::Message::Text(ack_str.into()),
                        is_media: false,
                    });
                });
            }
        }
    }

    pub async fn relay_binary(&self, target_hash: &str, data: &[u8], sender_id: &str) {
        if data.len() + sender_id.len() > self.config.max_message_size {
            return;
        }

        tracing::debug!(
            "relay_binary: from=(blinded) to={} size={}",
            target_hash,
            data.len()
        );

        // Prepend the *blinded* sender ID (64-byte hex, zero-padded) so the
        // recipient can identify the source without knowing the raw identity hash.
        let blinded_sender = self.registry.blind_id(sender_id);
        let mut payload = Vec::with_capacity(blinded_sender.len() + data.len());
        payload.extend_from_slice(blinded_sender.as_bytes());
        payload.extend_from_slice(data);

        if payload.len() < TrafficNormalizer::REQUIRED_PACKET_SIZE {
            payload.resize(TrafficNormalizer::REQUIRED_PACKET_SIZE, 0);
        }

        if let Some(recipient_tx) = self.registry.get_connection(target_hash) {
            let delay = thread_rng().gen_range(10..50u64);
            let msg = QueuedMessage {
                msg: axum::extract::ws::Message::Binary(payload.into()),
                is_media: true,
            };

            let registry_clone = self.registry.clone();
            let sender_id_string = sender_id.to_string();

            tokio::spawn(async move {
                sleep(Duration::from_millis(delay)).await;
                if recipient_tx.send(msg).is_ok() {
                    if let Some(sender_tx) = registry_clone.get_connection(&sender_id_string) {
                        let mut response = json!({
                            "type": "relay_success",
                            "status": "relayed"
                        });
                        TrafficNormalizer::pad_json(&mut response);
                        let _ = sender_tx.send(QueuedMessage {
                            msg: axum::extract::ws::Message::Text(
                                serde_json::to_string(&response)
                                    .unwrap_or_default()
                                    .into(),
                            ),
                            is_media: false,
                        });
                    }
                }
            });
        } else {
            // Use blinded sender in the wrapper so the plaintext hash never
            // appears in Redis pub/sub channels or AOF logs.
            let wrapper = json!({
                "type": "binary_payload",
                "sender": blinded_sender,
                "data_hex": hex::encode(data)
            });
            let wrapper_str = serde_json::to_string(&wrapper).unwrap_or_default();

            let _ = self.redis.publish_message(target_hash, &wrapper_str).await;
            let _ = self
                .redis
                .store_offline_message(target_hash, &wrapper_str)
            .await;

            if let Some(sender_tx) = self.registry.get_connection(sender_id) {
                let delay = thread_rng().gen_range(10..50u64);
                let mut response = json!({
                    "type": "delivery_status",
                    "target": target_hash,
                    "status": "relayed"
                });
                TrafficNormalizer::pad_json(&mut response);

                tokio::spawn(async move {
                    sleep(Duration::from_millis(delay)).await;
                    let _ = sender_tx.send(QueuedMessage {
                        msg: axum::extract::ws::Message::Text(
                            serde_json::to_string(&response)
                                .unwrap_or_default()
                                .into(),
                        ),
                        is_media: false,
                    });
                });
            }
        }
    }


    pub async fn relay_volatile(&self, target_hash: &str, data: &[u8], sender_id: &str) {
        tracing::debug!("relay_volatile: from={} to={} size={}", sender_id, target_hash, data.len());

        // 64 byte zero-padded blinded sender prefix (matches cpp 64-byte header)
        let blinded_sender = self.registry.blind_id(sender_id);
        let sender_padded = format!("{:\x00<64}", &blinded_sender[..blinded_sender.len().min(64)]);
        let mut payload = Vec::with_capacity(sender_padded.len() + data.len());
        payload.extend_from_slice(sender_padded.as_bytes());
        payload.extend_from_slice(data);

        if payload.len() < TrafficNormalizer::REQUIRED_PACKET_SIZE {
            payload.resize(TrafficNormalizer::REQUIRED_PACKET_SIZE, 0);
        }

        if let Some(recipient_tx) = self.registry.get_connection(target_hash) {
            let _ = recipient_tx.send(QueuedMessage {
                msg: axum::extract::ws::Message::Binary(payload.into()),
                is_media: true,
            });
        } else {
            let wrapper = json!({
                "type": "binary_payload",
                "volatile": true,
                "sender": sender_id,
                "data_hex": hex::encode(data)
            });
            let _ = self.redis.publish_message(target_hash, &serde_json::to_string(&wrapper).unwrap()).await;
        }
    }

    pub async fn relay_group_message(&self, targets: &Vec<Value>, sender_id: &str) {
        let blinded_sender = self.registry.blind_id(sender_id);
        let target_count = targets.len().min(100);

        for target_val in targets.iter().take(target_count) {
            let Some(target_obj) = target_val.as_object() else { continue; };
            let Some(to) = target_obj.get("to").and_then(|t| t.as_str()) else { continue; };
            let Some(body) = target_obj.get("body") else { continue; };
            
            let mut clean_msg = json!({
                "type": "sealed_message",
                "body": body,
                "sender": sender_id
            });
            if let Some(mt) = target_obj.get("msg_type") {
                clean_msg["msg_type"] = mt.clone();
            }

            TrafficNormalizer::pad_json(&mut clean_msg);
            let final_json = serde_json::to_string(&clean_msg).unwrap_or_default();

            if let Some(recipient_tx) = self.registry.get_connection(to) {
                let _ = recipient_tx.send(QueuedMessage {
                    msg: axum::extract::ws::Message::Text(final_json.into()),
                    is_media: false,
                });
            } else {
                let _ = self.redis.publish_message(to, &final_json).await;
                let _ = self.redis.store_offline_message(to, &final_json).await;
            }
        }
    }

    pub async fn handle_dummy(&self, sender_tx: MessageSender) {
        let mut ack = json!({
            "type": "dummy_ack",
            "timestamp": SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
        });
        TrafficNormalizer::pad_json(&mut ack);
        let ack_str = serde_json::to_string(&ack).unwrap_or_default();
        
        let delay = thread_rng().gen_range(10..50);
        tokio::spawn(async move {
            sleep(Duration::from_millis(delay)).await;
            let _ = sender_tx.send(QueuedMessage {
                msg: axum::extract::ws::Message::Text(ack_str.into()),
                is_media: false,
            });
        });
    }

    pub async fn deliver_pending(&self, recipient_hash: &str, recipient_tx: MessageSender) {
        let messages = self.redis.retrieve_offline_messages(recipient_hash).await.unwrap_or_default();
        if messages.is_empty() { return; }

        let pacing_interval_ms = 10;
        for (i, msg_json) in messages.into_iter().enumerate() {
            let mut wrapper = json!({
                "type": "queued_message",
                "id": (i + 1) as i64
            });
            
            if let Ok(val) = serde_json::from_str::<Value>(&msg_json) {
                wrapper["payload"] = val;
            } else {
                wrapper["payload"] = json!(msg_json);
            }

            let final_payload = serde_json::to_string(&wrapper).unwrap_or_default();
            let delay = (i as u64) * pacing_interval_ms + thread_rng().gen_range(0..50);
            let tx = recipient_tx.clone();
            tokio::spawn(async move {
                sleep(Duration::from_millis(delay)).await;
                let _ = tx.send(QueuedMessage {
                    msg: axum::extract::ws::Message::Text(final_payload.into()),
                    is_media: false,
                });
            });
        }
    }
}
