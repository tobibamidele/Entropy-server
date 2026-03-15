use serde_json::Value;

pub struct TrafficNormalizer;

impl TrafficNormalizer {
    pub const REQUIRED_PACKET_SIZE: usize = 1536;

    pub fn pad_json(val: &mut Value) {
        let current_str = match serde_json::to_string(val) {
            Ok(s) => s,
            Err(_) => return,
        };

        let current_len = current_str.len();
        
        if current_len >= Self::REQUIRED_PACKET_SIZE {
            return;
        }

        let needed = Self::REQUIRED_PACKET_SIZE - current_len;
        
        // The `"padding"` field adds this many overhead bytes to the JSON:
        //   ,"padding":"<value>"
        //   ^         ^^       ^
        //   1    8    1 1     1  = 12 framing chars  +  len(value)
        //
        // So the value length must be exactly `needed - 12` for the total to
        // reach REQUIRED_PACKET_SIZE.  We need at least 1 character of value
        // for the field to be meaningful, meaning `needed` must be ≥ 13.
        // We also skip padding for objects that are already very close
        // (needed < 13) because there is not enough room.
        const FRAMING_OVERHEAD: usize = 12; // ,"padding":"..."
        if needed <= FRAMING_OVERHEAD {
            return;
        }

        let padding_len = needed - FRAMING_OVERHEAD;
        let padding = " ".repeat(padding_len);

        if let Some(obj) = val.as_object_mut() {
            obj.insert("padding".to_string(), Value::String(padding));
        }
    }
}
