//! Redis-backed SharedCache implementation.
use super::SharedCache;
use redis::{Client, Commands, Connection, RedisError, Value};
use std::num::NonZeroU32;
use std::sync::{Mutex, MutexGuard};

/// Redis-backed cache implementing `SharedCache`.
pub struct RedisCache {
    conn: Mutex<Connection>,
}

impl RedisCache {
    pub fn new(redis_url: &str) -> Result<Self, RedisError> {
        let client = Client::open(redis_url)?;
        let conn = client.get_connection()?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> crate::error::QidResult<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|e| crate::error::QidError::Internal {
                message: format!("redis cache lock poisoned: {e}"),
            })
    }

    fn lock_ignoring_poison(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Opt-in local-AOF durability qualification; not used by `SharedCache`.
    ///
    /// Requires Redis >= 7.2 with AOF enabled. On this same locked connection,
    /// a new `SET NX EX` is followed by `WAITAOF 1 0 timeout_ms`. The caller
    /// chooses a finite, nonzero server wait in milliseconds (zero would
    /// mean forever in Redis). Only an exact local fsync acknowledgement
    /// succeeds; duplicates return false without waiting. Errors leave any
    /// inserted key in place, rejecting retries rather than undoing a write
    /// whose durability is uncertain. Error text never includes server data.
    ///
    /// This acknowledges one server's AOF, not replica/failover durability or
    /// a production deployment guarantee. Transport deadlines are separate
    /// from the server-side wait; this operation does not change the generic
    /// cache connection's transport settings.
    pub fn set_if_absent_wait_aof(
        &self,
        key: &str,
        value: Vec<u8>,
        ttl_seconds: u64,
        timeout_ms: NonZeroU32,
    ) -> crate::error::QidResult<bool> {
        let unavailable = || crate::error::QidError::Internal {
            message: "redis local AOF acknowledgement unavailable".into(),
        };
        let mut conn = self.conn.lock().map_err(|_| unavailable())?;
        let response = redis::cmd("SET")
            .arg(key)
            .arg(value)
            .arg("NX")
            .arg("EX")
            .arg(ttl_seconds)
            .query::<Value>(&mut *conn)
            .map_err(|_| unavailable())?;
        match response {
            Value::Nil => return Ok(false),
            Value::Okay => {}
            _ => return Err(unavailable()),
        }
        let response = redis::cmd("WAITAOF")
            .arg(1)
            .arg(0)
            .arg(timeout_ms.get())
            .query::<Value>(&mut *conn)
            .map_err(|_| unavailable())?;
        match response {
            Value::Array(counts) if matches!(counts.as_slice(), [Value::Int(1), Value::Int(replicas)] if *replicas >= 0) => {
                Ok(true)
            }
            _ => Err(unavailable()),
        }
    }
}

/// Decode one counter generation from the reservation script reply.
fn counter_generation(item: &Value) -> crate::error::QidResult<super::Ulid> {
    let text = match item {
        Value::BulkString(bytes) => std::str::from_utf8(bytes).ok(),
        Value::SimpleString(text) => Some(text.as_str()),
        _ => None,
    };
    text.and_then(|text| super::Ulid::from_string(text).ok())
        .ok_or_else(|| crate::error::QidError::Internal {
            message: "redis cache pair reservation returned an unexpected reply".to_string(),
        })
}

impl SharedCache for RedisCache {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        let mut conn = self.lock_ignoring_poison();
        // `Option<Vec<u8>>` keeps a missing key (`Nil` -> `None`) distinct
        // from a stored empty value (`Some(empty)`); transport or server
        // errors stay `None` via `ok()` so callers fail closed.
        conn.get::<_, Option<Vec<u8>>>(key).ok().flatten()
    }

    fn set(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> crate::error::QidResult<()> {
        let mut conn = self.lock()?;
        if ttl_seconds == 0 {
            // Zero TTL stays immediately expired: remove the key so a
            // subsequent get observes nothing, preserving the prior
            // observable result while still surfacing backend failures.
            conn.del::<_, ()>(key)
                .map_err(|e| crate::error::QidError::Internal {
                    message: format!("redis cache delete for zero TTL failed: {e}"),
                })?;
            return Ok(());
        }
        conn.set_ex::<_, _, ()>(key, value, ttl_seconds)
            .map_err(|e| crate::error::QidError::Internal {
                message: format!("redis cache SET EX failed: {e}"),
            })?;
        Ok(())
    }

    fn set_if_absent(
        &self,
        key: &str,
        value: Vec<u8>,
        ttl_seconds: u64,
    ) -> crate::error::QidResult<bool> {
        let mut conn = self.lock()?;
        redis::cmd("SET")
            .arg(key)
            .arg(value)
            .arg("NX")
            .arg("EX")
            .arg(ttl_seconds)
            .query::<Option<String>>(&mut *conn)
            .map(|response| response.as_deref() == Some("OK"))
            .map_err(|e| crate::error::QidError::Internal {
                message: format!("redis cache SET NX EX failed: {e}"),
            })
    }

    fn delete(&self, key: &str) {
        let mut conn = self.lock_ignoring_poison();
        let _: Result<(), _> = conn.del(key);
    }

    fn take(&self, key: &str) -> Option<Vec<u8>> {
        let mut conn = self.lock_ignoring_poison();
        redis::Script::new(
            r"local v = redis.call('GET', KEYS[1]); if v then redis.call('DEL', KEYS[1]); return v; else return false; end",
        )
        .key(key)
        .invoke::<Option<Vec<u8>>>(&mut *conn)
        .ok()
        .flatten()
    }

    fn take_and_replace_if_matches(
        &self,
        take_key: &str,
        match_key: &str,
        expected_match_value: &[u8],
        replacement_value: Vec<u8>,
        replacement_ttl_seconds: u64,
    ) -> crate::error::QidResult<bool> {
        if take_key == match_key {
            return Err(crate::error::QidError::Internal {
                message: "redis cache atomic replace keys must differ".to_string(),
            });
        }
        let mut conn = self.lock()?;
        // Result write precedes session consumption so a write failure
        // cannot burn the session. The script is atomic: no other client
        // interleaves between the match check and the two writes.
        let script = redis::Script::new(
            r#"
local take_val = redis.call('GET', KEYS[1])
if take_val == false then return 0 end
local match_val = redis.call('GET', KEYS[2])
if match_val == false then return 0 end
if match_val ~= ARGV[1] then return 0 end
if ARGV[3] == '0' then
  redis.call('DEL', KEYS[2])
else
  redis.call('SET', KEYS[2], ARGV[2], 'EX', ARGV[3])
end
redis.call('DEL', KEYS[1])
return 1
"#,
        );
        let committed: i64 = script
            .key(take_key)
            .key(match_key)
            .arg(expected_match_value)
            .arg(replacement_value)
            .arg(replacement_ttl_seconds)
            .invoke(&mut *conn)
            .map_err(|e| crate::error::QidError::Internal {
                message: format!("redis cache atomic replace failed: {e}"),
            })?;
        match committed {
            1 => Ok(true),
            0 => Ok(false),
            _ => Err(crate::error::QidError::Internal {
                message: "redis cache atomic replace returned an unexpected reply".to_string(),
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_counter_pair(
        &self,
        first_key: &str,
        first_max: u32,
        second_key: &str,
        second_max: u32,
        window_seconds: u64,
        first_candidate: super::Ulid,
        second_candidate: super::Ulid,
    ) -> crate::error::QidResult<Option<super::CounterPairWindows>> {
        if window_seconds == 0 {
            return Ok(Some(super::CounterPairWindows {
                first_generation: first_candidate,
                second_generation: second_candidate,
            }));
        }
        let mut conn = self.lock()?;
        let script = redis::Script::new(
            r#"
local function parse(v)
  if v == false then return 0, nil end
  local s, e = string.match(v, "^(%d+):([^:]+)$")
  if not s then return redis.error_reply("invalid counter") end
  if #e ~= 26 or not string.match(e, "^[0-9A-HJKMNP-TV-Z]+$") then return redis.error_reply("invalid counter") end
  return tonumber(s), e
end
local window = tonumber(ARGV[1])
local a_max = tonumber(ARGV[2])
local b_max = tonumber(ARGV[3])
local a_cand = ARGV[4]
local b_cand = ARGV[5]
if KEYS[1] == KEYS[2] then
  local cap = math.min(a_max, b_max)
  if cap == 0 then return {0} end
  local count, gen = parse(redis.call('GET', KEYS[1]))
  if gen ~= nil then
    if count >= cap then return {0} end
    local n = count + 1
    redis.call('SET', KEYS[1], n .. ':' .. gen, 'KEEPTTL')
    return {1, gen, gen}
  else
    redis.call('SET', KEYS[1], '1:' .. a_cand, 'EX', window)
    return {1, a_cand, a_cand}
  end
end
local a_count, a_gen = parse(redis.call('GET', KEYS[1]))
local b_count, b_gen = parse(redis.call('GET', KEYS[2]))
local a_live = a_gen ~= nil and a_count or 0
local b_live = b_gen ~= nil and b_count or 0
if a_live >= a_max then return {0} end
if b_live >= b_max then return {0} end
local a_w = a_gen or a_cand
local b_w = b_gen or b_cand
local a_n = a_live + 1
local b_n = b_live + 1
if a_gen then
  redis.call('SET', KEYS[1], a_n .. ':' .. a_w, 'KEEPTTL')
else
  redis.call('SET', KEYS[1], a_n .. ':' .. a_w, 'EX', window)
end
if b_gen then
  redis.call('SET', KEYS[2], b_n .. ':' .. b_w, 'KEEPTTL')
else
  redis.call('SET', KEYS[2], b_n .. ':' .. b_w, 'EX', window)
end
return {1, a_w, b_w}
"#,
        );
        let result: Value = script
            .key(first_key)
            .key(second_key)
            .arg(window_seconds)
            .arg(first_max)
            .arg(second_max)
            .arg(first_candidate.to_string())
            .arg(second_candidate.to_string())
            .invoke(&mut *conn)
            .map_err(|e| crate::error::QidError::Internal {
                message: format!("redis cache pair reservation failed: {e}"),
            })?;
        match result {
            Value::Array(items) => match items.as_slice() {
                [Value::Int(0)] => Ok(None),
                [Value::Int(1), first, second] => {
                    let first_generation = counter_generation(first)?;
                    let second_generation = counter_generation(second)?;
                    Ok(Some(super::CounterPairWindows {
                        first_generation,
                        second_generation,
                    }))
                }
                _ => Err(crate::error::QidError::Internal {
                    message: "redis cache pair reservation returned an unexpected reply"
                        .to_string(),
                }),
            },
            _ => Err(crate::error::QidError::Internal {
                message: "redis cache pair reservation returned an unexpected reply".to_string(),
            }),
        }
    }

    fn release_counter_pair(
        &self,
        first_key: &str,
        first_generation: super::Ulid,
        second_key: &str,
        second_generation: super::Ulid,
        window_seconds: u64,
    ) -> crate::error::QidResult<()> {
        if window_seconds == 0 {
            return Ok(());
        }
        let mut conn = self.lock()?;
        let script = redis::Script::new(
            r#"
local function refund(key, expected)
  local v = redis.call('GET', key)
  if v == false then return end
  local s, e = string.match(v, "^(%d+):([^:]+)$")
  if not s then return redis.error_reply("invalid counter") end
  if #e ~= 26 or not string.match(e, "^[0-9A-HJKMNP-TV-Z]+$") then return redis.error_reply("invalid counter") end
  if e ~= expected then return end
  local count = tonumber(s)
  if count <= 1 then
    redis.call('DEL', key)
  else
    redis.call('SET', key, (count - 1) .. ':' .. e, 'KEEPTTL')
  end
end
if KEYS[1] == KEYS[2] then
  local v = redis.call('GET', KEYS[1])
  if v ~= false then
    local s, e = string.match(v, "^(%d+):([^:]+)$")
    if not s then return redis.error_reply("invalid counter") end
    if #e ~= 26 or not string.match(e, "^[0-9A-HJKMNP-TV-Z]+$") then return redis.error_reply("invalid counter") end
    if e == ARGV[1] or e == ARGV[2] then
      refund(KEYS[1], e)
    end
  end
  return {1}
end
refund(KEYS[1], ARGV[1])
refund(KEYS[2], ARGV[2])
return {1}
"#,
        );
        let _: Value = script
            .key(first_key)
            .key(second_key)
            .arg(first_generation.to_string())
            .arg(second_generation.to_string())
            .invoke(&mut *conn)
            .map_err(|e| crate::error::QidError::Internal {
                message: format!("redis cache pair release failed: {e}"),
            })?;
        Ok(())
    }
}
