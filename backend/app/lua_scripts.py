"""Atomic Redis Lua scripts used by DropOnce."""

from app.redis_client import redis_client


# Record only a failed password-verifier attempt. The verifier comparison is
# CPU-heavy Argon2id and therefore runs in Python; this script atomically
# increments the failure count, repairs its TTL, and destroys the encrypted
# payload once the configured limit is reached.
#
# Returns:
#   {'NOT_FOUND'}
#   {'WRONG', attempts, remaining_attempts}
#   {'LOCKED', attempts, 0}
_RECORD_FAILED_ATTEMPT_LUA = """
local secret_key = KEYS[1]
local attempts_key = KEYS[2]
local max_attempts = tonumber(ARGV[1])

if not redis.call('EXISTS', secret_key) then
    return {'NOT_FOUND'}
end

local attempts = redis.call('INCR', attempts_key)
local attempts_ttl = redis.call('TTL', attempts_key)

if attempts == 1 or attempts_ttl < 0 then
    local secret_ttl = redis.call('TTL', secret_key)
    if secret_ttl > 0 then
        redis.call('EXPIRE', attempts_key, secret_ttl)
    else
        redis.call('EXPIRE', attempts_key, 3600)
    end
end

if attempts >= max_attempts then
    redis.call('DEL', secret_key)
    redis.call('DEL', attempts_key)
    return {'LOCKED', attempts, 0}
end

return {'WRONG', attempts, max_attempts - attempts}
"""


# Fetch and delete the encrypted envelope and its failed-attempt counter in a
# single Redis operation. Concurrent readers cannot both receive ciphertext.
_CONSUME_LUA = """
local secret_key = KEYS[1]
local attempts_key = KEYS[2]

local secret = redis.call('GET', secret_key)
if secret then
    redis.call('DEL', secret_key)
    redis.call('DEL', attempts_key)
end

return secret
"""


# Fixed-window rate limiter. INCR, TTL repair, EXPIRE, and the allow/deny
# decision happen inside one script, removing the INCR-then-EXPIRE race.
#
# Returns: {allowed, current_count, remaining_ttl_seconds}
_RATE_LIMIT_LUA = """
local key = KEYS[1]
local limit = tonumber(ARGV[1])
local window_seconds = tonumber(ARGV[2])

local current = redis.call('INCR', key)
local ttl = redis.call('TTL', key)

if current == 1 or ttl < 0 then
    redis.call('EXPIRE', key, window_seconds)
    ttl = window_seconds
end

local allowed = 1
if current > limit then
    allowed = 0
end

return {allowed, current, ttl}
"""


record_failed_attempt_script = redis_client.register_script(
    _RECORD_FAILED_ATTEMPT_LUA
)
consume_script = redis_client.register_script(_CONSUME_LUA)
rate_limit_script = redis_client.register_script(_RATE_LIMIT_LUA)
