module GraphqlEncrypted::Cable::DeliverySubscriptions
  CHANGE = <<~LUA.freeze
    local action, id, session, now = ARGV[1], ARGV[2], ARGV[3], tonumber(ARGV[4])
    local record_prefix, session_prefix = ARGV[5], ARGV[6]
    local record = record_prefix .. id
    local function leased(key, connection)
      local suffix = ':' .. connection
      for _, member in ipairs(redis.call('ZRANGEBYSCORE', key, '(' .. now, '+inf')) do
        if string.sub(member, -#suffix) == suffix then return true end
      end
      return false
    end
    local function records_for_session(callback)
      for _, member in ipairs(redis.call('ZRANGE', KEYS[1], 0, -1)) do
        local connection = string.match(member, '^%d+:(.*)$')
        local key = record_prefix .. connection
        if redis.call('HGET', key, 'session') == session then callback(key) end
      end
    end
    local function close_record(key)
      if redis.call('EXISTS', key) == 1 then
        redis.call('DEL', key)
        redis.call('HSET', key, 'closed', '1')
        redis.call('EXPIRE', key, ARGV[7])
      end
    end
    if action == 'detach' then
      records_for_session(close_record)
      return 1
    end
    if action == 'online' or action == 'offline' or action == 'end' then
      local state_key = session_prefix .. session
      local previous = redis.call('HGET', state_key, 'status')
      if previous == 'ended' then return 0 end
      redis.call('HSETNX', state_key, 'generation', 0)
      redis.call('HSET', state_key, 'status', action == 'end' and 'ended' or action)
      redis.call('EXPIRE', state_key, ARGV[12])
      if action == 'offline' and previous ~= 'offline' then redis.call('HINCRBY', state_key, 'generation', 1) end
      if action == 'end' then
        records_for_session(close_record)
      end
      return 1
    end
    if action == 'close' then
      close_record(record)
      return 1
    end
    if action == 'open' then
      if not leased(KEYS[1], id) or not leased(KEYS[2], id) then return 0 end
      local state_key = session_prefix .. session
      if redis.call('HGET', state_key, 'status') == 'ended' then return 0 end
      if redis.call('EXISTS', record) == 1 then return 0 end
      redis.call('HSETNX', state_key, 'status', 'online')
      redis.call('HSETNX', state_key, 'generation', 0)
      redis.call('EXPIRE', state_key, ARGV[12])
      redis.call('HSET', record, 'session', session)
      redis.call('EXPIRE', record, ARGV[7])
      return 1
    end
    session = redis.call('HGET', record, 'session')
    if not session or not leased(KEYS[1], id) or not leased(ARGV[8] .. session, id) then return 0 end
    local state_key = session_prefix .. session
    local state = redis.call('HGET', state_key, 'status')
    local generation = redis.call('HGET', state_key, 'generation')
    if not state or not generation or state == 'ended' then return 0 end
    if action == 'refresh' and state == 'online' then redis.call('HSET', record, 'frame', ARGV[9], 'generation', generation) end
    if action == 'confirm' then redis.call('HSET', record, 'sub:' .. ARGV[10], ARGV[11]) end
    if action == 'unsubscribe' then redis.call('HDEL', record, 'sub:' .. ARGV[10]) end
    redis.call('EXPIRE', record, ARGV[7])
    redis.call('EXPIRE', state_key, ARGV[12])
    return 1
  LUA

  READ = <<~LUA.freeze
    local result = { 'ok' }
    local function leased(key, id)
      local suffix = ':' .. id
      for _, member in ipairs(redis.call('ZRANGEBYSCORE', key, '(' .. ARGV[1], '+inf')) do
        if string.sub(member, -#suffix) == suffix then return true end
      end
      return false
    end
    for _, member in ipairs(redis.call('ZRANGEBYSCORE', KEYS[1], '(' .. ARGV[1], '+inf')) do
      local id = string.match(member, '^%d+:(.*)$')
      local record = ARGV[2] .. id
      local values = redis.call('HGETALL', record)
      if #values == 0 then result[1] = 'unknown' end
      local fields = {}
      for i = 1, #values, 2 do fields[values[i]] = values[i + 1] end
      if #values > 0 and not fields.closed then
        if not fields.session then
          result[1] = 'unknown'
        elseif leased(ARGV[4] .. fields.session, id) then
          local state_key = ARGV[3] .. fields.session
          local session = redis.call('HGET', state_key, 'status')
          local generation = redis.call('HGET', state_key, 'generation')
          if not session or not generation then result[1] = 'unknown' end
          if session == 'online' and fields.frame and fields.generation == generation then
            for key, value in pairs(fields) do
              if string.sub(key, 1, 4) == 'sub:' then
                result[#result + 1] = fields.frame
                result[#result + 1] = value
              end
            end
          end
        end
      end
    end
    return result
  LUA

  module_function

  def open_connection(user_id:, session_id:, connection_id:)
    change('open', user_id, connection_id, session_id)
  end

  def confirm(user_id:, connection_id:, subscription_id:, topic:, arguments:)
    change('confirm', user_id, connection_id, '', subscription_id, JSON.generate([topic.to_s, canonical(arguments)]))
  end

  def refresh(user_id:, connection_id:)
    change('refresh', user_id, connection_id, '')
  end

  def unsubscribe(user_id:, connection_id:, subscription_id:)
    change('unsubscribe', user_id, connection_id, '', subscription_id)
  end

  def close(user_id:, connection_id:)
    change('close', user_id, connection_id, '')
  end

  def end_session(user_id:, session_id:)
    change('end', user_id, '', session_id)
  end

  def detach_session(user_id:, session_id:)
    change('detach', user_id, '', session_id)
  end

  def set_session_online(user_id:, session_id:, online:)
    change(online ? 'online' : 'offline', user_id, '', session_id)
  end

  def state(user_id:, topic:, arguments:)
    limits = GraphqlEncrypted::Cable::Limits
    now = Time.current.to_f
    rows = limits.redis.eval(READ, keys: [limits.key('lease', 'user', user_id)],
                                   argv: [now, limits.key('delivery', 'connection', user_id, ''), limits.key('delivery', 'session', user_id, ''),
                                          limits.key('lease', 'session', '')])
    completeness = rows.shift

    event = canonical(arguments)
    fresh_after = (now * 1000).to_i - (limits.delivery_freshness * 1000).to_i
    live = rows.each_slice(2).any? do |frame, descriptor|
      subscription_topic, subscription_arguments = JSON.parse(descriptor)
      frame.to_i > fresh_after && subscription_topic == topic.to_s && subscription_arguments.all? { |key, value| event.key?(key) && event[key] == value }
    end

    return :live if live

    completeness == 'unknown' ? :unknown : :absent
  rescue Redis::BaseError => e
    GraphqlEncrypted.report(e)
    :unknown
  end

  def canonical(value)
    case value
    when Hash then value.to_h { |key, item| [key.to_s, canonical(item)] }
    when Array then value.map { |item| canonical(item) }
    else value
    end
  end

  def change(action, user_id, connection_id, session_id, subscription_id = '', descriptor = '')
    limits = GraphqlEncrypted::Cable::Limits
    now = Time.current.to_f
    limits.guard do
      limits.redis.eval(CHANGE, keys: [limits.key('lease', 'user', user_id), limits.key('lease', 'session', session_id)],
                                argv: [action, connection_id, session_id, now, limits.key('delivery', 'connection', user_id, ''),
                                       limits.key('delivery', 'session', user_id, ''), limits::LEASE_KEY_TTL,
                                       limits.key('lease', 'session', ''), (now * 1000).to_i, subscription_id, descriptor,
                                       (limits.connection_lifetime + limits::LEASE_KEY_TTL).to_i])
    end
  end
end
