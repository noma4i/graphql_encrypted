require 'test_helper'

class CableLimitsTest < Minitest::Test
  include CableSupport

  Close = GraphqlEncrypted::Cable::Codes::Close
  Limits = GraphqlEncrypted::Cable::Limits
  Rejected = GraphqlEncrypted::Cable::Rejected
  Delivery = GraphqlEncrypted::Cable::DeliverySubscriptions
  Cable = GraphqlEncrypted::Cable

  def setup
    configure_cable
  end

  def teardown
    namespace = GraphqlEncrypted.configuration.cable_namespace
    super

    clean_cable_redis(namespace)
  end

  def test_a_token_bucket_allows_a_burst_refuses_the_next_take_and_refills_at_the_rate
    clock = 0.0
    bucket = GraphqlEncrypted::Cable::TokenBucket.new(rate: 20, capacity: 40, clock: -> { clock })

    assert_equal [true] * 40, Array.new(40) { bucket.take }
    assert_equal false, bucket.take

    clock += 0.1
    assert_equal [true, true, false], Array.new(3) { bucket.take }

    clock += 60

    assert_equal 40, Array.new(60) { bucket.take }.count(true)
  end

  def test_the_open_after_the_per_minute_cap_is_refused_for_one_address_only
    Limits.opens_per_ip_per_minute.times do
      id = SecureRandom.uuid
      Limits.admit_open('198.51.100.1', id)
      Limits.release_pending('198.51.100.1', id)
    end

    assert_equal Close::RATE_LIMITED, assert_raises(Rejected) { Limits.admit_open('198.51.100.1', SecureRandom.uuid) }.code
    Limits.admit_open('198.51.100.2', SecureRandom.uuid)

    travel_to(61.seconds.from_now) { Limits.admit_open('198.51.100.1', SecureRandom.uuid) }
  end

  def test_an_address_holds_a_capped_number_of_sockets_without_hello_and_a_release_frees_a_place
    ids = Array.new(Limits.unauthenticated_per_ip) { SecureRandom.uuid }
    ids.each { |id| Limits.admit_open('198.51.100.3', id) }

    assert_equal Close::RATE_LIMITED, assert_raises(Rejected) { Limits.admit_open('198.51.100.3', SecureRandom.uuid) }.code
    Limits.release_pending('198.51.100.3', ids.first)

    Limits.admit_open('198.51.100.3', SecureRandom.uuid)
  end

  def test_refused_hellos_block_further_hellos_from_the_address_until_the_window_ends
    Limits.hello_failures_per_ip.times { Limits.record_hello_failure('198.51.100.4') }

    assert Limits.hello_blocked?('198.51.100.4')
    assert_equal false, Limits.hello_blocked?('198.51.100.5')

    travel_to((Limits.hello_failure_window + 1.second).from_now) { assert_equal false, Limits.hello_blocked?('198.51.100.4') }
  end

  def test_a_session_keeps_its_connections_and_the_next_one_supersedes_the_oldest
    ids = Array.new(Limits.connections_per_session) { SecureRandom.uuid }
    ids.each do |id|
      travel(1.second)
      assert_empty Limits.join(session_id: 's', user_id: 1, connection_id: id)
    end
    travel(1.second)
    assert_equal [ids.first], Limits.join(session_id: 's', user_id: 1, connection_id: SecureRandom.uuid)

    Limits.leave(session_id: 's', user_id: 1, connection_id: ids.first)
    Limits.leave(session_id: 's', user_id: 1, connection_id: ids[1])

    assert_empty Limits.join(session_id: 's', user_id: 1, connection_id: SecureRandom.uuid)
  end

  def test_a_user_keeps_its_connections_across_sessions_and_the_next_one_supersedes_the_oldest
    ids = Array.new(Limits.connections_per_user) { SecureRandom.uuid }
    ids.each_with_index do |id, index|
      travel(1.second)
      assert_empty Limits.join(session_id: "s#{index / 3}", user_id: 7, connection_id: id)
    end
    travel(1.second)

    assert_equal [ids.first], Limits.join(session_id: 's9', user_id: 7, connection_id: SecureRandom.uuid)
  end

  def test_leases_that_are_not_renewed_expire
    Limits.join(session_id: 's', user_id: 1, connection_id: SecureRandom.uuid)

    travel_to((Limits.lease_ttl + 1.second).from_now) do
      Array.new(Limits.connections_per_session) { Limits.join(session_id: 's', user_id: 1, connection_id: SecureRandom.uuid) }.each { |superseded| assert_empty superseded }
    end
  end

  def test_a_renewal_extends_the_ttl_of_the_lease_key
    Limits.join(session_id: 's', user_id: 1, connection_id: 'c1')
    key = Limits.key('lease', 'session', 's')
    Limits.redis.expire(key, 5)

    assert Limits.renew(session_id: 's', user_id: 1, connection_id: 'c1')

    assert_operator Limits.redis.ttl(key), :>, 3000
  end

  def test_a_renewal_of_a_connection_the_lease_does_not_hold_reports_it
    Limits.join(session_id: 's', user_id: 1, connection_id: 'c1')

    assert_equal false, Limits.renew(session_id: 's', user_id: 1, connection_id: 'ghost')
  end

  def test_a_late_join_of_the_oldest_connection_is_refused_and_leaves_the_live_ones_alone
    opened = Time.current
    live = %w[b c d].each_with_index.map do |id, index|
      Limits.join(session_id: 's', user_id: 1, connection_id: id, opened_at: opened + (index + 1).seconds)

      id
    end

    error = assert_raises(Rejected) { Limits.join(session_id: 's', user_id: 1, connection_id: 'a', opened_at: opened) }

    assert_equal Close::SUPERSEDED, error.code

    assert_equal live, Limits.redis.zrange(Limits.key('lease', 'session', 's'), 0, -1).map { |member| member.split(':', 2).last }.sort
  end

  def test_a_configured_limit_replaces_its_default
    configure(cable_limits: { connections_per_session: 1 })
    first = SecureRandom.uuid
    Limits.join(session_id: 's', user_id: 1, connection_id: first)
    travel(1.second)

    assert_equal [first], Limits.join(session_id: 's', user_id: 1, connection_id: SecureRandom.uuid)
  end

  def test_a_refused_session_join_does_not_evict_a_connection_of_another_session
    configure(cable_limits: { connections_per_session: 1, connections_per_user: 2 })
    opened = Time.current
    Limits.join(session_id: 'other', user_id: 1, connection_id: 'old', opened_at: opened)
    Limits.join(session_id: 'full', user_id: 1, connection_id: 'new', opened_at: opened + 2)

    error = assert_raises(Rejected) do
      Limits.join(session_id: 'full', user_id: 1, connection_id: 'late', opened_at: opened + 1)
    end

    assert_equal Close::SUPERSEDED, error.code
    assert Limits.renew(session_id: 'other', user_id: 1, connection_id: 'old')

    assert Limits.renew(session_id: 'full', user_id: 1, connection_id: 'new')
  end

  def test_an_unknown_limit_name_raises
    assert_raises(ArgumentError) { configure(cable_limits: { nope: 1 }) }
  end

  def delivery_open(session, connection)
    Limits.join(session_id: session, user_id: 1, connection_id: connection)
    Delivery.open_connection(user_id: 1, session_id: session, connection_id: connection)
  end

  def delivery_confirm(connection, id, topic = 'chatActivity', arguments = {})
    Delivery.confirm(user_id: 1, connection_id: connection, subscription_id: id, topic: topic, arguments: arguments)
  end

  def delivery_refresh(connection)
    Delivery.refresh(user_id: 1, connection_id: connection)
  end

  def delivery_state(arguments = {}, topic: 'chatActivity')
    Cable.subscription_state(user_id: 1, topic: topic, arguments: arguments)
  end

  def test_delivery_matches_confirmed_argument_subsets_and_preserves_duplicates
    assert_equal :absent, delivery_state
    delivery_open('s', 'c')
    delivery_confirm('c', 'a', 'chatActivity', { chatId: 'A', filter: { flags: [1, { active: true }] } })
    delivery_confirm('c', 'b', 'chatActivity', { 'chatId' => 'A' })
    assert_equal :absent, delivery_state({ chatId: 'A' })
    delivery_refresh('c')
    assert_equal :live, delivery_state({ 'chatId' => 'A', 'extra' => 1 })
    assert_equal :absent, delivery_state({ chatId: 'B' })
    Delivery.unsubscribe(user_id: 1, connection_id: 'c', subscription_id: 'b')
    assert_equal :absent, delivery_state({ chatId: 'A' })
    assert_equal :live, delivery_state({ chatId: 'A', filter: { 'flags' => [1, { 'active' => true }] } })
    assert_equal :absent, delivery_state({ chatId: 'A', filter: { flags: [1, { active: true, extra: 2 }] } })
    delivery_confirm('c', 'wildcard')
    assert_equal :live, delivery_state({ chatId: 'B' })
    assert_equal :absent, delivery_state({}, topic: 'other')
  end

  def test_delivery_freshness_is_strict_and_confirm_does_not_refresh
    freeze_time
    delivery_open('s', 'c')
    delivery_refresh('c')
    frame_time = Time.current
    delivery_confirm('c', 'a')
    assert_equal :live, delivery_state
    travel(Limits.delivery_freshness)
    assert_equal 40.0, Time.current - frame_time
    assert_equal :absent, delivery_state
    delivery_confirm('c', 'b')
    assert_equal :absent, delivery_state
    delivery_refresh('c')
    assert_equal :live, delivery_state
  end

  def test_delivery_offline_requires_a_new_frame_and_other_sessions_remain_live
    delivery_open('s1', 'c1')
    delivery_open('s2', 'c2')
    %w[c1 c2].each { |id| delivery_confirm(id, 'a'); delivery_refresh(id) }
    Cable.set_session_online(user_id: 1, session_id: 's1', online: false)
    delivery_refresh('c1')
    assert_equal :live, delivery_state
    Delivery.close(user_id: 1, connection_id: 'c2')
    assert_equal :absent, delivery_state
    Cable.set_session_online(user_id: 1, session_id: 's1', online: true)
    assert_equal :absent, delivery_state
    delivery_refresh('c1')
    assert_equal :live, delivery_state
  end

  def test_delivery_fences_closed_superseded_and_ended_connections
    configure(cable_limits: { connections_per_session: 1 })
    delivery_open('s', 'old')
    delivery_confirm('old', 'a')
    delivery_refresh('old')
    travel(1.second)
    delivery_open('s', 'new')
    assert_equal :absent, delivery_state
    delivery_confirm('new', 'a')
    delivery_refresh('new')
    Delivery.close(user_id: 1, connection_id: 'old')
    delivery_refresh('old')
    Delivery.unsubscribe(user_id: 1, connection_id: 'old', subscription_id: 'a')
    assert_equal :live, delivery_state
    Delivery.end_session(user_id: 1, session_id: 's')
    delivery_refresh('new')
    delivery_confirm('new', 'b')
    Cable.set_session_online(user_id: 1, session_id: 's', online: true)
    assert_equal :absent, delivery_state
    Delivery.close(user_id: 1, connection_id: 'new')
    delivery_refresh('new')
    assert_equal :absent, delivery_state
  end

  def test_delivery_returns_unknown_for_missing_state_and_redis_errors
    Limits.join(session_id: 's', user_id: 1, connection_id: 'c')
    assert_equal :unknown, delivery_state
    configure(cable_redis: -> { raise Redis::CannotConnectError })
    Limits.instance_variable_set(:@redis_pid, nil)
    assert_equal :unknown, delivery_state
  end

  def test_delivery_live_match_takes_precedence_over_missing_connection_metadata
    delivery_open('s', 'c')
    delivery_confirm('c', 'a')
    delivery_refresh('c')
    Limits.join(session_id: 'other', user_id: 1, connection_id: 'missing')
    assert_equal :live, delivery_state
    assert_equal :unknown, delivery_state({}, topic: 'other')
  end

  def test_delivery_offline_invalidates_a_revived_lease
    freeze_time
    delivery_open('s', 'c')
    delivery_confirm('c', 'a')
    delivery_refresh('c')
    %w[user session].each do |scope|
      key = Limits.key('lease', scope, scope == 'user' ? 1 : 's')
      member = Limits.redis.zrange(key, 0, -1).first
      Limits.redis.zadd(key, Time.current.to_i - 1, member)
    end
    Cable.set_session_online(user_id: 1, session_id: 's', online: false)
    assert Limits.renew(session_id: 's', user_id: 1, connection_id: 'c')
    delivery_refresh('c')
    Cable.set_session_online(user_id: 1, session_id: 's', online: true)
    assert_equal :absent, delivery_state
    delivery_refresh('c')
    assert_equal :live, delivery_state
  end

  def test_when_redis_is_unavailable_every_limit_call_closes_with_unavailable
    configure(cable_redis: -> { raise Redis::CannotConnectError })
    Limits.instance_variable_set(:@redis_pid, nil)

    [-> { Limits.admit_open('198.51.100.9', 'x') }, -> { Limits.hello_blocked?('198.51.100.9') }, -> { Limits.join(session_id: 's', user_id: 1, connection_id: 'x') }].each do |call|
      assert_equal Close::UNAVAILABLE, assert_raises(Rejected, &call).code
    end
  end
end
