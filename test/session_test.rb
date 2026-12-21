require 'test_helper'

class SessionTest < Minitest::Test
  include CableSupport
  include CableRig
  Cable = GraphqlEncrypted::Cable

  def setup
    configure(cache: ActiveSupport::Cache::MemoryStore.new, key_generator: ActiveSupport::KeyGenerator.new('test-secret-key-base'))
  end

  def test_a_sequence_runs_once_and_its_resend_gets_the_same_ciphertext
    session = start_session
    data = request_data('sequence' => 1)
    runs = 0
    run = proc do
      runs += 1

      { done: true }
    end

    first = session.exchange(data, &run)
    resent = session.exchange(data.merge('issuedAt' => data['issuedAt'] + 1), &run)

    assert_equal [1, first], [runs, resent]
    assert_equal({ 'done' => true }, open_answer(first, data)['body'])

    assert_equal 1, open_answer(first, data)['sequence']
  end

  def test_delivery_invalidation_waits_for_commit_and_keeps_other_sessions
    install_rig
    first_credential = new_credential
    first_session = CableSession.create!(user: CableUser.create!, credential_digest: Digest::SHA256.hexdigest(first_credential), authenticated_at: Time.current)
    first = ready_peer(credential: first_credential, session: first_session)
    credential = new_credential
    second_session = CableSession.create!(user: first.session.user, credential_digest: Digest::SHA256.hexdigest(credential), authenticated_at: Time.current)
    second = ready_peer(credential: credential, session: second_session)
    first.send_frame(:subscribe, id: 'tick', query: 'subscription { tick { value } }')
    second.send_frame(:subscribe, id: 'stop', query: 'subscription { stop { value } }')
    user_id = first.session.user_id
    state = -> { Cable.subscription_state(user_id: user_id, topic: 'tick') }
    CableSession.transaction do
      first.session.update!(ended_at: Time.current)
      assert_equal :live, state.call
      raise ActiveRecord::Rollback
    end
    assert_equal :live, state.call
    first.session.reload.update!(ended_at: Time.current)
    assert_equal :absent, state.call
    assert_equal :live, Cable.subscription_state(user_id: user_id, topic: 'stop')
  ensure
    remove_rig
  end

  def test_logout_broadcasts_after_commit_when_delivery_registry_refuses
    install_rig
    credential = new_credential
    session = CableSession.create!(user: CableUser.create!, credential_digest: Digest::SHA256.hexdigest(credential), authenticated_at: Time.current)
    peer = ready_peer(credential: credential, session: session)
    peer.send_frame(:subscribe, id: 'tick', query: 'subscription { tick { value } }')
    messages = []
    pubsub.subscribe(Cable::Revoke.stream('session', peer.session.id), ->(message) { messages << JSON.parse(message) })
    Cable::DeliverySubscriptions.expects(:end_session).with(user_id: peer.session.user_id, session_id: peer.session.id).once
      .raises(Cable::Rejected.new(Cable::Codes::Close::UNAVAILABLE))

    CableSession.transaction do
      peer.session.update!(ended_at: Time.current)
      assert_empty messages
      assert_nil peer.socket.closed
    end

    assert_equal [{ 'type' => 'revoke', 'reason' => Cable::Codes::Reason::LOGGED_OUT }], messages
    assert_equal [Cable::Codes::Close::NORMAL, ''], peer.socket.closed
    assert_equal Cable::Codes::Reason::LOGGED_OUT, peer.new_frames.last['reason']
  ensure
    remove_rig
  end

  def test_user_replacement_invalidates_only_the_previous_identity
    install_rig
    credential = new_credential
    session = CableSession.create!(user: CableUser.create!, credential_digest: Digest::SHA256.hexdigest(credential), authenticated_at: Time.current)
    peer = ready_peer(credential: credential, session: session)
    peer.send_frame(:subscribe, id: 'tick', query: 'subscription { tick { value } }')
    old_user = session.user_id
    new_user = CableUser.create!
    session.update!(user: new_user)
    replacement = ready_peer(credential: credential, session: session)
    replacement.send_frame(:subscribe, id: 'tick', query: 'subscription { tick { value } }')
    assert_equal :absent, Cable.subscription_state(user_id: old_user, topic: 'tick')
    assert_equal :live, Cable.subscription_state(user_id: new_user.id, topic: 'tick')
    session.update!(user_id: old_user)
    returned = ready_peer(credential: credential, session: session)
    returned.send_frame(:subscribe, id: 'tick', query: 'subscription { tick { value } }')
    assert_equal :live, Cable.subscription_state(user_id: old_user, topic: 'tick')
    returned.connection.close_with(Cable::Codes::Close::NORMAL)
    assert_equal :absent, Cable.subscription_state(user_id: old_user, topic: 'tick')
  ensure
    remove_rig
  end

  def test_logout_with_a_user_change_invalidates_the_previous_identity_before_broadcast
    install_rig
    credential = new_credential
    session = CableSession.create!(user: CableUser.create!, credential_digest: Digest::SHA256.hexdigest(credential), authenticated_at: Time.current)
    peer = ready_peer(credential: credential, session: session)
    peer.send_frame(:subscribe, id: 'tick', query: 'subscription { tick { value } }')
    old_user = session.user_id
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::LOGGED_OUT).once
    session.update!(user: CableUser.create!, ended_at: Time.current)
    assert_nil peer.socket.closed
    assert_equal :absent, Cable.subscription_state(user_id: old_user, topic: 'tick')
  ensure
    remove_rig
  end

  def test_the_same_sequence_with_another_request_conflicts
    session = start_session
    data = request_data('sequence' => 1)
    session.exchange(data) { {} }
    other = data.merge('body' => { 'query' => '{ other }' })

    assert_equal 'SEQUENCE_CONFLICT', open_answer(session.exchange(other) { raise 'must not run' }, other).dig('body', 'error')
  end

  def test_a_skipped_sequence_conflicts
    session = start_session
    data = request_data('sequence' => 3)

    assert_equal 'SEQUENCE_CONFLICT', open_answer(session.exchange(data) { raise 'must not run' }, data).dig('body', 'error')
  end

  def test_a_conflict_reports_the_stored_and_the_sent_sequence_after_the_lock
    session = start_session
    data = request_data('sequence' => 1)
    session.exchange(data) { {} }
    events = []
    report = ->(*, payload) { events << [payload, session.class.connection.transaction_open?] }
    resend = data.merge('body' => { 'query' => '{ other }' })
    skipped = request_data('sequence' => 5)

    ActiveSupport::Notifications.subscribed(report, GraphqlEncrypted::Session::SEQUENCE_CONFLICT_EVENT) do
      session.exchange(resend) { raise 'must not run' }
      session.exchange(skipped) { raise 'must not run' }
      session.exchange(data) { raise 'must not run' }
      session.exchange(request_data('sequence' => 2)) { {} }
    end

    assert_equal [[{ stored_sequence: 1, sent_sequence: 1 }, false], [{ stored_sequence: 1, sent_sequence: 5 }, false]], events
  end

  def test_an_ended_session_answers_session_ended
    session = start_session
    session.update!(ended_at: Time.current)
    data = request_data('sequence' => 1)

    assert_equal 'SESSION_ENDED', open_answer(session.exchange(data) { raise 'must not run' }, data).dig('body', 'error')
  end

  def test_a_raising_block_keeps_the_sequence_free
    session = start_session
    data = request_data('sequence' => 1)

    assert_raises(RuntimeError) { session.exchange(data) { raise 'boom' } }

    assert_equal 0, session.reload.sequence
  end

  def test_a_read_request_id_is_admitted_once_until_its_envelope_expires
    session = start_session
    data = request_data('sequence' => nil)

    assert_nil session.admit_read(data)

    assert_equal 'REPLAYED_REQUEST', session.admit_read(data)
  end

  def test_a_future_read_is_remembered_through_its_last_valid_second
    configure(issued_at_drift: 900)
    travel_to(Time.at(1_800_000_000))
    session = start_session
    data = request_data('sequence' => nil, 'issuedAt' => Time.now.to_i + 900)
    assert_nil session.admit_read(data)

    travel 1800.seconds
    assert_equal 'REPLAYED_REQUEST', Session.find(session.id).admit_read(data)

    travel 1.second
    assert_nil session.admit_read(data.merge('issuedAt' => Time.now.to_i))
  end

  def test_an_ended_session_admits_no_read
    session = start_session
    Session.find(session.id).update!(ended_at: Time.current)

    assert_equal 'REPLAYED_REQUEST', session.admit_read(request_data('sequence' => nil))
  end

  def test_the_read_limit_refuses_new_ids_and_preserves_replay_answers
    rules = GraphqlEncrypted.configuration.limits
    previous = rules.fetch(:session_read)
    GraphqlEncrypted.configuration.limit(:session_read, limit: 1, window: 1.minute)
    session = start_session
    data = request_data('sequence' => nil)
    assert_nil session.admit_read(data)

    assert_equal 'RATE_LIMITED', session.admit_read(request_data('sequence' => nil))
    assert_equal 'REPLAYED_REQUEST', session.admit_read(data)
    assert_empty session.reload.read_requests
  ensure
    rules[:session_read] = previous if previous
  end

  def test_reads_honor_unexpired_sql_ids_during_the_transition_without_writing_back
    session = start_session
    current = request_data('sequence' => nil)
    expired = request_data('sequence' => nil)
    log = { current['requestId'] => Time.now.to_i + 60, expired['requestId'] => Time.now.to_i - 1 }
    session.update!(read_requests: log)

    assert_equal 'REPLAYED_REQUEST', session.admit_read(current)
    assert_nil session.admit_read(expired)
    assert_equal log, session.reload.read_requests
  end

  def test_a_read_that_expires_before_admission_is_refused
    session = start_session
    data = request_data('sequence' => nil, 'issuedAt' => Time.now.to_i - 121)

    assert_equal 'REPLAYED_REQUEST', session.admit_read(data)
  end

  def test_a_credential_finds_its_session_by_digest_only
    session = Session.start_with_credential('secret')

    assert_equal session, Session.find_by_credential('secret')
    assert_equal Digest::SHA256.hexdigest('secret'), session.credential_digest

    assert_equal session, Session.start_with_credential('secret')
  end

  def test_ending_a_session_revokes_its_socket_after_commit_with_logged_out
    session = start_cable_session
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::LOGGED_OUT).once

    CableSession.transaction do
      session.update!(ended_at: Time.current)
      nil
    end
  end

  def test_nothing_is_revoked_before_the_commit
    session = start_cable_session
    Cable::Revoke.expects(:session).never

    CableSession.transaction do
      session.update!(ended_at: Time.current)
      raise ActiveRecord::Rollback
    end
  end

  def test_a_rolled_back_end_does_not_leak_into_the_next_save
    session = start_cable_session
    CableSession.transaction do
      session.update!(ended_at: Time.current)
      raise ActiveRecord::Rollback
    end
    session.reload
    Cable::Revoke.expects(:session).never

    session.update!(sequence: 1)
  end

  def test_a_rolled_back_savepoint_after_the_end_keeps_the_pending_revoke
    session = start_cable_session
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::LOGGED_OUT).once

    CableSession.transaction do
      session.update!(ended_at: Time.current)
      CableSession.transaction(requires_new: true) do
        session.update!(sequence: 1)
        raise ActiveRecord::Rollback
      end
    end
  end

  def test_another_instance_of_the_row_saved_later_in_the_same_transaction_keeps_the_revoke
    saved_flag = ActiveRecord::Base.run_commit_callbacks_on_first_saved_instances_in_transaction
    ActiveRecord::Base.run_commit_callbacks_on_first_saved_instances_in_transaction = false
    session = start_cable_session(user: CableUser.create!)
    other = CableSession.find(session.id)
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::RECONNECT).once

    CableSession.transaction do
      session.update!(user: CableUser.create!)
      other.update!(sequence: 1)
    end
  ensure
    ActiveRecord::Base.run_commit_callbacks_on_first_saved_instances_in_transaction = saved_flag
  end

  def test_the_session_released_inside_exchange_revokes_with_reconnect
    session = start_cable_session(user: CableUser.create!)
    data = request_data('sequence' => 1)
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::RECONNECT).once

    session.exchange(data) do
      session.assign_attributes(user: nil, authenticated_at: nil)
      session.save!
      {}
    end
  end

  def test_a_save_in_exchange_through_a_second_instance_and_a_job_instance_still_revokes
    session = start_cable_session(user: CableUser.create!)
    data = request_data('sequence' => 1)
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::RECONNECT).once

    session.exchange(data) do
      session.update!(user: CableUser.create!)
      CableSession.find(session.id).update!(authenticated_at: Time.current)
      {}
    end
  end

  def test_a_user_change_after_the_end_in_one_transaction_still_sends_logged_out_once
    session = start_cable_session(user: CableUser.create!)
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::LOGGED_OUT).once

    CableSession.transaction do
      session.update!(ended_at: Time.current)
      session.update!(user: CableUser.create!)
    end
  end

  def test_the_release_inside_exchange_revokes_under_a_non_joinable_outer_transaction_like_transactional_tests
    session = start_cable_session(user: CableUser.create!)
    other = CableSession.find(session.id)
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::RECONNECT).once

    CableSession.transaction(joinable: false) do
      session.exchange(request_data('sequence' => 1)) do
        session.update!(user: nil)
        other.update!(authenticated_at: Time.current)
        {}
      end
    end
  end

  def test_the_same_change_in_the_outer_transaction_and_a_committed_savepoint_publishes_once
    session = start_cable_session(user: CableUser.create!)
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::RECONNECT).once

    CableSession.transaction do
      session.update!(user: CableUser.create!)
      CableSession.transaction(requires_new: true) { session.update!(user: CableUser.create!) }
    end
  end

  def test_a_change_made_before_a_rolled_back_savepoint_stays_and_the_savepoint_adds_nothing
    session = start_cable_session(user: CableUser.create!)
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::RECONNECT).once

    CableSession.transaction do
      session.update!(user: CableUser.create!)
      CableSession.transaction(requires_new: true) do
        session.update!(ended_at: Time.current)
        raise ActiveRecord::Rollback
      end
    end
  end

  def test_a_change_inside_a_rolled_back_savepoint_publishes_nothing
    session = start_cable_session(user: CableUser.create!)
    Cable::Revoke.expects(:session).never

    CableSession.transaction do
      CableSession.transaction(requires_new: true) do
        session.update!(user: CableUser.create!)
        raise ActiveRecord::Rollback
      end
    end
  end

  def test_a_change_inside_a_committed_savepoint_publishes_once
    session = start_cable_session(user: CableUser.create!)
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::RECONNECT).once

    CableSession.transaction do
      CableSession.transaction(requires_new: true) { session.update!(user: CableUser.create!) }
    end
  end

  def test_two_updates_with_the_same_reason_in_one_transaction_publish_once
    session = start_cable_session(user: CableUser.create!)
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::RECONNECT).once

    CableSession.transaction do
      session.update!(user: CableUser.create!)
      session.update!(user: CableUser.create!)
    end
  end

  def test_an_update_of_an_already_ended_session_publishes_no_new_logged_out
    session = start_cable_session(ended_at: 1.hour.ago)
    Cable::Revoke.expects(:session).never

    session.update!(ended_at: Time.current)

    session.update!(sequence: 1)
  end

  def test_two_sessions_changed_in_one_transaction_publish_once_each
    first = start_cable_session(user: CableUser.create!)
    second = start_cable_session(user: CableUser.create!)
    Cable::Revoke.expects(:session).with(first.id, reason: Cable::Codes::Reason::RECONNECT).once
    Cable::Revoke.expects(:session).with(second.id, reason: Cable::Codes::Reason::LOGGED_OUT).once

    CableSession.transaction do
      first.update!(user: CableUser.create!)
      second.update!(ended_at: Time.current)
    end
  end

  def test_a_save_in_another_fiber_is_published_by_the_commit_of_the_outer_fiber
    session = start_cable_session(user: CableUser.create!)
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::RECONNECT).once

    CableSession.transaction do
      Fiber.new { session.update!(user: CableUser.create!) }.resume
    end
  end

  def test_a_plan_survives_garbage_collection_between_the_save_and_the_commit
    session = start_cable_session(user: CableUser.create!)
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::RECONNECT).once

    CableSession.transaction do
      session.update!(user: CableUser.create!)
      5.times { GC.start(full_mark: true, immediate_sweep: true) }
      GC.compact
    end
  end

  def test_a_rolled_back_plan_leaves_nothing_for_a_later_transaction
    rolled_back = start_cable_session(user: CableUser.create!)
    committed = start_cable_session(user: CableUser.create!)
    Cable::Revoke.expects(:session).with(rolled_back.id, anything).never
    Cable::Revoke.expects(:session).with(committed.id, reason: Cable::Codes::Reason::RECONNECT).once

    held = nil
    CableSession.transaction do
      held = CableSession.connection.current_transaction
      rolled_back.update!(user: CableUser.create!)
      raise ActiveRecord::Rollback
    end

    committed.update!(user: CableUser.create!)

    assert_predicate held.state, :rolledback?
  end

  def test_an_outer_reconnect_and_a_committed_savepoint_end_publish_logged_out_once
    session = start_cable_session(user: CableUser.create!)
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::LOGGED_OUT).once

    CableSession.transaction do
      session.update!(user: CableUser.create!)
      CableSession.transaction(requires_new: true) { session.update!(ended_at: Time.current) }
    end
  end

  def test_changing_the_user_revokes_with_reconnect
    session = start_cable_session(user: CableUser.create!)
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::RECONNECT).once

    session.update!(user: CableUser.create!)
  end

  def test_releasing_the_user_revokes_with_reconnect
    session = start_cable_session(user: CableUser.create!)
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::RECONNECT).once

    session.update!(user: nil)
  end

  def test_ending_wins_over_a_user_change_in_one_transaction
    session = start_cable_session(user: CableUser.create!)
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::LOGGED_OUT).once

    CableSession.transaction do
      session.update!(user: nil)
      session.update!(ended_at: Time.current)
    end
  end

  def test_other_changes_and_the_first_sign_in_revoke_nothing
    Cable::Revoke.expects(:session).never
    session = start_cable_session

    session.update!(sequence: 1, authenticated_at: Time.current)

    session.update!(user: CableUser.create!)
  end

  def test_a_session_without_a_user_column_still_ends_with_logged_out
    session = start_session
    Cable::Revoke.expects(:session).with(session.id, reason: Cable::Codes::Reason::LOGGED_OUT).once

    session.update!(ended_at: Time.current)
  end

  def test_a_receipt_hook_answers_a_conflict_with_the_stored_sequence_and_spends_nothing
    session = start_session(sequence: 4)
    data = request_data('sequence' => 9)
    seen = []
    events = []
    hook = lambda do |stored, sequential|
      seen << [stored, sequential]

      [{ receipt: 'done', receiptIds: ['7'], 'error' => 'OTHER', serverSequence: 0 }, true]
    end

    answer = ActiveSupport::Notifications.subscribed(->(*, payload) { events << payload }, GraphqlEncrypted::Session::SEQUENCE_CONFLICT_EVENT) do
      session.exchange(data, receipt: hook) { raise 'must not run' }
    end

    assert_equal [[4, false]], seen
    assert_equal({ 'receipt' => 'done', 'receiptIds' => ['7'], 'error' => 'SEQUENCE_CONFLICT', 'serverSequence' => 4 }, open_answer(answer, data)['body'])
    assert_nil open_answer(answer, data)['sequence']
    assert_equal [{ stored_sequence: 4, sent_sequence: 9 }], events
    assert_equal [4, nil, nil], session.reload.values_at(:sequence, :request_digest, :encrypted_response)
  end

  def test_a_receipt_hook_cannot_run_the_write_on_a_conflict
    session = start_session
    runs = 0
    hook = ->(_stored, _sequential, &execute) { [execute.call, true] }

    error = assert_raises(ArgumentError) { session.exchange(request_data('sequence' => 3), receipt: hook) { runs += 1 } }

    assert_match 'next sequence', error.message
    assert_equal [0, 0], [runs, session.reload.sequence]
  end

  def test_a_receipt_hook_runs_the_write_at_the_next_sequence
    session = start_session
    data = request_data('sequence' => 1)
    seen = []
    hook = lambda do |stored, sequential, &execute|
      seen << [stored, sequential]

      [execute.call, true]
    end

    answer = session.exchange(data, receipt: hook) { { done: true } }

    assert_equal [[0, true]], seen
    assert_equal [1, { 'done' => true }], open_answer(answer, data).values_at('sequence', 'body')
    assert_equal 1, session.reload.sequence
  end

  def test_a_write_the_receipt_hook_knows_as_done_spends_the_number_and_its_resend_skips_the_hook
    session = start_session
    data = request_data('sequence' => 1)
    calls = 0
    hook = lambda do |_stored, _sequential|
      calls += 1

      [{ receipt: 'done' }, true]
    end

    first = session.exchange(data, receipt: hook) { raise 'must not run' }
    resent = session.exchange(data, receipt: hook) { raise 'must not run' }

    assert_equal [first, 1, 1], [resent, calls, session.reload.sequence]
    assert_equal [1, { 'receipt' => 'done' }], open_answer(first, data).values_at('sequence', 'body')
  end

  def test_a_receipt_hook_that_does_not_consume_keeps_the_number_free
    session = start_session
    data = request_data('sequence' => 1)

    answer = session.exchange(data, receipt: ->(*) { [{ error: 'OPERATION_MISMATCH' }, false] }) { raise 'must not run' }

    assert_equal [nil, { 'error' => 'OPERATION_MISMATCH' }], open_answer(answer, data).values_at('sequence', 'body')
    assert_equal [0, nil], session.reload.values_at(:sequence, :request_digest)
  end

  def test_an_admit_failure_is_answered_before_the_receipt_hook_at_any_sequence
    session = start_session
    hook = ->(*) { raise 'must not ask' }

    [1, 5].each do |sequence|
      data = request_data('sequence' => sequence)
      answer = session.exchange(data, admit: -> { { error: 'MISS' } }, receipt: hook) { raise 'must not run' }

      assert_equal [nil, { 'error' => 'MISS' }], open_answer(answer, data).values_at('sequence', 'body')
    end

    assert_equal 0, session.reload.sequence
  end

  def test_an_inactive_session_never_reaches_the_receipt_hook
    hook = ->(*) { raise 'must not ask' }
    ended = start_session
    ended.update!(ended_at: Time.current)
    unsigned = start_session
    unsigned.update!(authenticated_at: nil)
    refused = start_session
    refused.define_singleton_method(:refusal) { 'ACCOUNT_LOCKED' }

    { ended => [1, 'SESSION_ENDED'], unsigned => [1, 'PERFORMED'], refused => [1, 'PERFORMED'] }.each do |session, (sequence, error)|
      data = request_data('sequence' => sequence)
      answer = session.exchange(data, receipt: hook) { { error: 'PERFORMED' } }

      assert_equal({ 'error' => error }, open_answer(answer, data)['body'])
    end

    [ended, unsigned, refused].each do |session|
      data = request_data('sequence' => 7)
      answer = session.exchange(data, receipt: hook) { raise 'must not run' }

      assert_equal({ 'error' => 'SEQUENCE_CONFLICT' }, open_answer(answer, data)['body'])
    end
  end

  private

  def start_cable_session(**attrs)
    CableSession.create!(credential_digest: SecureRandom.hex(16), **attrs)
  end
end
