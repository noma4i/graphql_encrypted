# Session record of an encrypted client. Include it in an ActiveRecord model whose table has the columns
# listed in the README: the record keeps the last sequence with its sealed answer, so a resent mutation gets
# the same ciphertext back and never runs twice.
#
# The record reads +user+ (the signed-in account, nil before sign-in). Override +refusal+ and +diagnostic_tags+ to take part in
# GraphQL gating and error reports.
#
# After the commit that sets +ended_at+ the live socket of the session closes with LOGGED_OUT; after the commit that changes or clears a
# +user_id+ it closes with RECONNECT. A rolled back change closes nothing.
#
# @see GraphqlEncrypted::SecureController
# @see GraphqlEncrypted::Cable::Revoke
module GraphqlEncrypted::Session
  extend ActiveSupport::Concern

  REVOCATIONS = ObjectSpace::WeakKeyMap.new
  SEQUENCE_CONFLICT_EVENT = 'sequence_conflict.graphql_encrypted'.freeze

  included do
    after_update :note_revocation
  end

  class_methods do
    def digest_credential(credential)
      Digest::SHA256.hexdigest(credential)
    end

    def find_by_credential(credential)
      find_by(credential_digest: digest_credential(credential))
    end

    def start_with_credential(credential)
      create_or_find_by!(credential_digest: digest_credential(credential))
    end
  end

  def signed_in?
    authenticated_at.present? && ended_at.nil?
  end

  # Error code that refuses GraphQL for this signed-in session (a locked account), nil to serve it.
  def refusal
    nil
  end

  # Called on every ping of an encrypted socket; override it to record that the user is online.
  def touch_presence
  end

  # Called after the hello of an encrypted socket; defaults to `touch_presence`, override it to treat a new socket differently from a ping.
  def connect_presence
    touch_presence
  end

  # Tags added to an error report of this session, resolved only when a report is sent.
  def diagnostic_tags
    {}
  end

  # Runs the block once per sequence number and seals its answer under the session lock.
  # @param data [Hash] opened request with an Integer sequence
  # @param admit [#call, nil] answers a failure Hash (sealed without a sequence, the sequence is not spent) or nil to run the block
  # @param receipt [#call, nil] write receipt hook, called as +receipt.call(stored, sequential, &execute)+ and answering +[result, consume]+:
  #   +stored+ is the last accepted sequence, +sequential+ tells that the request carries the next one, +execute+ runs the block of this call
  #   (ArgumentError unless +sequential+). At the next sequence a true +consume+ stores +result+ as the answer and spends the number, a false
  #   one seals +result+ without a sequence. On any other number +result+ is sealed with +error+ SEQUENCE_CONFLICT and +serverSequence+, and
  #   +consume+ is ignored.
  # @note Under one lock: a resend of the last sequence gets the stored answer first, then a sequence that is not the next one gets SEQUENCE_CONFLICT, an ended session SESSION_ENDED, and only then +admit+ runs, so a resend is answered even when the persisted query store lost its hash. Logout does not use it (see +revoke+).
  # @note +receipt+ serves a signed-in session without a +refusal+ only, every other session is answered as without it. It is asked after +admit+, so an +admit+ failure is answered at any sequence, a wrong one too.
  # @note A conflict publishes SEQUENCE_CONFLICT_EVENT with the stored and the sent sequence (no ids, no payload) after the lock is released; sent equal to stored means a resend with another digest.
  def exchange(data, admit: nil, receipt: nil)
    conflict = nil
    answer = with_lock do
      digest = GraphqlEncrypted::Envelope.digest(data)
      next encrypted_response if sequence == data['sequence'] && request_digest == digest

      sequential = data['sequence'] == sequence + 1
      receipted = receipt && signed_in? && !refusal
      unless sequential || receipted
        conflict = { stored_sequence: sequence, sent_sequence: data['sequence'] }

        next GraphqlEncrypted::Envelope.seal(data, { error: 'SEQUENCE_CONFLICT' })
      end
      next GraphqlEncrypted::Envelope.seal(data, { error: 'SESSION_ENDED' }) if ended_at

      failure = admit&.call
      next GraphqlEncrypted::Envelope.seal(data, failure) if failure

      execute = proc do
        refuse_execution unless sequential

        yield
      end
      outcome = receipted ? receipt.call(sequence, sequential, &execute) : [yield, true]
      result = outcome.fetch(0)
      unless sequential
        conflict = { stored_sequence: sequence, sent_sequence: data['sequence'] }

        next GraphqlEncrypted::Envelope.seal(data, result.stringify_keys.merge('error' => 'SEQUENCE_CONFLICT', 'serverSequence' => sequence))
      end
      next GraphqlEncrypted::Envelope.seal(data, result) unless outcome.fetch(1)

      update!(sequence: data['sequence'], request_digest: digest, encrypted_response: GraphqlEncrypted::Envelope.seal(data, result, sequence: data['sequence']))

      encrypted_response
    end
    ActiveSupport::Notifications.instrument(SEQUENCE_CONFLICT_EVENT, conflict) if conflict

    answer
  end

  # Ends the session under the session lock and seals { revoked: true }; an ended session runs nothing and answers the same.
  # @param data [Hash] opened request with any sequence or none
  # @note The answer echoes the sequence of the request (nil when absent); +sequence+, +request_digest+ and +encrypted_response+ stay as they are.
  def revoke(data)
    with_lock do
      unless ended_at
        yield
        update!(ended_at: Time.current)
      end

      GraphqlEncrypted::Envelope.seal(data, { revoked: true }, sequence: data['sequence'])
    end
  end

  # Admits a read once per requestId without a write or a row lock. Answers nil when the read is admitted, REPLAYED_REQUEST for a replay, an
  # ended or deleted session and RATE_LIMITED past the +session_read+ limit of the session; raises KeyError when the cache cannot tell.
  # @note The claim lives in the configured cache until the last second the envelope accepts (issuedAt + Envelope.past_limit, inclusive). Ids
  #   that an older release wrote to +read_requests+ are still refused until they expire; nothing writes the column now.
  def admit_read(data)
    request_id = data['requestId']
    expires_at = data['issuedAt'] + GraphqlEncrypted::Envelope.past_limit
    now = Time.now.to_i

    return 'REPLAYED_REQUEST' unless self.class.exists?(id: id, ended_at: nil)
    return 'REPLAYED_REQUEST' if expires_at < now || read_requests[request_id].to_i >= now

    cache = GraphqlEncrypted.setting(:cache)
    key = "graphql_encrypted:read:#{GraphqlEncrypted::Secrets.digest('read.request', credential_digest, request_id)}"

    unless GraphqlEncrypted::Limiter.take?(:session_read, credential_digest)
      return cache.exist?(key) ? 'REPLAYED_REQUEST' : 'RATE_LIMITED'
    end

    claimed = cache.write(key, true, unless_exist: true, expires_in: expires_at - now + 1)
    raise KeyError, 'The read replay cache did not answer the claim' if claimed.nil?

    claimed ? nil : 'REPLAYED_REQUEST'
  end

  # Returns the record to attributes read before a savepoint that was rolled back, so nothing the savepoint changed in memory reaches a later save
  # and its pending revocation is dropped.
  def restore_snapshot(snapshot)
    assign_attributes(snapshot)

    clear_changes_information
  end

  private

  def refuse_execution
    raise ArgumentError, 'A receipt hook runs the write at the next sequence only'
  end

  def note_revocation
    reason = revocation_reason

    return unless reason

    connection = self.class.connection
    transaction = connection.current_transaction
    entries = REVOCATIONS[connection] ||= []
    entries.reject! { |entry_transaction, _plans| entry_transaction.state.rolledback? }
    entry = entries.find { |entry_transaction, _plans| entry_transaction.equal?(transaction) } || entries.push([transaction, []]).last
    users = if has_attribute?(:user_id)
      if reason == GraphqlEncrypted::Cable::Codes::Reason::RECONNECT
        [user_id_before_last_save].compact
      else
        [user_id, (user_id_before_last_save if saved_change_to_user_id?)].compact
      end
    else
      []
    end
    entry.last << [id, reason, users]

    ActiveRecord.after_all_transactions_commit { publish_revocations(connection) }
  end

  def publish_revocations(connection)
    # Rails 8.1 gives no public way to ask a transaction whether it rolled back, so this reads transaction.state; the gem tests fail if that changes.
    entries = REVOCATIONS.delete(connection) || []
    surviving = entries.reject { |transaction, _plans| transaction.state.rolledback? }.flat_map(&:last)

    surviving.group_by(&:first).each do |id, entries_of_session|
      reasons = entries_of_session.map { |entry| entry[1] }
      reason = reasons.include?(GraphqlEncrypted::Cable::Codes::Reason::LOGGED_OUT) ? GraphqlEncrypted::Cable::Codes::Reason::LOGGED_OUT : reasons.first
      entries_of_session.flat_map(&:last).uniq.each do |user_id|
        if reason == GraphqlEncrypted::Cable::Codes::Reason::LOGGED_OUT
          GraphqlEncrypted::Cable::DeliverySubscriptions.end_session(user_id: user_id, session_id: id)
        else
          GraphqlEncrypted::Cable::DeliverySubscriptions.detach_session(user_id: user_id, session_id: id)
        end
      rescue GraphqlEncrypted::Cable::Rejected
        nil
      end
      GraphqlEncrypted::Cable::Revoke.session(id, reason: reason)
    end
  end

  def revocation_reason
    return GraphqlEncrypted::Cable::Codes::Reason::LOGGED_OUT if saved_change_to_ended_at?(from: nil)

    GraphqlEncrypted::Cable::Codes::Reason::RECONNECT if user_replaced?
  end

  def user_replaced?
    has_attribute?(:user_id) && saved_change_to_user_id? && user_id_before_last_save
  end
end
