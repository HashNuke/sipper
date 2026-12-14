defmodule Sipper.OfferAnswer do
  @moduledoc """
  Offer/answer bookkeeping for one dialog negotiation.

  RFC 3264 allows at most one outstanding offer per negotiation. Sipper keeps
  the application's SDP bytes untouched, correlates an answer with the exchange
  that produced it, suppresses duplicate answers and rolls back to the prior
  agreed body when a change is rejected. Media interpretation stays outside
  this module.
  """

  alias Sipper.Message

  defstruct negotiation_id: nil,
            agreed: nil,
            agreed_content_type: nil,
            pending: nil,
            last: nil,
            early: %{}

  @type direction :: :local | :remote

  @type t :: %__MODULE__{
          negotiation_id: term(),
          agreed: binary() | nil,
          agreed_content_type: binary() | nil,
          pending: map() | nil,
          last: map() | nil,
          early: %{binary() => {binary(), binary() | nil}}
        }

  @doc false
  @spec target_generation(binary(), binary(), non_neg_integer()) :: non_neg_integer()
  def target_generation(target, target, generation), do: generation
  def target_generation(_, _, generation), do: generation + 1

  @doc false
  @spec response_choice(:open | {:sent, Message.t()}, Message.t()) :: Message.t()
  def response_choice({:sent, final}, _), do: final
  def response_choice(:open, response), do: response

  # RFC 3261 §14.2. Check collisions before deciding an offerless request.
  @doc false
  @spec incoming(:incoming | :outgoing | :idle, boolean()) :: 491 | 500 | 488 | :offer
  def incoming(:outgoing, _), do: 491
  def incoming(:incoming, _), do: 500
  def incoming(:idle, true), do: :offer
  def incoming(:idle, false), do: 488

  # RFC 6141 §4.7. Only an unambiguous Contact replaces the target.
  @doc false
  @spec refresh_target(binary(), binary() | nil, boolean()) :: binary()
  def refresh_target(old, _, false), do: old
  def refresh_target(old, nil, true), do: old
  def refresh_target(_, target, true), do: target

  # RFC 3261 §14.1. Timer L can outlast the successful ACK.
  @doc false
  @spec awaiting_ack?(Sipper.Transaction.state(), boolean()) :: boolean()
  def awaiting_ack?(_, true), do: true
  def awaiting_ack?(:proceeding, false), do: true
  def awaiting_ack?(:completed, false), do: true
  def awaiting_ack?(_, false), do: false

  @doc false
  @spec reconsider?(
          :candidate | :loser | {:cancelled, Sipper.CallCancellation.cause()},
          boolean()
        ) :: boolean()
  def reconsider?(_, false), do: false
  def reconsider?(:candidate, true), do: true
  def reconsider?(_, true), do: false

  @doc false
  @spec blocks_primary?(binary() | nil, binary(), boolean()) :: boolean()
  def blocks_primary?(leg, leg, _), do: true
  def blocks_primary?(_, _, private), do: not private

  # An accepted transaction can contain an ACKed, unusable sibling.
  # A still-deferred final must reach the worker before primary consent.
  @doc false
  @spec prack_window?(Sipper.Transaction.state(), boolean()) :: boolean()
  def prack_window?(:proceeding, _), do: true
  def prack_window?(:accepted, pending), do: if(pending, do: false, else: true)
  def prack_window?(_, _), do: false

  # RFC 3262 §3. A local offer can still receive a new answer on
  # another fork. Preserve known delayed-offer siblings independently.
  @doc false
  @spec premature_mode(boolean(), boolean()) :: :loser | :terminate
  def premature_mode(true, _), do: :loser
  def premature_mode(false, true), do: :loser
  def premature_mode(false, false), do: :terminate

  @doc false
  @spec private_prack?(Sipper.CallFlow.phase(), boolean()) :: boolean()
  def private_prack?(:ended, _), do: true
  def private_prack?(:ending, _), do: true
  def private_prack?(_, current), do: not current

  @doc false
  @spec rel_option?(Message.t(), binary()) :: boolean()
  def rel_option?(response, header) do
    response
    |> Message.get_all(header)
    |> Enum.flat_map(&String.split(&1, ","))
    |> Enum.any?(&Regex.match?(~r/\A[ \t]*100rel[ \t]*\z/i, &1))
  end

  @doc false
  @spec rseq(Message.t()) :: pos_integer() | nil
  def rseq(response) do
    with [value] <- Message.get_all(response, "RSeq"),
         digits = String.trim_leading(value, "0"),
         true <- Regex.match?(~r/\A[0-9]{1,10}\z/, digits),
         {n, ""} <- Integer.parse(digits) do
      n
    else
      _ -> nil
    end
  end

  # RFC 3262 §§3–5. The 100 Trying exception precedes negotiation.
  @doc false
  @spec provisional(Sipper.CallFlow.reliable(), boolean()) ::
          :incompatible | :preview | :reliable | :unsolicited
  def provisional(:required, required), do: if(required, do: :reliable, else: :incompatible)
  def provisional(:disabled, required), do: if(required, do: :unsolicited, else: :preview)
  def provisional(:supported, required), do: if(required, do: :reliable, else: :preview)

  # RFC 3261 §8.1.3.5. Dropping a mandatory extension on retry
  # would silently change the policy selected by the application.
  @doc false
  @spec failure_kind(300..699, boolean()) :: :reliable_required | :sip_final
  def failure_kind(420, true), do: :reliable_required
  def failure_kind(421, true), do: :reliable_required
  def failure_kind(_, _), do: :sip_final

  @typep cause :: Sipper.CallCancellation.cause()
  # The PRACK cutoff message runs in order with already queued INVITE finals.
  @doc false
  @spec inline_reserve?(boolean(), boolean()) :: boolean()
  def inline_reserve?(true, _reserved), do: false
  def inline_reserve?(false, reserved), do: reserved

  @doc false
  @spec early_eligible?(Sipper.CallFlow.phase(), boolean()) :: boolean()
  def early_eligible?(:answering, _), do: false
  def early_eligible?(_, pending), do: pending

  @doc false
  @spec early_mode(boolean(), cause() | nil, :live | {:expired, cause()}) ::
          :candidate | :loser | {:cancelled, cause()}
  def early_mode(false, _, _), do: :loser
  def early_mode(true, nil, {:expired, cause}), do: {:cancelled, cause}
  def early_mode(true, nil, :live), do: :candidate
  def early_mode(true, cause, _), do: {:cancelled, cause}

  @typep generation :: non_neg_integer() | {reference(), non_neg_integer()}
  @doc false
  @spec current_invite?(generation(), generation()) :: boolean()
  def current_invite?(current, original), do: current === original

  @doc false
  @spec visible_cleanup?(boolean(), :candidate | :loser | {:cancelled, cause()}) :: boolean()
  def visible_cleanup?(false, :candidate), do: true
  def visible_cleanup?(_, _), do: false

  @doc false
  @spec release_pending?(:early_only | :all, boolean()) :: boolean()
  def release_pending?(:early_only, prack), do: prack
  def release_pending?(:all, _), do: true

  @doc false
  @spec visible_retirement?(:loser | {:cancelled, cause()}) :: boolean()
  def visible_retirement?({:cancelled, _}), do: true
  def visible_retirement?(:loser), do: false

  @doc false
  @spec bye_order(early_answer(), :loser | {:cancelled, cause()}) :: :wait | :private | :visible
  def bye_order(:waiting, _), do: :wait
  def bye_order(_, :loser), do: :private
  def bye_order(_, _), do: :visible

  @type early_answer :: {:answered, {binary(), binary()}} | :declined | :waiting
  @doc false
  @spec prack_final(early_answer(), :candidate | :loser | {:cancelled, term()}) ::
          :select | :retire
  def prack_final({:answered, _}, mode), do: if(mode === :candidate, do: :select, else: :retire)
  def prack_final(_, _), do: :retire

  @doc false
  @spec prack_action(:delayed | {binary(), binary()}, pos_integer() | nil, boolean()) ::
          :offer | :missing | :empty
  def prack_action(:delayed, nil, body), do: if(body, do: :offer, else: :missing)
  def prack_action(_, _, _), do: :empty

  # RFC 3262 §4. Retain only the highest missing sequence number.
  @doc false
  @spec expiry(boolean(), :setup_timeout | :ring_timeout) ::
          :sequence_gap | :setup_timeout | :ring_timeout
  def expiry(true, _), do: :sequence_gap
  def expiry(false, deadline), do: deadline

  @doc false
  @spec gap?(pos_integer() | nil, pos_integer()) :: boolean()
  def gap?(seq, seq), do: false
  def gap?(nil, _), do: false
  def gap?(previous, n), do: n > previous + 1 and n <= 4_294_967_295

  @doc false
  @spec remaining_gap(pos_integer() | nil, pos_integer()) :: pos_integer() | nil
  def remaining_gap(seq, seq), do: nil
  def remaining_gap(highest, _), do: highest

  # RFC 3262 §4, verified errata 4601–4604. Inputs are validated
  # sequence numbers for the same dialog and initial INVITE CSeq.
  @doc false
  @spec in_order?(pos_integer() | nil, pos_integer()) :: boolean()
  def in_order?(nil, rseq), do: rseq >= 1 and rseq <= 2_147_483_647
  def in_order?(previous, rseq), do: rseq == previous + 1 and rseq <= 4_294_967_295

  # RFC 3262 §4. Branch and sent-by are checked by the transaction first.
  @doc false
  @spec same_invite?(term(), term(), term(), term(), term(), term()) :: boolean()
  def same_invite?(id, tag, seq, id, tag, seq), do: true
  def same_invite?(_, _, _, _, _, _), do: false

  # RFC 3261 §§7.3.1, 13.2.2.1 and 15.1.1.
  @doc false
  @spec valid_tags?([binary() | {:invalid, binary()}]) :: boolean()
  def valid_tags?([]), do: true
  def valid_tags?([{:invalid, _}]), do: false
  def valid_tags?([""]), do: false
  def valid_tags?([_]), do: true
  def valid_tags?(_), do: false

  @doc false
  @spec early_target(boolean(), binary() | nil, binary() | nil) :: binary() | nil
  def early_target(true, _, target), do: target
  def early_target(false, current, _), do: current

  @doc false
  @spec early_route(:new | {:known, Sipper.Dialog.t()}, Sipper.Dialog.t()) :: Sipper.Dialog.t()
  def early_route({:known, first}, _), do: first
  def early_route(:new, current), do: current

  @doc false
  @spec bye_result(200..699, :retried | :unchallenged) ::
          {:bye, :confirmed | :gone, :retried | :unchallenged} | :failed
  def bye_result(status, auth) when status < 300, do: {:bye, :confirmed, auth}
  def bye_result(481, auth), do: {:bye, :gone, auth}
  def bye_result(_, _), do: :failed

  @doc false
  @spec same_prack?(boolean(), binary() | nil, binary() | nil) :: boolean()
  def same_prack?(true, left, right), do: left == right
  def same_prack?(_, _, _), do: false

  @doc false
  @spec combine_cleanup(Sipper.CallFlow.cleanup() | nil, Sipper.CallFlow.cleanup()) ::
          Sipper.CallFlow.cleanup()
  def combine_cleanup({:failed, _} = failure, _), do: failure
  def combine_cleanup(_, {:failed, _} = failure), do: failure
  def combine_cleanup({:unconfirmed, _} = pending, _), do: pending
  def combine_cleanup({:bye, _, :retried}, {:bye, outcome, _}), do: {:bye, outcome, :retried}
  def combine_cleanup(_, latest), do: latest

  # RFC 3262 §4 and RFC 3261 §13.2.2.4. Final responses may cross
  # outstanding PRACKs from the selected dialog or a different fork.
  @doc false
  @spec prack_failure(Sipper.CallFlow.phase(), binary() | nil, binary(), boolean()) ::
          :cancel | :bye | :ignore
  def prack_failure(_, _, _, true), do: :ignore
  def prack_failure(:confirmed, leg, leg, false), do: :bye
  def prack_failure(:calling, _, _, false), do: :cancel
  def prack_failure(_, _, _, _), do: :ignore

  @doc false
  @spec selection(:missing | :answered, boolean()) :: :private | :fail | :select
  def selection(:missing, other), do: if(other, do: :private, else: :fail)
  def selection(:answered, _), do: :select

  @type stage :: :none | :preview | :complete
  @type phase :: :preview | :reliable | :final
  @type description :: {binary(), binary()}

  # RFC 3261 §14.1. The application renews intent after the guard expires.
  @doc false
  @spec glare_wait?(integer(), integer()) :: boolean()
  def glare_wait?(now, deadline), do: now < deadline

  # RFC 3261 §12.2.1.2. A re-INVITE cannot replace the route set.
  @doc false
  @spec ack_routes(boolean(), [binary()], [binary()]) :: [binary()]
  def ack_routes(true, original, _), do: original
  def ack_routes(false, _, learned), do: learned

  # RFC 6141 §§3.3–3.5 and 4.7. An unreliable preview does not execute
  # the proposed change. An unanswered success still refreshes the target.
  @type change_result :: :answered | :rejected | :missing
  @doc false
  @spec change(change_result(), description() | nil, description(), binary(), binary() | nil) ::
          {description() | nil, binary() | nil}
  @spec change(:missing, description() | nil, :none, binary(), binary() | nil) ::
          {description() | nil, binary() | nil}
  def change(:rejected, old, _, target, _), do: {old, target}
  def change(:missing, old, _, _, contact), do: {old, contact}
  def change(:answered, _, offered, _, contact), do: {offered, contact}

  # RFC 6337 §3.1.1. A later body never replaces the first. Keep
  # only a mismatch flag even if the original bytes reappear later.
  @doc false
  @spec copy_mismatch?(boolean(), boolean()) :: boolean()
  def copy_mismatch?(true, _), do: true
  def copy_mismatch?(_, changed), do: changed

  # RFC 3261 §13.2.1, RFC 6337 §3.1.1. A preview alone cannot
  # complete the exchange. A later reliable copy promotes the first bytes.
  @doc false
  @spec delivery(stage(), phase(), boolean()) :: :deliver | :confirm | :ignore | :missing
  def delivery(:complete, _, _), do: :ignore
  def delivery(:preview, :preview, _), do: :ignore
  def delivery(:none, _, true), do: :deliver
  def delivery(:preview, _, true), do: :confirm
  def delivery(_, :final, false), do: :missing
  def delivery(_, _, false), do: :ignore

  # RFC 3261 §§20.11, 20.15. Only a session description is an answer.
  @doc false
  @spec description(Message.t()) :: description() | nil
  def description(response) do
    with [mime] <- Message.get_all(response, "Content-Type"),
         true <- Sipper.CallContentType.valid?(mime) and session_body?(mime),
         true <- session_disposition?(Message.get_all(response, "Content-Disposition")),
         bytes when is_binary(bytes) and bytes != "" <- Message.body(response) do
      {mime, bytes}
    else
      _ -> nil
    end
  end

  @spec session_disposition?([binary()]) :: boolean()
  defp session_disposition?([]), do: true

  defp session_disposition?([value]) do
    value
    |> String.split(";", parts: 2)
    |> hd()
    |> String.trim()
    |> String.downcase()
    |> Kernel.==("session")
  end

  defp session_disposition?(_), do: false

  @doc "Starts a negotiation, usually keyed by Call-ID and dialog tags."
  @spec new(term()) :: t()
  def new(negotiation_id), do: %__MODULE__{negotiation_id: negotiation_id}

  @doc "Records a local offer. Fails while another offer is outstanding."
  @spec offer(t(), term(), binary(), binary() | nil) :: {:ok, t()} | {:error, term()}
  def offer(state, exchange_id, body, content_type \\ nil)

  def offer(%__MODULE__{pending: nil} = state, exchange_id, body, content_type) do
    pending = pending(exchange_id, :local, body, content_type)
    {:ok, %{state | pending: pending}}
  end

  def offer(%__MODULE__{pending: pending}, _exchange_id, _body, _content_type) do
    {:error, {:offer_pending, pending.exchange_id}}
  end

  @doc """
  Records an offer received from the peer, for example in a delayed-offer 200.

  The application supplies the answer with `answer/4` and sends those exact
  bytes.
  """
  @spec remote_offer(t(), term(), binary(), binary() | nil) :: {:ok, t()} | {:error, term()}
  def remote_offer(state, exchange_id, body, content_type \\ nil)

  def remote_offer(%__MODULE__{pending: nil} = state, exchange_id, body, content_type) do
    pending = pending(exchange_id, :remote, body, content_type)
    {:ok, %{state | pending: pending}}
  end

  def remote_offer(%__MODULE__{pending: pending}, _exchange_id, _body, _content_type) do
    {:error, {:offer_pending, pending.exchange_id}}
  end

  @doc "Applies a remote answer to the outstanding local offer."
  @spec accept_answer(t(), term(), binary(), binary() | nil) ::
          {:ok, t(), binary(), :applied | :duplicate} | {:error, term()}
  def accept_answer(state, exchange_id, body, content_type \\ nil)

  def accept_answer(%__MODULE__{pending: nil} = state, exchange_id, body, _content_type) do
    if duplicate?(state, exchange_id, body) do
      {:ok, state, body, :duplicate}
    else
      {:error, :no_pending_offer}
    end
  end

  def accept_answer(%__MODULE__{} = state, exchange_id, body, content_type) do
    pending = state.pending

    case decide_answer(
           pending.exchange_id,
           exchange_id,
           pending.direction == :local,
           state.agreed,
           pending.body,
           body
         ) do
      {:apply, answer, _pending_body, _agreed} ->
        state = %{
          state
          | pending: nil,
            agreed: answer,
            agreed_content_type: content_type,
            last: %{exchange_id: exchange_id, body: answer},
            early: %{}
        }

        {:ok, state, answer, :applied}

      {:unexpected, _pending_body, _agreed} ->
        {:error, :unexpected_answer}

      {:unrelated, _pending_body, _agreed} ->
        {:error, {:unrelated_answer, pending.exchange_id}}
    end
  end

  @doc """
  The production transition decision for an answer.

  Kept as a separate pure function so the pending/agreed preservation rule can
  be proved for arbitrary identities without relying only on a boolean helper.
  """
  @spec decide_answer(term(), term(), boolean(), term(), term(), term()) ::
          {:no_pending, term()}
          | {:unrelated, term(), term()}
          | {:unexpected, term(), term()}
          | {:apply, term(), term(), term()}
  def decide_answer(pending_id, answer_id, applies?, agreed, pending_body, answer_body) do
    case matching_exchange?(pending_id, answer_id) do
      false ->
        {:unrelated, pending_body, agreed}

      true ->
        if applies? do
          {:apply, answer_body, pending_body, agreed}
        else
          {:unexpected, pending_body, agreed}
        end
    end
  end

  @doc "Supplies the application's answer for a remote offer."
  @spec answer(t(), term(), binary(), binary() | nil) :: {:ok, t(), binary()} | {:error, term()}
  def answer(%__MODULE__{} = state, exchange_id, body, content_type \\ nil) do
    case state.pending do
      %{exchange_id: ^exchange_id, direction: :remote} ->
        state = %{
          state
          | pending: nil,
            agreed: body,
            agreed_content_type: content_type,
            last: %{exchange_id: exchange_id, body: body}
        }

        {:ok, state, body}

      %{exchange_id: other} ->
        {:error, {:unrelated_answer, other}}

      nil ->
        {:error, :no_pending_offer}
    end
  end

  @doc """
  Rejects a pending change and restores the previously agreed body.
  """
  @spec reject(t(), term()) :: {:ok, t()} | {:error, term()}
  def reject(%__MODULE__{} = state, exchange_id) do
    case state.pending do
      %{exchange_id: ^exchange_id} -> {:ok, %{state | pending: nil, early: %{}}}
      %{exchange_id: other} -> {:error, {:unrelated_answer, other}}
      nil -> {:ok, state}
    end
  end

  @doc "Returns the outstanding offer, or nil."
  @spec pending(t()) :: map() | nil
  def pending(%__MODULE__{pending: pending}), do: pending

  @doc "Returns true while an offer awaits an answer."
  @spec pending?(t()) :: boolean()
  def pending?(%__MODULE__{pending: pending}), do: not is_nil(pending)

  @doc "Records a session description from a provisional response by To tag."
  @spec note_early(t(), binary() | nil, binary(), binary() | nil) :: t()
  def note_early(%__MODULE__{} = state, nil, _body, _content_type), do: state

  def note_early(%__MODULE__{} = state, to_tag, body, content_type) do
    cond do
      body == "" -> state
      Map.has_key?(state.early, to_tag) -> state
      not session_body?(content_type) -> state
      true -> %{state | early: Map.put(state.early, to_tag, {body, content_type})}
    end
  end

  @doc "Returns the provisional session description and type for a To tag."
  @spec early_answer(t(), binary() | nil) :: {binary(), binary() | nil} | nil
  def early_answer(%__MODULE__{early: early}, to_tag), do: Map.get(early, to_tag)

  @doc "True when the content type is application/sdp, ignoring parameters."
  @spec session_body?(binary() | nil) :: boolean()
  def session_body?(nil), do: false

  def session_body?(content_type) do
    content_type
    |> String.split(";", parts: 2)
    |> hd()
    |> String.split("/", parts: 2)
    |> Enum.map(&String.downcase(String.trim(&1)))
    |> Kernel.==(["application", "sdp"])
  end

  @doc "Compares an exchange identity against the pending one."
  @spec matching_exchange?(term(), term()) :: boolean()
  def matching_exchange?(pending_id, exchange_id), do: pending_id == exchange_id

  @doc """
  Extracts the opaque body bytes from a message without interpreting them.
  """
  @spec body(Sipper.Message.t()) :: binary()
  def body(%Message{body: body}), do: body

  @doc "Returns true when a message carries a body."
  @spec body?(Sipper.Message.t()) :: boolean()
  def body?(%Message{body: body}), do: byte_size(body) > 0

  @spec pending(term(), :local | :remote, binary(), binary() | nil) :: map()
  defp pending(exchange_id, direction, body, content_type) do
    %{exchange_id: exchange_id, direction: direction, body: body, content_type: content_type}
  end

  @spec duplicate?(t(), term(), binary()) :: boolean()
  defp duplicate?(%__MODULE__{last: %{exchange_id: id, body: body}}, exchange_id, body),
    do: id == exchange_id

  defp duplicate?(_state, _exchange_id, _body), do: false
end
