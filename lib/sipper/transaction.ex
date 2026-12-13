defmodule Sipper.Transaction do
  @moduledoc """
  SIP transaction state machines from RFC 3261 section 17, as corrected by
  RFC 4320 and RFC 6026.

  The module is pure. Each transition returns the next state and a list of
  effects for the transport or transaction user:

    * `{:send_request, message}`
    * `{:send_response, message}`
    * `{:send_ack, message}`
    * `{:deliver, message}` - a response or ACK for the transaction user
    * `{:timeout, timer}` - the transaction expired; this is local, not a 408
    * `:terminated`

  Client transactions match responses by top Via branch and CSeq method.
  Server transactions match requests by branch, sent-by and method. CANCEL
  shares the INVITE branch and is matched by the server transaction user.
  """

  alias Sipper.Message

  @enforce_keys [:kind, :state]
  defstruct kind: nil,
            state: nil,
            branch: nil,
            request: nil,
            last_response: nil,
            last_ack: nil,
            timers: %{},
            t1: 500,
            t2: 4_000,
            t4: 5_000,
            reliable: false,
            method: nil

  @type kind :: :client_invite | :client_non_invite | :server_invite | :server_non_invite
  @type state ::
          :calling
          | :trying
          | :proceeding
          | :completed
          | :accepted
          | :confirmed
          | :terminated
  @type effect ::
          {:send_request, Message.t()}
          | {:send_response, Message.t()}
          | {:send_ack, Message.t()}
          | {:deliver, Message.t()}
          | {:timeout, atom()}
          | {:transport_error, term()}
          | :terminated
  @type t :: %__MODULE__{
          kind: kind(),
          state: state(),
          branch: binary() | nil,
          request: Sipper.Message.t() | nil,
          last_response: Sipper.Message.t() | nil,
          last_ack: Sipper.Message.t() | nil,
          timers: %{atom() => non_neg_integer()},
          t1: pos_integer(),
          t2: pos_integer(),
          t4: non_neg_integer(),
          reliable: boolean(),
          method: binary() | nil
        }

  @doc "Starts a client transaction for a request."
  @spec client(Sipper.Message.t(), keyword()) :: t()
  def client(%Message{} = request, opts \\ []) do
    t1 = Keyword.get(opts, :t1, 500)
    t2 = Keyword.get(opts, :t2, 4_000)
    t4 = Keyword.get(opts, :t4, 5_000)
    reliable = Keyword.get(opts, :reliable, false)

    base = %__MODULE__{
      kind: :client_non_invite,
      state: :trying,
      request: request,
      branch: Message.top_via_branch(request),
      t1: t1,
      t2: t2,
      t4: t4,
      reliable: reliable,
      method: request.method
    }

    case request.method do
      "INVITE" ->
        timers = %{b: 64 * t1}
        timers = if reliable, do: timers, else: Map.put(timers, :a, t1)
        %{base | kind: :client_invite, state: :calling, timers: timers}

      _method ->
        timers = %{f: 64 * t1}
        timers = if reliable, do: timers, else: Map.put(timers, :e, t1)
        %{base | timers: timers}
    end
  end

  @doc "Starts a server transaction for a received request."
  @spec server(Sipper.Message.t(), keyword()) :: t()
  def server(%Message{} = request, opts \\ []) do
    t1 = Keyword.get(opts, :t1, 500)
    t2 = Keyword.get(opts, :t2, 4_000)
    t4 = Keyword.get(opts, :t4, 5_000)
    reliable = Keyword.get(opts, :reliable, false)

    base = %__MODULE__{
      kind: :server_non_invite,
      state: :trying,
      request: request,
      branch: Message.top_via_branch(request),
      t1: t1,
      t2: t2,
      t4: t4,
      reliable: reliable,
      method: request.method
    }

    case request.method do
      "INVITE" -> %{base | kind: :server_invite, state: :proceeding}
      _ -> base
    end
  end

  @doc "Initial effects for a client transaction."
  @spec start_effects(t()) :: [effect()]
  def start_effects(%__MODULE__{kind: kind, request: request})
      when kind in [:client_invite, :client_non_invite] do
    [{:send_request, request}]
  end

  @doc "True when a response matches this client transaction."
  @spec matches_client?(t(), Sipper.Message.t()) :: boolean()
  def matches_client?(%__MODULE__{kind: kind} = tx, %Message{} = response)
      when kind in [:client_invite, :client_non_invite] do
    with true <- Message.response?(response),
         response_sent_by when not is_nil(response_sent_by) <- Message.top_via_sent_by(response),
         request_sent_by when not is_nil(request_sent_by) <- Message.top_via_sent_by(tx.request),
         true <-
           matching_sent_by?(
             request_sent_by.host,
             request_sent_by.port,
             response_sent_by.host,
             response_sent_by.port
           ) do
      {_number, method} = Message.cseq(response) || {nil, nil}
      matching_client?(tx.branch, tx.method, Message.top_via_branch(response), method)
    else
      _ -> false
    end
  end

  def matches_client?(_tx, _response), do: false

  @doc """
  Compares the request and response top Via sent-by.

  RFC 3261 section 18.1.2 requires discarding a response whose top Via does not
  match the local sent-by before transaction matching.
  """
  @spec matching_sent_by?(binary(), integer() | nil, binary(), integer() | nil) :: boolean()
  def matching_sent_by?(request_host, request_port, response_host, response_port) do
    request_host == response_host and request_port == response_port
  end

  @doc """
  The client transaction matching rule of RFC 3261 section 17.1.3.

  Both the top Via branch and the CSeq method must agree. CANCEL therefore
  does not match the INVITE transaction even though it shares its branch.
  """
  @spec matching_client?(binary() | nil, binary() | nil, binary() | nil, binary() | nil) ::
          boolean()
  def matching_client?(branch, method, response_branch, response_method) do
    is_binary(branch) and is_binary(response_branch) and branch == response_branch and
      method == response_method
  end

  @doc """
  True when a request matches this server transaction.

  See RFC 3261 section 17.2.3: branch, sent-by and method. ACK matches the
  INVITE transaction; successful ACKs use a new branch and are handled by the
  dialog instead.
  """
  @spec matches_server?(t(), Sipper.Message.t()) :: boolean()
  def matches_server?(%__MODULE__{kind: _kind, request: original} = tx, %Message{} = request)
      when tx.kind in [:server_invite, :server_non_invite] do
    with true <- Message.request?(request),
         branch when is_binary(branch) <- Message.top_via_branch(request),
         true <- branch == Message.top_via_branch(original),
         sent_by when not is_nil(sent_by) <- Message.top_via_sent_by(request),
         original_sent_by when not is_nil(original_sent_by) <- Message.top_via_sent_by(original),
         true <- sent_by.host == original_sent_by.host,
         true <- sent_by.port == original_sent_by.port,
         true <- server_method_match?(tx, request.method) do
      true
    else
      _ -> false
    end
  end

  def matches_server?(_tx, _request), do: false

  @spec server_method_match?(t(), binary()) :: boolean()
  defp server_method_match?(%__MODULE__{kind: :server_invite}, method),
    do: method == "INVITE" or method == "ACK"

  defp server_method_match?(%__MODULE__{kind: :server_non_invite, method: original}, method),
    do: method == original

  @doc "Handles a matching response for a client transaction."
  @spec receive_response(t(), Sipper.Message.t()) :: {t(), [effect()]}
  def receive_response(%__MODULE__{} = tx, %Message{} = response) do
    {_number, method} = Message.cseq(response) || {nil, nil}
    receive_response_at(tx, Message.top_via_branch(response), method, response)
  end

  @doc """
  The pure response gate used by `receive_response/2`.

  A response whose branch or method does not match is ignored completely:
  the transaction, including its timers, is returned unchanged.
  """
  @spec receive_response_at(t(), binary() | nil, binary() | nil, Sipper.Message.t()) ::
          {t(), [effect()]}
  def receive_response_at(%__MODULE__{} = tx, response_branch, response_method, response) do
    case response_gate(tx, response_branch, response_method, Message.response?(response)) do
      {:accept, tx} -> do_receive_matched(tx, response)
      {:ignore, tx} -> {tx, []}
    end
  end

  @spec do_receive_matched(t(), Sipper.Message.t()) :: {t(), [effect()]}
  defp do_receive_matched(%__MODULE__{kind: :client_invite} = tx, response),
    do: do_receive_invite(tx, response)

  defp do_receive_matched(%__MODULE__{kind: :client_non_invite} = tx, response),
    do: do_receive_non_invite(tx, response)

  @doc """
  The production gate for a client response.

  `decide_response/3` is kept separate so the state-preservation rule can be
  proved for any transaction state, including its timers.
  """
  @spec response_gate(t(), binary() | nil, binary() | nil, boolean()) ::
          {:accept, t()} | {:ignore, t()}
  def response_gate(%__MODULE__{} = tx, response_branch, response_method, is_response) do
    matches = matching_client?(tx.branch, tx.method, response_branch, response_method)
    decide_response(is_response, matches, tx)
  end

  @spec decide_response(boolean(), boolean(), term()) :: {:accept, term()} | {:ignore, term()}
  def decide_response(true, true, state), do: {:accept, state}
  def decide_response(_is_response, _matches, state), do: {:ignore, state}

  @spec do_receive_invite(t(), Sipper.Message.t()) :: {t(), [effect()]}
  defp do_receive_invite(%__MODULE__{kind: :client_invite} = tx, response) do
    case tx.state do
      state when state in [:calling, :proceeding] -> invite_pending(tx, response)
      :completed -> {tx, [{:send_ack, tx.last_ack}]}
      :accepted -> invite_accepted(tx, response)
      _ -> {tx, []}
    end
  end

  @spec invite_pending(t(), Sipper.Message.t()) :: {t(), [effect()]}
  defp invite_pending(tx, %Message{status: status} = response) when status in 100..199 do
    timers = tx.timers |> Map.delete(:a) |> Map.delete(:b)
    {%{tx | state: :proceeding, timers: timers}, [{:deliver, response}]}
  end

  defp invite_pending(tx, %Message{status: status} = response) when status in 200..299 do
    timers = tx.timers |> Map.delete(:a) |> Map.delete(:b) |> Map.put(:m, 64 * tx.t1)
    {%{tx | state: :accepted, timers: timers, last_response: response}, [{:deliver, response}]}
  end

  defp invite_pending(tx, %Message{status: status} = response) when status in 300..699 do
    timer_d = timer_d(tx.reliable, tx.t1)
    timers = tx.timers |> Map.delete(:a) |> Map.delete(:b) |> Map.put(:d, timer_d)
    ack = Message.ack_for_non_2xx(tx.request, response)
    tx = %{tx | state: :completed, timers: timers, last_response: response, last_ack: ack}

    effects =
      if ack, do: [{:deliver, response}, {:send_ack, ack}], else: [{:deliver, response}]

    {tx, effects}
  end

  defp invite_pending(tx, _response), do: {tx, []}

  @spec invite_accepted(t(), Sipper.Message.t()) :: {t(), [effect()]}
  defp invite_accepted(tx, %Message{status: status} = response) when status in 200..299 do
    {tx, [{:deliver, response}]}
  end

  defp invite_accepted(tx, _response), do: {tx, []}

  @spec do_receive_non_invite(t(), Sipper.Message.t()) :: {t(), [effect()]}
  defp do_receive_non_invite(%__MODULE__{kind: :client_non_invite} = tx, response) do
    case tx.state do
      :trying -> non_invite_trying(tx, response)
      :proceeding -> non_invite_proceeding(tx, response)
      _ -> {tx, []}
    end
  end

  @spec non_invite_trying(t(), Sipper.Message.t()) :: {t(), [effect()]}
  defp non_invite_trying(tx, %Message{status: status} = response) when status in 100..199 do
    timers = if tx.reliable, do: tx.timers, else: Map.put(tx.timers, :e, tx.t2)
    {%{tx | state: :proceeding, timers: timers}, [{:deliver, response}]}
  end

  defp non_invite_trying(tx, response), do: non_invite_final(tx, response)

  @spec non_invite_proceeding(t(), Sipper.Message.t()) :: {t(), [effect()]}
  defp non_invite_proceeding(tx, %Message{status: status} = response) when status in 100..199 do
    {tx, [{:deliver, response}]}
  end

  defp non_invite_proceeding(tx, response), do: non_invite_final(tx, response)

  @spec non_invite_final(t(), Sipper.Message.t()) :: {t(), [effect()]}
  defp non_invite_final(tx, %Message{status: status} = response) when status in 200..699 do
    timers =
      tx.timers
      |> Map.delete(:e)
      |> Map.delete(:f)
      |> put_unless_zero(:k, if(tx.reliable, do: 0, else: tx.t4))

    tx = %{tx | state: :completed, timers: timers, last_response: response}
    {tx, [{:deliver, response}]}
  end

  defp non_invite_final(tx, _response), do: {tx, []}

  @doc "Handles a request that matched a server transaction."
  @spec receive_request(t(), Sipper.Message.t()) :: {t(), [effect()]}
  def receive_request(%__MODULE__{} = tx, %Message{} = request) do
    cond do
      tx.kind == :server_invite and request.method == "ACK" and matches_server?(tx, request) ->
        receive_ack(tx, request)

      matches_server?(tx, request) ->
        retransmission(tx)

      true ->
        {tx, []}
    end
  end

  @spec retransmission(t()) :: {t(), [effect()]}
  defp retransmission(%__MODULE__{state: state} = tx) do
    case absorption_decision(state, tx) do
      {:absorbed, tx} -> {tx, []}
      :retransmit -> retransmit_last(tx)
    end
  end

  @doc "Decides whether an Accepted server transaction absorbs a retransmission."
  @spec absorption_decision(state(), t()) :: {:absorbed, t()} | :retransmit
  def absorption_decision(:accepted, tx), do: {:absorbed, tx}
  def absorption_decision(_state, _tx), do: :retransmit

  @spec retransmit_last(t()) :: {t(), [effect()]}
  defp retransmit_last(%__MODULE__{last_response: nil} = tx), do: {tx, []}

  defp retransmit_last(%__MODULE__{last_response: response} = tx) do
    {tx, [{:send_response, response}]}
  end

  @spec receive_ack(t(), Sipper.Message.t()) :: {t(), [effect()]}
  defp receive_ack(%__MODULE__{state: :accepted} = tx, ack) do
    {tx, [{:deliver, ack}]}
  end

  defp receive_ack(%__MODULE__{state: :completed} = tx, _ack) do
    timers =
      tx.timers
      |> Map.delete(:g)
      |> Map.delete(:h)
      |> put_unless_zero(:i, if(tx.reliable, do: 0, else: tx.t4))

    {%{tx | state: :confirmed, timers: timers}, []}
  end

  defp receive_ack(tx, _ack), do: {tx, []}

  @doc """
  Applies a response produced by the transaction user.

  Server INVITE transactions enter Accepted on 2xx (RFC 6026). Non-INVITE
  transactions reject any provisional status other than 100 (RFC 4320).
  """
  @spec respond(t(), Sipper.Message.t()) :: {t(), [effect()]} | {:error, atom()}
  def respond(
        %__MODULE__{kind: :server_invite, state: :accepted} = tx,
        %Message{status: status} = response
      )
      when status in 200..299 do
    # RFC 6026: the transaction user owns 2xx retransmission while Accepted.
    {tx, [{:send_response, response}]}
  end

  def respond(%__MODULE__{state: state} = tx, _response)
      when state in [:completed, :confirmed, :terminated, :accepted] do
    {tx, []}
  end

  def respond(%__MODULE__{kind: :server_invite} = tx, %Message{status: status} = response)
      when status in 100..199 do
    {%{tx | state: :proceeding, last_response: response}, [{:send_response, response}]}
  end

  def respond(%__MODULE__{kind: :server_invite} = tx, %Message{status: status} = response)
      when status in 200..299 do
    timers = tx.timers |> Map.delete(:g) |> Map.delete(:h) |> Map.put(:l, 64 * tx.t1)
    tx = %{tx | state: :accepted, last_response: response, timers: timers}
    {tx, [{:send_response, response}]}
  end

  def respond(%__MODULE__{kind: :server_invite} = tx, %Message{status: status} = response)
      when status in 300..699 do
    timers = %{h: 64 * tx.t1}
    timers = if tx.reliable, do: timers, else: Map.put(timers, :g, tx.t1)
    tx = %{tx | state: :completed, last_response: response, timers: timers}
    {tx, [{:send_response, response}]}
  end

  def respond(%__MODULE__{kind: :server_non_invite} = tx, %Message{status: 100} = response) do
    {%{tx | state: :proceeding, last_response: response}, [{:send_response, response}]}
  end

  def respond(%__MODULE__{kind: :server_non_invite}, %Message{status: status})
      when status in 101..199 do
    {:error, :provisional_not_100}
  end

  def respond(%__MODULE__{kind: :server_non_invite} = tx, %Message{status: status} = response)
      when status in 200..699 do
    timers =
      tx.timers
      |> Map.delete(:g)
      |> Map.delete(:h)
      |> put_unless_zero(:j, if(tx.reliable, do: 0, else: 64 * tx.t1))

    tx = %{tx | state: :completed, last_response: response, timers: timers}
    {tx, [{:send_response, response}]}
  end

  def respond(tx, _response), do: {tx, []}

  @doc "Handles one timer expiry."
  @spec timer(t(), atom()) :: {t(), [effect()]}
  def timer(%__MODULE__{kind: kind} = tx, name) do
    case kind do
      :client_invite -> client_invite_timer(tx, name)
      :client_non_invite -> client_non_invite_timer(tx, name)
      :server_invite -> server_invite_timer(tx, name)
      :server_non_invite -> server_non_invite_timer(tx, name)
    end
  end

  @spec client_invite_timer(t(), atom()) :: {t(), [effect()]}
  defp client_invite_timer(%__MODULE__{state: :calling} = tx, :a) do
    tx = %{tx | timers: Map.put(tx.timers, :a, timer_a_interval(tx))}
    {tx, [{:send_request, tx.request}]}
  end

  defp client_invite_timer(%__MODULE__{state: :calling} = tx, :b), do: terminated(tx, :timer_b)

  defp client_invite_timer(%__MODULE__{state: state} = tx, timer)
       when state in [:completed, :accepted] and timer in [:d, :m] do
    {%{tx | state: :terminated, timers: %{}}, [:terminated]}
  end

  defp client_invite_timer(tx, _name), do: {tx, []}

  @spec client_non_invite_timer(t(), atom()) :: {t(), [effect()]}
  defp client_non_invite_timer(%__MODULE__{state: :trying} = tx, :e) do
    timer = min(2 * tx.timers[:e], tx.t2)
    tx = %{tx | timers: Map.put(tx.timers, :e, timer)}
    {tx, [{:send_request, tx.request}]}
  end

  defp client_non_invite_timer(%__MODULE__{state: :proceeding} = tx, :e) do
    tx = %{tx | timers: Map.put(tx.timers, :e, tx.t2)}
    {tx, [{:send_request, tx.request}]}
  end

  defp client_non_invite_timer(%__MODULE__{state: state} = tx, :f)
       when state in [:trying, :proceeding],
       do: terminated(tx, :timer_f)

  defp client_non_invite_timer(%__MODULE__{state: :completed} = tx, :k) do
    {%{tx | state: :terminated, timers: %{}}, [:terminated]}
  end

  defp client_non_invite_timer(tx, _name), do: {tx, []}

  @spec server_invite_timer(t(), atom()) :: {t(), [effect()]}
  defp server_invite_timer(%__MODULE__{state: :completed} = tx, :g) do
    timer = min(2 * tx.timers[:g], tx.t2)
    tx = %{tx | timers: Map.put(tx.timers, :g, timer)}
    {tx, [{:send_response, tx.last_response}]}
  end

  defp server_invite_timer(%__MODULE__{state: :completed} = tx, :h), do: terminated(tx, :timer_h)

  defp server_invite_timer(%__MODULE__{state: state} = tx, timer)
       when state in [:confirmed, :accepted] and timer in [:i, :l] do
    {%{tx | state: :terminated, timers: %{}}, [:terminated]}
  end

  defp server_invite_timer(tx, _name), do: {tx, []}

  @spec server_non_invite_timer(t(), atom()) :: {t(), [effect()]}
  defp server_non_invite_timer(%__MODULE__{state: :completed} = tx, :j) do
    {%{tx | state: :terminated, timers: %{}}, [:terminated]}
  end

  defp server_non_invite_timer(tx, _name), do: {tx, []}

  @doc "Marks a client transaction failed by a transport error."
  @spec transport_error(t(), term()) :: {t(), [effect()]}
  def transport_error(%__MODULE__{kind: kind} = tx, reason)
      when kind in [:client_invite, :client_non_invite] do
    {%{tx | state: :terminated, timers: %{}}, [{:transport_error, reason}]}
  end

  def transport_error(tx, _reason), do: {tx, []}

  @spec terminated(t(), atom()) :: {t(), [effect()]}
  defp terminated(tx, timer) do
    {%{tx | state: :terminated, timers: %{}}, [{:timeout, timer}]}
  end

  @spec timer_a_interval(t()) :: non_neg_integer()
  defp timer_a_interval(tx) do
    # RFC 3261 section 17.1.1.2 doubles INVITE retransmissions without T2 cap.
    2 * tx.timers[:a]
  end

  @spec put_unless_zero(map(), atom(), non_neg_integer()) :: map()
  defp put_unless_zero(map, key, value), do: Map.put(map, key, value)

  @doc "Timer D duration from RFC 3261 section 17.1.1.2."
  @spec timer_d(boolean(), pos_integer()) :: non_neg_integer()
  def timer_d(true, _t1), do: 0
  def timer_d(false, t1), do: max(32_000, 64 * t1)

  @doc "The number of milliseconds a timer should wait from now."
  @spec timeout_ms(t(), atom()) :: non_neg_integer()
  def timeout_ms(%__MODULE__{} = tx, name), do: Map.fetch!(tx.timers, name)

  @doc "Builds a CANCEL for an INVITE request, sharing its branch."
  @spec cancel_for(Sipper.Message.t()) :: Sipper.Message.t()
  def cancel_for(%Message{method: "INVITE"} = invite) do
    {number, _} = Message.cseq(invite) || {0, "INVITE"}

    base =
      ["Via", "Max-Forwards", "From", "To", "Call-ID", "Route"]
      |> Enum.reduce(Message.request("CANCEL", invite.request_uri), fn name, acc ->
        values = Message.get_all(invite, name)
        values = if name == "Max-Forwards" and values == [], do: ["70"], else: values
        Enum.reduce(values, acc, fn value, acc -> Message.add(acc, name, value) end)
      end)

    base
    |> Message.put("CSeq", "#{number} CANCEL")
    |> Message.set_body("")
  end
end
