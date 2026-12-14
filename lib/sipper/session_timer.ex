defmodule Sipper.SessionTimer do
  @moduledoc false

  alias Sipper.{Error, Message}

  @type config ::
          :disabled
          | [
              mode: :supported | :required,
              interval: pos_integer(),
              min_se: pos_integer(),
              refresher: :local | :negotiate,
              reuse_local_offer: boolean()
            ]
  @defaults [
    mode: :supported,
    interval: 1800,
    min_se: 90,
    refresher: :negotiate,
    reuse_local_offer: false
  ]

  # RFC 4028 §§7.2 and 9. Order by successful writes, including ties in milliseconds.
  @spec pending_grant?(reference() | nil, reference() | nil) :: boolean()
  def pending_grant?(token, token), do: false
  def pending_grant?(_, nil), do: false
  def pending_grant?(_, _), do: true

  @spec wait_for_peer?(reference() | nil, reference()) :: boolean()
  def wait_for_peer?(nil, _), do: false
  def wait_for_peer?(expected, token), do: pending_grant?(token, expected)

  @spec validate(term()) :: :ok | {:error, Error.t()}
  def validate(:disabled), do: :ok

  def validate(opts) do
    if Keyword.keyword?(opts) and Keyword.keys(opts) -- Keyword.keys(@defaults) == [] and
         valid?(Keyword.merge(@defaults, opts)),
       do: :ok,
       else: {:error, Error.new(:invalid_option, :admit)}
  end

  @spec valid?(keyword()) :: boolean()
  defp valid?(opts) do
    opts[:mode] in [:supported, :required] and opts[:refresher] in [:local, :negotiate] and
      is_boolean(opts[:reuse_local_offer]) and is_integer(opts[:interval]) and
      is_integer(opts[:min_se]) and interval?(opts[:interval], opts[:min_se])
  end

  # RFC 4028 §§4–7.1.
  @spec interval?(integer(), integer()) :: boolean()
  def interval?(interval, minimum),
    do: interval >= minimum and minimum >= 90

  @spec initial(config(), pos_integer() | nil) :: [{binary(), binary()}]
  def initial(:disabled, _), do: []

  def initial(config, raised) do
    opts = Keyword.merge(@defaults, config)
    interval = raised || opts[:interval]
    minimum = raised || opts[:min_se]
    role = if opts[:refresher] == :local, do: ";refresher=uac", else: ""
    required = if opts[:mode] == :required, do: [{"Require", "timer"}], else: []

    [
      {"Supported", "timer"},
      {"Session-Expires", "#{interval}#{role}"},
      {"Min-SE", Integer.to_string(minimum)} | required
    ]
  end

  # RFC 4028 §7.4. The dialog floor is independent of pre-dialog retries.
  @spec request_interval(pos_integer(), pos_integer()) :: pos_integer()
  def request_interval(interval, floor), do: if(interval < floor, do: floor, else: interval)

  @spec in_dialog(config(), active(), non_neg_integer()) :: [
          {binary(), binary()}
        ]
  def in_dialog(:disabled, _, _), do: []

  def in_dialog(config, session, floor) do
    opts = Keyword.merge(@defaults, config)
    minimum = max(opts[:min_se], floor)
    {current, role} = if session == :off, do: {opts[:interval], opts[:refresher]}, else: session

    suffix =
      case role do
        :local -> ";refresher=uac"
        :remote -> ";refresher=uas"
        :negotiate -> ""
      end

    required = if opts[:mode] == :required, do: [{"Require", "timer"}], else: []

    [
      {"Supported", "timer"},
      {"Session-Expires", "#{request_interval(current, minimum)}#{suffix}"},
      {"Min-SE", Integer.to_string(minimum)} | required
    ]
  end

  # A valid higher minimum remains binding even if this operation
  # has exhausted its retries (RFC 4028 §§7.3–7.4).
  @spec learn(non_neg_integer(), non_neg_integer(), boolean()) :: non_neg_integer()
  def learn(_, higher, true), do: higher
  def learn(floor, _, false), do: floor

  @spec dialog_floor(non_neg_integer(), Message.t()) :: non_neg_integer()
  def dialog_floor(floor, response) do
    minimum = seconds(Message.get_all(response, "Min-SE")) || 0
    learn(floor, minimum, minimum >= 90 and minimum > floor)
  end

  @spec retry?(0..2, pos_integer(), non_neg_integer()) :: boolean()
  def retry?(2, _, _), do: false
  def retry?(_, old, candidate), do: candidate > old

  @spec retry(Message.t(), Message.t(), 0..2) :: {:ok, pos_integer()} | :error
  def retry(invite, response, count) do
    with old when is_integer(old) <- seconds(Message.get_all(invite, "Session-Expires")),
         candidate when is_integer(candidate) <- seconds(Message.get_all(response, "Min-SE")),
         true <- retry?(count, old, candidate) do
      {:ok, candidate}
    else
      _ -> :error
    end
  end

  @type role :: :local | :remote
  @type grant :: {pos_integer(), role()} | :off | :invalid
  @typep params :: %{optional(binary()) => binary() | nil}

  @spec role(:uac | :uas, role()) :: role()
  def role(:uac, role), do: role
  def role(:uas, role), do: if(role == :local, do: :remote, else: :local)

  @spec allowed?(:required | :supported, :local | :negotiate, boolean()) :: boolean()
  def allowed?(mode, :local, false), do: mode != :required
  def allowed?(_, _, _), do: true

  @spec admit(config(), boolean()) :: :ok | {:error, Error.t()}
  def admit(:disabled, _), do: :ok

  def admit(config, update) do
    opts = Keyword.merge(@defaults, config)

    if allowed?(opts[:mode], opts[:refresher], update or opts[:reuse_local_offer]),
      do: :ok,
      else: {:error, Error.new(:invalid_option, :admit)}
  end

  # RFC 4028 §7.1 also applies to non-refresh requests.
  @spec advertise?(boolean(), boolean()) :: boolean()
  def advertise?(_, true), do: false
  def advertise?(enabled, false), do: enabled

  @spec advertise(Message.t(), config()) :: Message.t()
  def advertise(message, config) do
    if advertise?(config != :disabled, message.method == "ACK") and
         not tagged?(message, "Supported"),
       do: Message.add(message, "Supported", "timer"),
       else: message
  end

  @spec tagged?(Message.t(), binary()) :: boolean()
  def tagged?(message, field) do
    message
    |> Message.get_all(field)
    |> Enum.flat_map(&:binary.split(&1, ",", [:global]))
    |> Enum.any?(&(Message.ascii_downcase(Message.trim_ows(&1)) == "timer"))
  end

  @spec grant(config(), Message.t(), Message.t()) :: grant()
  def grant(:disabled, _, _), do: :off

  def grant(config, request, response) do
    case Message.get_all(response, "Session-Expires") do
      [] ->
        if config[:mode] == :required or tagged?(response, "Require"), do: :invalid, else: :off

      fields ->
        parse_grant(request, fields)
    end
  end

  @type active :: :off | {pos_integer(), role()}
  @type negotiation :: %{config: config(), active: active(), floor: non_neg_integer()}
  @typep choice :: :none | {:explicit, role()}
  @type headers :: [{binary(), binary()}]

  @spec negotiation(config()) :: negotiation()
  def negotiation(config), do: %{config: config, active: :off, floor: 0}

  # RFC 4028 §9 Table 2, from this endpoint's perspective.
  @spec responder(boolean(), choice(), active()) :: role() | :invalid
  def responder(false, :none, _), do: :local
  def responder(false, _, _), do: :invalid
  def responder(true, {:explicit, choice}, _), do: choice
  def responder(true, :none, {_, current}), do: current
  def responder(true, :none, :off), do: :remote

  @spec outgoing(negotiation(), Message.t(), Message.t()) :: negotiation()
  def outgoing(%{config: :disabled} = timer, _, _), do: timer

  def outgoing(timer, request, %{status: status} = response) when status in 200..299 do
    case grant(timer.config, request, response) do
      :invalid -> timer
      active -> %{timer | active: active}
    end
  end

  def outgoing(timer, _, %{status: 422} = response),
    do: %{timer | floor: dialog_floor(timer.floor, response)}

  def outgoing(timer, _, _), do: timer

  @spec incoming(negotiation(), Message.t()) ::
          {:ok, negotiation(), headers()} | {:error, 400 | 422 | 488, headers()}
  def incoming(%{config: :disabled} = timer, _), do: {:ok, timer, []}

  def incoming(timer, request) do
    supported = tagged?(request, "Supported")

    with minimum when is_integer(minimum) <- incoming_minimum(Message.get_all(request, "Min-SE")),
         {proposed, choice} <- proposal(Message.get_all(request, "Session-Expires")),
         true <- is_nil(proposed) or proposed >= minimum,
         role when role != :invalid <- responder(supported, choice, timer.active) do
      floor = max(timer.floor, minimum)
      local = max(Keyword.get(timer.config, :min_se, 90), floor)
      negotiate(%{timer | floor: floor}, proposed, role, supported, local)
    else
      _ -> {:error, 400, []}
    end
  end

  @spec incoming_minimum([binary()]) :: non_neg_integer() | nil
  defp incoming_minimum([]), do: 0

  defp incoming_minimum(fields) do
    case seconds(fields) do
      n when is_integer(n) -> if interval?(n, 90), do: n
      nil -> nil
    end
  end

  @spec proposal([binary()]) :: {non_neg_integer() | nil, choice()} | :invalid
  defp proposal([]), do: {nil, :none}

  defp proposal(fields) do
    case parse(fields) do
      {interval, %{"refresher" => name}} when is_binary(name) ->
        case Message.ascii_downcase(name) do
          "uac" -> {interval, {:explicit, :remote}}
          "uas" -> {interval, {:explicit, :local}}
          _ -> :invalid
        end

      {_, %{"refresher" => _}} ->
        :invalid

      {interval, _} ->
        {interval, :none}

      _ ->
        :invalid
    end
  end

  @spec negotiate(negotiation(), non_neg_integer() | nil, role(), boolean(), pos_integer()) ::
          {:ok, negotiation(), headers()} | {:error, 422 | 488, headers()}
  defp negotiate(%{active: :off} = timer, nil, _, _, _), do: {:ok, timer, []}

  defp negotiate(%{active: {interval, _}} = timer, nil, role, supported, minimum),
    do: negotiate(timer, request_interval(interval, minimum), role, supported, minimum)

  defp negotiate(_, interval, _, true, minimum) when interval < minimum,
    do: {:error, 422, [{"Min-SE", Integer.to_string(minimum)}]}

  defp negotiate(_, interval, _, false, minimum) when interval < minimum, do: {:error, 488, []}

  defp negotiate(timer, interval, role, supported, _) do
    name = if role == :local, do: "uas", else: "uac"
    required = if supported, do: [{"Require", "timer"}], else: []

    {:ok, %{timer | active: {interval, role}},
     [{"Session-Expires", "#{interval};refresher=#{name}"} | required]}
  end

  @type tick :: :refresh | :session_expiry
  # RFC 4028 §7.4. Reusing the application's offer requires explicit consent.
  @spec method(:unavailable | integer(), boolean()) :: :reinvite | :fail
  def method(_, false), do: :fail
  def method(reason, true) when reason in [:unavailable, 405, 501], do: :reinvite
  def method(_, true), do: :fail

  @spec accept_result?(boolean(), boolean()) :: boolean()
  def accept_result?(false, _), do: false
  def accept_result?(true, live), do: live

  @spec timely?(integer(), integer()) :: boolean()
  def timely?(receipt, deadline), do: receipt < deadline

  @spec callback(boolean(), tick()) :: tick() | :ignore
  def callback(false, _), do: :ignore
  def callback(true, event), do: event

  @spec retry_glare?(boolean(), boolean()) :: boolean()
  def retry_glare?(true, _), do: false
  def retry_glare?(false, room), do: room

  # Selection supersedes the early grant. Keep provisional responses pending until a new grant or dialog loss.
  @spec selected_result?(100..699) :: boolean()
  def selected_result?(status), do: status in 100..299 or status in [408, 481]

  @spec refresh_result(boolean(), 100..699) :: :ignore | :wait | :replace | :retry | :fail
  def refresh_result(true, status) do
    cond do
      status < 200 -> :wait
      status < 300 -> :replace
      status == 422 -> :retry
      true -> :fail
    end
  end

  def refresh_result(_, _), do: :ignore

  @spec due_at(Sipper.CallFlow.session(), tick()) :: integer()
  def due_at(%{role: :remote} = session, _),
    do: session.expires_at - min(32_000, div(session.interval * 1000, 3))

  def due_at(session, :refresh), do: session.expires_at - session.interval * 500
  def due_at(session, :session_expiry), do: session.expires_at

  @spec parse_grant(Message.t(), [binary()]) :: grant()
  defp parse_grant(request, fields) do
    with {seconds, %{"refresher" => value}} when is_binary(value) <- parse(fields),
         floor when is_integer(floor) <- seconds(Message.get_all(request, "Min-SE")),
         ceiling when is_integer(ceiling) <- seconds(Message.get_all(request, "Session-Expires")),
         true <- seconds >= floor and seconds <= ceiling,
         name when name in ["uac", "uas"] <- Message.ascii_downcase(value) do
      {seconds, role(:uac, if(name == "uac", do: :local, else: :remote))}
    else
      _ -> :invalid
    end
  end

  @spec seconds([binary()]) :: non_neg_integer() | nil
  defp seconds(fields) do
    case parse(fields) do
      {seconds, _} -> seconds
      _ -> nil
    end
  end

  # RFC 4028 §§4–5 and RFC 3261 §§7.3.1, 25.1. Reject malformed or
  # duplicate parameters even when the extension itself is unknown.
  @spec parse([binary()]) :: {non_neg_integer(), params()} | :error
  defp parse([field]) do
    [value | rest] = Message.split_unquoted(field, ?;)
    digits = Message.trim_ows(value)

    with true <- Regex.match?(~r/\A[0-9]+\z/, digits),
         true <- Sipper.Address.parameters_valid?(["" | rest]) do
      params =
        Map.new(rest, fn field ->
          [raw | tail] = :binary.split(field, "=")
          key = Message.ascii_downcase(Message.trim_ows(raw))
          {key, if(tail != [], do: Message.trim_ows(hd(tail)))}
        end)

      {String.to_integer(digits), params}
    else
      _ -> :error
    end
  end

  defp parse(_), do: :error

  # RFC 4028 §7.2. Failure is final only when the selection window closes.
  @spec exhaustion(boolean(), atom()) :: atom()
  def exhaustion(true, _), do: :interval_refused
  def exhaustion(false, reason), do: reason
end
