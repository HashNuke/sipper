defmodule Sipper.Subscription do
  @moduledoc false
  alias Sipper.{Dialog, Error, Gruu, Message, Referral, SecureRoute, Transfer, TransferRoute}

  @derive {Inspect, only: []}
  defstruct [
    :handle,
    :channel,
    :owner,
    :gate,
    :plan,
    :id,
    :tag,
    :peer,
    :timer,
    :limit,
    :deadline,
    :rebuild_until,
    :target,
    :routes,
    accepted: false,
    notified: false,
    terminal: false,
    sequence: -1,
    events: []
  ]

  @type t :: %__MODULE__{
          handle: Transfer.t(),
          channel: reference(),
          owner: pid(),
          gate: reference(),
          plan: TransferRoute.t(),
          id: binary(),
          tag: binary(),
          peer: binary() | nil,
          timer: reference() | nil,
          limit: integer() | nil,
          deadline: integer() | nil,
          rebuild_until: integer(),
          target: binary() | nil,
          routes: [binary()] | nil,
          accepted: boolean(),
          notified: boolean(),
          terminal: boolean(),
          sequence: integer(),
          events: [Transfer.event()]
        }
  @typep step :: {t(), [Transfer.event()]}

  @spec start(
          Transfer.t(),
          reference(),
          pid(),
          reference(),
          TransferRoute.t(),
          {binary(), binary()},
          integer()
        ) :: t()
  def start(handle, channel, owner, gate, plan, {id, tag}, now) do
    %__MODULE__{
      handle: handle,
      channel: channel,
      owner: owner,
      gate: gate,
      plan: plan,
      id: id,
      tag: tag,
      rebuild_until: now + 5000
    }
  end

  # RFC 6665 §4.1.2.4. Reserve correlation before transmission but
  # measure Timer N and the lifetime cap from the committed write.
  @spec written(t(), integer(), pos_integer()) :: t()
  def written(sub, now, t1),
    do: %{sub | limit: now + 120_000, deadline: now + min(120_000, 64 * t1)}

  @spec source?(t(), term()) :: boolean()
  def source?(s, source) do
    route = s.plan.route
    expected = if route.transport == :tls, do: {:tls, route.socket}, else: route.destination

    source == expected
  end

  @spec matches?(t(), Message.t(), term()) :: boolean()
  def matches?(s, req, source) do
    source?(s, source) and Message.to_tag(req) == s.tag and is_binary(Message.from_tag(req)) and
      s.peer in [nil, Message.from_tag(req)] and Referral.matches?(req, 1)
  end

  @spec notify(t(), Message.t(), non_neg_integer(), integer()) :: {200 | 400 | 481 | 500, step()}
  def notify(s, req, n, now) do
    cond do
      s.terminal or now >= s.deadline -> {481, {s, []}}
      n <= s.sequence -> {500, {s, []}}
      true -> evidence(s, req, n, now)
    end
  end

  @spec evidence(t(), Message.t(), non_neg_integer(), integer()) :: {200 | 400, step()}
  defp evidence(s, req, n, now) do
    target = Dialog.remote_target(req)

    with true <- valid_routes?(req),
         true <- SecureRoute.refresh_contact?(req) and is_binary(target) and Gruu.valid?(target),
         true <- not s.plan.secure or Sipper.URI.parse(target).scheme == "sips",
         {:ok, kind, status, expires} <- Referral.evidence(req) do
      routes = s.routes || Message.get_all(req, "Record-Route")
      previous = if s.notified, do: s.deadline, else: s.limit
      deadline = if expires, do: Referral.expiry(previous, now + expires * 1000), else: previous

      s = %{
        s
        | peer: Message.from_tag(req),
          notified: true,
          sequence: n,
          target: target,
          routes: routes,
          deadline: deadline
      }

      {200, record(s, Referral.outcome(kind, status), status)}
    else
      _ -> {400, buffer(s, failure(:invalid_notify, :notify))}
    end
  end

  @spec valid_routes?(Message.t()) :: boolean()
  defp valid_routes?(req) do
    req
    |> Message.get_all("Record-Route")
    |> Enum.flat_map(&Sipper.Address.split_list/1)
    |> Enum.all?(fn entry ->
      field = Message.trim_ows(entry)
      Sipper.Address.route_entry?(field) and Sipper.Sipfrag.valid_field?("record-route", field)
    end)
  end

  @spec record(t(), :progress | :sip_final | :succeeded | :invalid_notify, 100..699) :: step()
  defp record(s, :progress, status), do: buffer(s, {:progress, status})
  defp record(s, :succeeded, _), do: buffer(s, {:ended, :succeeded})
  defp record(s, :sip_final, status), do: buffer(s, failure(:sip_final, :notify, status))
  defp record(s, :invalid_notify, _), do: buffer(s, failure(:invalid_notify, :notify))

  @spec buffer(t(), Transfer.event()) :: step()
  defp buffer(s, event) do
    events =
      cond do
        match?({:ended, {:failed, %Error{kind: :invalid_notify}}}, event) ->
          [event]

        not s.accepted and event in s.events ->
          s.events

        length(s.events) >= 32 and match?({:progress, _}, event) ->
          [failure(:invalid_notify, :notify)]

        true ->
          s.events ++ [event]
      end

    terminal = match?({:ended, _}, List.last(events))
    next = %{s | terminal: terminal, events: if(s.accepted, do: [], else: events)}
    {next, Referral.release(s.accepted, events)}
  end

  @spec expire(t()) :: step()
  def expire(s), do: buffer(%{s | deadline: s.limit}, failure(:notify_timeout, :notify))

  @spec result(t(), term()) :: step()
  def result(s, {:response, %{status: code}}) when code < 200, do: {s, []}
  def result(%{accepted: true} = s, _), do: {s, []}

  def result(s, {:response, %{status: code}}) when code in [200, 202] do
    event = Referral.outcome(:accepted, code)

    {%{s | accepted: true, events: []}, [event | s.events]}
  end

  def result(s, {:response, %{status: code}}), do: {s, [failure(:sip_final, :refer, code)]}
  def result(s, {:timeout, _}), do: {s, [failure(:timer_f, :refer)]}
  def result(s, _), do: {s, [failure(:transport, :refer)]}

  @spec failure(Error.kind(), Error.stage(), nil | 100..699) :: Transfer.event()
  def failure(kind, stage, status \\ nil),
    do: {:ended, {:failed, Error.new(kind, stage, status: status)}}
end
