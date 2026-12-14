defmodule Sipper.Notifier do
  @moduledoc false
  alias Sipper.{Address, Dialog, IncomingRefer, Message, Subscription, Transfer, TransferRoute}

  @derive {Inspect, only: []}
  defstruct [
    :inc,
    :channel,
    :gate,
    :dialog,
    :deadline,
    :timer,
    :remote_seq,
    deferred: false,
    latest: 100,
    pending: %{},
    terminal: false
  ]

  @type t :: %__MODULE__{
          inc: IncomingRefer.t(),
          channel: reference(),
          gate: reference(),
          dialog: Dialog.t(),
          deadline: integer(),
          timer: reference(),
          remote_seq: non_neg_integer(),
          deferred: boolean(),
          latest: 100..699,
          pending: %{reference() => Transfer.event() | nil},
          terminal: boolean()
        }

  # RFC 6665 §4.2.2 enumerates the final responses that remove a usage.
  @spec fatal?(100..699) :: boolean()
  def fatal?(481), do: true
  def fatal?(status), do: status in [404, 405, 410, 416, 480, 482, 483, 484, 485, 489, 501, 604]

  @spec start(IncomingRefer.t(), reference(), reference()) :: t()
  def start(inc, channel, gate) do
    req = inc.request

    dialog = %Dialog{
      call_id: Message.call_id(req),
      local_tag: inc.tag,
      remote_tag: Message.from_tag(req),
      local_uri: Address.uri_string(Address.parse(Message.get(req, "To"))),
      remote_uri: Address.uri_string(Address.parse(Message.get(req, "From"))),
      remote_target: Dialog.remote_target(req),
      route_set: Enum.reverse(Dialog.uac_route_set(req)),
      state: :confirmed,
      secure: inc.plan.secure
    }

    deadline = System.monotonic_time(:millisecond) + 120_000
    timer = :erlang.start_timer(deadline, self(), {:notifier, channel}, abs: true)

    %__MODULE__{
      inc: inc,
      channel: channel,
      gate: gate,
      dialog: dialog,
      deadline: deadline,
      timer: timer,
      remote_seq: inc.seq
    }
  end

  @spec live?(TransferRoute.t(), reference()) :: boolean()
  def live?(plan, gate) do
    :atomics.get(gate, 1) == 0 and
      Sipper.Gruu.contact(Sipper.RegistrationRoute.retry(plan.route), plan.secure) == plan.local
  end

  @spec matches?(t(), Message.t(), term()) :: boolean()
  def matches?(n, req, source) do
    d = n.dialog

    source == n.inc.source and not n.terminal and
      {Message.call_id(req), Message.to_tag(req), Message.from_tag(req)} ==
        {d.call_id, d.local_tag, d.remote_tag} and
      req.request_uri in [n.inc.plan.local, n.inc.plan.route.registered_contact] and
      Sipper.Referral.matches?(req, n.inc.seq) and
      Message.parameter(Message.get(req, "Event"), "id") != nil
  end

  # RFC 6665 §§4.2.1.4 and 4.2.2. The effective lease cannot grow.
  @spec capacity?(boolean(), boolean()) :: boolean()
  def capacity?(true, _), do: true
  def capacity?(false, full), do: not full

  @spec terminate?(non_neg_integer()) :: boolean()
  def terminate?(0), do: true
  def terminate?(_), do: false

  @spec refresh(t(), Message.t(), non_neg_integer(), integer()) ::
          {200, t(), non_neg_integer()} | 400 | 481 | 500 | 503
  def refresh(n, req, seq, received) do
    expires = Sipper.BindingGrant.seconds(Message.get_all(req, "Expires"))

    cond do
      received >= n.deadline or not live?(n.inc.plan, n.gate) ->
        481

      seq <= n.remote_seq ->
        500

      not is_integer(expires) ->
        400

      not Sipper.SecureRoute.refresh_contact?(req) ->
        400

      Dialog.remote_target(req) != n.dialog.remote_target ->
        481

      not capacity?(terminate?(expires), map_size(n.pending) >= 32) ->
        503

      true ->
        deadline = Sipper.Referral.expiry(n.deadline, received + expires * 1000)
        Process.cancel_timer(n.timer)
        timer = :erlang.start_timer(deadline, self(), {:notifier, n.channel}, abs: true)

        {200, %{n | timer: timer, deadline: deadline, remote_seq: seq},
         div(deadline - received, 1000)}
    end
  end

  @spec status(term()) :: 100..699 | nil
  def status({:progress, _, n}) when n in 101..199, do: n
  def status({:connected, _}), do: 200
  def status({:ending, {:failed, %{status: code}}}) when code in 300..699, do: code
  def status({:ending, _}), do: 500
  def status(_), do: nil

  @spec request(t(), 100..699, boolean()) :: {Message.t(), t(), Transfer.event() | nil}
  def request(n, code, timeout) do
    {state, result} =
      cond do
        timeout -> {"terminated;reason=timeout", Subscription.failure(:notify_timeout, :notify)}
        code < 200 -> {"active", nil}
        code < 300 -> {"terminated;reason=noresource", {:ended, :succeeded}}
        true -> {"terminated;reason=noresource", Subscription.failure(:sip_final, :notify, code)}
      end

    body = "SIP/2.0 #{code} #{Message.reason_phrase(code)}\r\n"

    msg =
      Dialog.request(n.dialog, "NOTIFY", body: body, content_type: "message/sipfrag")
      |> Message.add("Event", "refer;id=#{n.inc.seq}")
      |> Message.add("Subscription-State", state)
      |> Message.add("Contact", "<#{n.inc.plan.local}>")

    {msg,
     %{
       n
       | latest: code,
         deferred: false,
         terminal: result != nil,
         dialog: Dialog.advance(n.dialog)
     }, result}
  end

  @spec result(t(), reference(), term()) :: :keep | {:done, Transfer.event()}
  def result(_, _, {:response, %{status: code}}) when code < 200, do: :keep

  def result(n, ref, {:response, %{status: code}}) do
    cond do
      fatal?(code) -> {:done, Subscription.failure(:sip_final, :notify, code)}
      n.pending[ref] != nil -> {:done, n.pending[ref]}
      true -> :keep
    end
  end

  def result(_, _, {:timeout, _}), do: {:done, Subscription.failure(:timer_f, :notify)}
  def result(_, _, _), do: {:done, Subscription.failure(:transport, :notify)}
end
