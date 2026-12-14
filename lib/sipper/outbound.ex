defmodule Sipper.Outbound do
  @moduledoc """
  RFC 5626 flow identity, keepalive selection and recovery decisions.

  The application provisions one persistent UUID URN per instance and ordered
  proxy flows. A reg-id is unique per instance and AOR, and stays the same
  across reconnects. A stale disconnect for an old flow generation cannot clear
  the live replacement.
  """

  @type transport :: :udp | :tcp | :tls
  @type keepalive :: :stun | :crlf
  @type flow :: %{
          id: pos_integer(),
          uri: binary(),
          transport: transport(),
          state: :up | :down,
          failures: non_neg_integer(),
          generation: reference()
        }
  @type draw :: (non_neg_integer() -> integer())

  # RFC 5626 §4.3. An initial dialog Contact without a GRUU identifies its flow.
  @spec contact_suffix(boolean(), binary()) :: binary()
  def contact_suffix(true, "INVITE"), do: ";ob"
  def contact_suffix(_, _), do: ""

  # RFC 3261 §17.1.1.2. Renewal cannot change a committed transaction.
  @spec write?(:new | :retransmit, boolean(), boolean()) :: boolean()
  def write?(_, _, false), do: false
  def write?(:retransmit, _, true), do: true
  def write?(:new, live, true), do: live

  # RFC 5630 §5.1.1. The Request-URI determines route conversion.
  @spec route_scheme(boolean(), binary()) :: binary()
  def route_scheme(true, _), do: "sips"
  def route_scheme(false, scheme), do: scheme

  # Only an authorized retry of a committed request can span grant renewal.
  @spec lease_deadline(boolean(), integer(), integer()) :: integer()
  def lease_deadline(true, _, current), do: current
  def lease_deadline(false, original, _), do: original

  # A retained socket admits only traffic belonging to a pinned call.
  @spec receive_on?(boolean(), boolean(), boolean()) :: boolean()
  def receive_on?(_, true, matched), do: matched
  def receive_on?(active, false, _), do: active

  @max_reg_id 2_147_483_647
  @default_max_time 1_800
  @default_all_failed_base 30
  @default_survivor_base 90

  @doc false
  @spec same_port?(:inet.port_number(), :inet.port_number()) :: boolean()
  def same_port?(port, port), do: true
  def same_port?(_, _), do: false

  @doc false
  @spec failure_reason(true, Sipper.Error.t(), Sipper.Error.t()) :: Sipper.Error.t()
  @spec failure_reason(false, nil, Sipper.Error.t()) :: Sipper.Error.t()
  def failure_reason(true, reason, _), do: reason
  def failure_reason(false, _, unsupported), do: unsupported

  @doc false
  @spec unnegotiated(Sipper.BindingGrant.decision(), Sipper.BindingGrant.decision()) ::
          :protocol | :unsupported | :missing
  def unnegotiated(_, :protocol), do: :protocol
  def unnegotiated(:protocol, _), do: :protocol
  def unnegotiated(:binding_missing, :binding_missing), do: :missing
  def unnegotiated(_, _), do: :unsupported

  @doc false
  @spec withdrawn(200..699, boolean()) :: :recover | :minimum | :unsupported | :reject
  def withdrawn(439, _), do: :unsupported
  def withdrawn(423, _), do: :minimum
  def withdrawn(503, _), do: :recover
  def withdrawn(status, _) when status >= 300, do: :reject
  def withdrawn(_, false), do: :unsupported
  def withdrawn(_, true), do: :recover

  @doc false
  @spec recovery_action(boolean(), boolean()) :: :wait | :stop | :retry
  def recovery_action(_, true), do: :wait
  def recovery_action(true, false), do: :stop
  def recovery_action(false, false), do: :retry

  @doc false
  # Before @ arrives the apparent server may still be userinfo.
  @spec target_possible?(boolean(), boolean(), boolean()) :: boolean()
  def target_possible?(false, server, _), do: server
  def target_possible?(true, server, user), do: server or user

  @doc false
  @spec frame_allowed?(boolean(), boolean()) :: boolean()
  def frame_allowed?(true, valid), do: valid
  def frame_allowed?(false, _), do: true

  @doc false
  @spec ping_due?(boolean(), :idle | :pending | :partial | :checking | :finishing) :: boolean()
  def ping_due?(_, :checking), do: false
  def ping_due?(current, _), do: current

  @doc false
  # RFC 5626 §4.4.1. Only a SIP message already in progress may finish.
  @spec pong_deadline(boolean(), boolean(), boolean()) :: :ignore | :finish | :fail
  def pong_deadline(_, _, false), do: :ignore
  def pong_deadline(current, partial, true), do: pong_deadline(current, partial)

  @doc false
  @spec pong_deadline(boolean(), boolean()) :: :ignore | :finish | :fail
  def pong_deadline(false, _), do: :ignore
  def pong_deadline(true, true), do: :finish
  def pong_deadline(true, false), do: :fail

  @doc false
  @spec timer_chunk(non_neg_integer()) :: non_neg_integer()
  def timer_chunk(delay), do: if(delay > 86_400_000, do: 86_400_000, else: delay)

  @doc false
  @spec retry_delay(integer(), integer()) :: integer()
  def retry_delay(jitter, minimum), do: if(minimum > jitter, do: minimum, else: jitter)

  @doc false
  @spec live_probe?(reference(), reference(), boolean()) :: boolean()
  def live_probe?(current, token, true), do: current === token
  def live_probe?(_, _, false), do: false

  @doc false
  @spec cleanup_confirmed?(Sipper.BindingGrant.decision(), Sipper.BindingGrant.decision()) ::
          boolean()
  def cleanup_confirmed?(:removed, :removed), do: true
  def cleanup_confirmed?(_, _), do: false

  @doc false
  @spec unsupported(:preferred | :required, boolean()) :: :wait | :fallback | :fail
  def unsupported(_, true), do: :wait
  def unsupported(:preferred, false), do: :fallback
  def unsupported(:required, false), do: :fail

  # RFC 5626 §4.2.1 requires the option in Require on a successful grant.
  @doc false
  @spec negotiated?(Sipper.Message.t()) :: boolean()
  def negotiated?(response) do
    response
    |> Sipper.Message.get_all("Require")
    |> Enum.flat_map(&String.split(&1, ","))
    |> Enum.any?(&Regex.match?(~r/\A[ \t]*outbound[ \t]*\z/i, &1))
  end

  # The configured first hop supplies the TLS service name even when pinned.
  @doc false
  @spec reuse?(boolean(), boolean(), boolean()) :: boolean()
  def reuse?(false, _, _), do: false
  def reuse?(_, _, false), do: false
  def reuse?(true, matched, true), do: matched

  @doc false
  @spec lookup_required?(boolean(), boolean()) :: boolean()
  def lookup_required?(_, false), do: false
  def lookup_required?(configured, true), do: configured

  @doc false
  @spec edge_route(transport(), boolean(), boolean()) :: :refuse | :literal | :pinned | :resolve
  def edge_route(:tls, true, _), do: :refuse
  def edge_route(_, true, _), do: :literal
  def edge_route(_, false, true), do: :pinned
  def edge_route(_, false, false), do: :resolve

  # RFC 5626 §4.2. The account provisions the ordered edge set.
  @doc false
  @spec admission(boolean(), :manual | :auto) :: :reject | :auto
  def admission(false, _), do: :reject
  def admission(true, :manual), do: :reject
  def admission(true, :auto), do: :auto

  @doc "True for the RFC 5626 reg-id range, 1 to 2^31-1."
  @spec valid_reg_id?(term()) :: boolean()
  def valid_reg_id?(reg_id), do: is_integer(reg_id) and reg_id in 1..@max_reg_id

  # RFC 5626 §4.2.1. A flow cannot reuse a sibling's reg-id.
  @doc false
  @spec admit_reg_id?(term(), boolean()) :: boolean()
  def admit_reg_id?(_, true), do: false
  def admit_reg_id?(id, false), do: valid_reg_id?(id)

  @doc "True for a persistent UUID URN instance identifier."
  @spec valid_instance_id?(term()) :: boolean()
  def valid_instance_id?(instance) when is_binary(instance) do
    case String.downcase(instance) do
      "urn:uuid:" <> uuid -> uuid?(uuid)
      _other -> false
    end
  end

  def valid_instance_id?(_instance), do: false

  @doc """
  Chooses the keepalive technique and interval for a flow.

  `flow_timer` is the server's Flow-Timer in seconds when present. Without it,
  UDP uses 24-29 seconds and a stream uses 80-100% of a 120 second upper bound.
  """
  @spec keepalive(transport(), pos_integer() | nil, draw()) :: {keepalive(), pos_integer()}
  def keepalive(:udp, nil, draw) do
    {:stun, seconds_to_ms(24 + bounded(draw, 5))}
  end

  def keepalive(transport, nil, draw) when transport in [:tcp, :tls] do
    seconds = 96 + bounded(draw, 24)
    {:crlf, seconds_to_ms(seconds)}
  end

  def keepalive(:udp, flow_timer, draw) when is_integer(flow_timer) and flow_timer > 0 do
    {:stun, jittered(flow_timer, draw)}
  end

  def keepalive(transport, flow_timer, draw)
      when transport in [:tcp, :tls] and is_integer(flow_timer) and flow_timer > 0 do
    {:crlf, jittered(flow_timer, draw)}
  end

  @doc """
  Computes the recovery retry delay in milliseconds.

  `W = min(max_time, base * 2^failures)` with base 30 when every flow failed or
  90 when a sibling survived. The actual wait is 50-100% of W.
  """
  @spec recovery_delay(boolean(), non_neg_integer(), draw(), keyword()) :: non_neg_integer()
  def recovery_delay(all_failed?, failures, draw, opts \\ []) do
    base =
      if all_failed?,
        do: opts[:all_failed_base] || @default_all_failed_base,
        else: opts[:survivor_base] || @default_survivor_base

    max_time = opts[:max_time] || @default_max_time
    upper = min(max_time, base * Integer.pow(2, failures))
    lower = div(upper, 2)
    seconds = lower + bounded(draw, max(upper - lower, 0))
    seconds_to_ms(seconds)
  end

  @doc "True when a disconnect event belongs to the current flow generation."
  @spec disconnect_applies?(reference(), reference()) :: boolean()
  def disconnect_applies?(current, event), do: current == event

  @doc """
  Applies a disconnect only to the matching live generation.

  A stale event leaves the replacement flow untouched.
  """
  @spec apply_disconnect([flow()], pos_integer(), reference()) :: [flow()]
  def apply_disconnect(flows, flow_id, generation) do
    Enum.map(flows, fn flow ->
      if flow.id == flow_id and disconnect_applies?(flow.generation, generation) do
        %{flow | state: :down, failures: flow.failures + 1}
      else
        flow
      end
    end)
  end

  @doc "True when at least one flow is still usable."
  @spec sibling_up?([flow()]) :: boolean()
  def sibling_up?(flows), do: Enum.any?(flows, &(&1.state == :up))

  @spec uuid?(binary()) :: boolean()
  defp uuid?(uuid) do
    case String.split(uuid, "-") do
      [a, b, c, d, e] ->
        Enum.map([a, b, c, d, e], &String.length/1) == [8, 4, 4, 4, 12] and
          Enum.all?([a, b, c, d, e], &hex?/1)

      _other ->
        false
    end
  end

  @spec hex?(binary()) :: boolean()
  defp hex?(value), do: value != "" and String.match?(value, ~r/\A[0-9a-fA-F]+\z/)

  @spec bounded(draw(), non_neg_integer()) :: non_neg_integer()
  defp bounded(draw, range) do
    value = draw.(range)

    cond do
      not is_integer(value) -> 0
      value < 0 -> 0
      value > range -> range
      true -> value
    end
  end

  @spec seconds_to_ms(non_neg_integer()) :: pos_integer()
  defp seconds_to_ms(seconds), do: max(seconds * 1_000, 1)

  @spec jittered(pos_integer(), draw()) :: pos_integer()
  defp jittered(flow_timer, draw) when rem(flow_timer, 5) != 0 do
    flow_timer * 800 + bounded(draw, flow_timer * 200)
  end

  defp jittered(flow_timer, draw) do
    lower = div(flow_timer * 80, 100)
    upper = flow_timer
    seconds = lower + bounded(draw, upper - lower)
    seconds_to_ms(seconds)
  end
end
