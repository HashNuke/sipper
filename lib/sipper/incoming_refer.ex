defmodule Sipper.IncomingRefer do
  @moduledoc false
  alias Sipper.{
    Account,
    Address,
    Dialog,
    Error,
    Gruu,
    Message,
    Referral,
    SecureRoute,
    Target,
    Transfer,
    TransferRoute,
    URI
  }

  @derive {Inspect, only: []}
  defstruct [
    :key,
    :endpoint,
    :source,
    :request,
    :deadline,
    :target,
    :relation,
    :tag,
    :seq,
    :handle,
    :timer,
    :call,
    :plan,
    :reservation
  ]

  @type id :: {binary(), binary(), binary()}
  @type t :: %__MODULE__{
          key: term(),
          endpoint: pid(),
          source: term(),
          request: Message.t(),
          deadline: integer(),
          target: binary(),
          relation: id(),
          tag: binary(),
          seq: non_neg_integer(),
          handle: Transfer.t() | nil,
          timer: reference() | nil,
          call: Sipper.Call.t() | nil,
          reservation: {pid(), reference(), pid(), reference()} | nil,
          plan: TransferRoute.t() | nil
        }

  # RFC 3515 §2.4 and RFC 8217 §3. Inspect the original field before
  # URI parsing can lose an embedded header or a second destination.
  @spec parse(Message.t(), term(), map(), pos_integer(), non_neg_integer()) ::
          {:ok, t()} | 400 | 403
  def parse(req, key, record, t1, seq) do
    with true <- fields?(req),
         [field] <- Message.get_all(req, "Refer-To"),
         [^field] <- Address.split_list(field),
         true <- SecureRoute.refresh_contact?(req),
         true <- is_binary(Message.from_tag(req)),
         {:ok, target} <- destination(field) do
      case relation(req) do
        nil ->
          403

        id ->
          {:ok,
           %__MODULE__{
             key: key,
             endpoint: self(),
             source: record.source,
             request: req,
             deadline: record.started_at + min(5000, 64 * t1),
             tag: record.to_tag,
             seq: seq,
             target: target,
             relation: id
           }}
      end
    else
      :denied -> 403
      _ -> 400
    end
  end

  @spec malformed_relation?(Message.t()) :: boolean()
  def malformed_relation?(request),
    do: Message.get(request, "Target-Dialog") != nil and is_nil(relation(request))

  @spec requirements?(Message.t()) :: boolean()
  def requirements?(req) do
    req
    |> Message.get_all("Require")
    |> Enum.flat_map(&:binary.split(&1, ",", [:global]))
    |> Enum.all?(&Regex.match?(~r/\A[a-zA-Z0-9.!%*_+\x60'~-]+\z/, Message.trim_ows(&1)))
  end

  @spec commit(Account.t(), pid(), tuple(), binary() | nil, binary() | nil) :: Account.t()
  def commit(state, flow, id, local, target) do
    Enum.reduce(state.calls, state, fn
      {ref, %{flow: ^flow, refer_dialog: {dialog, _, endpoint, physical}}}, acc ->
        if {dialog.call_id, dialog.local_tag, dialog.remote_tag} == id do
          put_in(
            acc.calls[ref].refer_dialog,
            {%{dialog | remote_target: target}, local, endpoint, physical}
          )
        else
          acc
        end

      _, acc ->
        acc
    end)
  end

  @spec fields?(Message.t()) :: boolean()
  defp fields?(req) do
    with [hops] <- Message.get_all(req, "Max-Forwards"),
         true <- Regex.match?(~r/\A[0-9]+\z/, hops),
         true <- String.to_integer(hops) <= 255,
         [_ | _] <- Message.get_all(req, "Via"),
         true <- is_binary(Message.top_via_branch(req)),
         true <- Sipper.Sipfrag.valid_field?("call-id", Message.call_id(req)) do
      Enum.all?(~w(via to from contact record-route), fn name ->
        Enum.all?(Message.get_all(req, name), &field?(name, &1))
      end)
    else
      _ -> false
    end
  end

  @spec field?(binary(), binary()) :: boolean()
  defp field?(name, value) do
    Sipper.Sipfrag.valid_field?(name, value) and
      (name not in ["from", "to", "contact"] or Address.angle_brackets(value) != nil or
         not Regex.match?(
           ~r/[;?][ \t]*(?:gr|ob|transport|user|ttl|maddr|method|lr)[ \t]*(?:[=;]|$)/i,
           value
         ))
  end

  @spec destination(binary()) :: {:ok, binary()} | :denied | :invalid
  defp destination(field) do
    case Address.angle_brackets(field) do
      {display, uri, ""} ->
        if Address.display_valid?(display), do: validate_target(uri), else: :invalid

      nil ->
        if String.contains?(field, ["<", ">", ";", ",", "?"]),
          do: :invalid,
          else: validate_target(field)

      _ ->
        :denied
    end
  end

  @spec validate_target(binary()) :: {:ok, binary()} | :denied | :invalid
  defp validate_target(uri) do
    cond do
      TransferRoute.target?(uri) -> {:ok, uri}
      Sipper.Sipfrag.valid_uri?(uri) -> :denied
      true -> :invalid
    end
  end

  @spec relation(Message.t()) :: id() | nil
  defp relation(req) do
    with [value] <- Message.get_all(req, "Target-Dialog"),
         [id | params] <- Message.split_unquoted(value, ?;),
         true <- Address.parameters_valid?(["" | params]),
         true <- Sipper.Sipfrag.valid_field?("call-id", Message.trim_ows(id)),
         false <- Enum.any?(params, &Regex.match?(~r/^\s*(?:local|remote)-tag\s*=\s*["\[]/i, &1)),
         {_, pairs} <- Message.parameters(value),
         tags = Map.new(pairs, fn {name, v} -> {Message.ascii_downcase(name), v} end),
         %{"local-tag" => local, "remote-tag" => remote}
         when is_binary(local) and is_binary(remote) <- tags do
      {Message.trim_ows(id), local, remote}
    else
      _ -> nil
    end
  end

  @spec authorize(Account.t(), t()) :: {:ok, t()} | :deny
  def authorize(state, inc) do
    with true <- enabled?(state, inc),
         [record] <- Enum.filter(Map.values(state.calls), &related?(&1, inc)),
         {dialog, local, _, physical} = record.refer_dialog,
         {:ok, plan} <- TransferRoute.select(state, dialog, local, inc.endpoint, inc.target),
         true <- plan.route.physical_guard == physical,
         true <- Referral.authorized?(identity?(inc, plan, state), peer?(inc, plan)) do
      {:ok, %{inc | call: record.call, plan: plan}}
    else
      _ -> :deny
    end
  end

  @spec enabled?(Account.t(), t()) :: boolean()
  defp enabled?(state, inc) do
    owner = state.bind.refer_owner

    state.closing == false and is_pid(owner) and Process.alive?(owner) and
      System.monotonic_time(:millisecond) < inc.deadline and
      Account.service_key(inc.target) == Account.service_key(state.aor) and
      SecureRoute.supports_hop?(URI.policy_parameters(URI.parse(inc.target)), state.transport)
  end

  @spec related?(map(), t()) :: boolean()
  defp related?(%{refer_dialog: {dialog, _, endpoint, _}, first_cause: nil} = record, inc) do
    endpoint == inc.endpoint and
      {dialog.call_id, dialog.local_tag, dialog.remote_tag} == inc.relation and
      Process.alive?(record.flow) and :atomics.get(record.stop_ref, 1) == 0
  end

  defp related?(_, _), do: false

  @spec identity?(t(), TransferRoute.t(), Account.t()) :: boolean()
  defp identity?(%{request: req}, plan, state) do
    req.request_uri in [plan.local, plan.route.registered_contact] and
      Message.to_tag(req) == nil and
      address(req, "To") in [plan.local, state.aor] and
      address(req, "From") == plan.dialog.remote_uri and
      Enum.all?(["Refer-Sub", "Replaces"], &(Message.get_all(req, &1) == []))
  end

  @spec address(Message.t(), binary()) :: binary() | nil
  defp address(req, name), do: req |> Message.get(name) |> Address.parse() |> Address.uri_string()

  @spec peer?(t(), TransferRoute.t()) :: boolean()
  defp peer?(inc, plan) do
    route = plan.route
    expected = if route.transport == :tls, do: {:tls, route.socket}, else: route.destination
    contact = Dialog.remote_target(inc.request)
    inc.source == expected and contact == plan.remote and Gruu.valid?(contact)
  end

  @spec receive_request(Account.t(), t()) :: Account.t()
  def receive_request(state, inc) do
    with true <- map_size(state.bind.incoming) < 128,
         {:ok, checked} <- authorize(state, inc),
         false <- Enum.any?(state.bind.incoming, fn {_, other} -> other.call == checked.call end) do
      ref = make_ref()
      handle = %Transfer{account: self(), incarnation: state.incarnation, ref: ref}
      timer = :erlang.start_timer(inc.deadline, self(), {:refer_decision, ref}, abs: true)

      send(
        state.bind.refer_owner,
        {:sipper_refer, handle,
         {:requested, checked.call, %Target{uri: inc.target}, inc.deadline}}
      )

      put_in(state.bind.incoming[ref], %{checked | handle: handle, timer: timer})
    else
      _ ->
        respond(inc, 403)
        state
    end
  end

  @spec accept(Account.t(), t(), Sipper.Call.t(), pid()) :: Account.t()
  def accept(state, inc, call, owner) do
    Process.cancel_timer(inc.timer)
    ref = inc.handle.ref
    channel = make_ref()
    gate = :atomics.new(1, [])

    entry = %{
      handle: inc.handle,
      channel: channel,
      gate: gate,
      owner: owner,
      endpoint: inc.endpoint,
      call: inc.call.ref,
      target: call.ref,
      binding_stop: inc.plan.route.stop,
      monitor: Process.monitor(owner, tag: {:transfer_owner, ref}),
      endpoint_monitor: Process.monitor(inc.endpoint, tag: {:transfer_endpoint, ref})
    }

    reservation =
      {call.flow, state.calls[call.ref].stop_ref, owner, state.calls[inc.call.ref].stop_ref}

    GenServer.cast(
      inc.endpoint,
      {:accept_refer, %{inc | reservation: reservation}, channel, gate}
    )

    state
    |> update_in([Access.key(:bind), :incoming], &Map.delete(&1, ref))
    |> put_in([Access.key(:transfers), ref], entry)
    |> put_in([Access.key(:calls), call.ref, :referral], ref)
  end

  @spec report(Account.t(), map(), term()) :: :ok
  def report(state, record, event) do
    with %{target: target} = entry <- state.transfers[record[:referral]],
         true <- target == record.call.ref,
         status when is_integer(status) <- Sipper.Notifier.status(event) do
      GenServer.cast(entry.endpoint, {:notify_status, entry.channel, status})
    end

    :ok
  end

  @spec respond(t(), 403 | 603) :: :ok
  defp respond(inc, status),
    do: GenServer.cast(inc.endpoint, {:refer_reply, inc.key, inc.tag, status})

  @spec decline(Account.t(), t()) :: Account.t()
  def decline(state, inc) do
    Process.cancel_timer(inc.timer)
    respond(inc, 603)

    send(
      state.bind.refer_owner,
      {:sipper_transfer, inc.handle, {:ended, {:failed, Error.new(:refer_denied, :refer)}}}
    )

    update_in(state.bind.incoming, &Map.delete(&1, inc.handle.ref))
  end

  @spec decline_all(Account.t()) :: Account.t()
  def decline_all(state),
    do: Enum.reduce(state.bind.incoming, state, fn {_, inc}, acc -> decline(acc, inc) end)
end
