defmodule Sipper.CallFlow do
  @moduledoc false
  # One managed call. The flow owns its transactions, dialog, outstanding
  # exchanges and session timer, and emits ordered events to the owner.

  use GenServer
  use Sipper.Status

  alias Sipper.{
    Ack,
    Call,
    CallCancellation,
    CallContentType,
    Dialog,
    Endpoint,
    Error,
    Gruu,
    Message,
    OfferAnswer,
    SecureRoute
  }

  @answer_timeout 5_000

  @type lookup :: (integer() -> {:ok, nonempty_list(map())} | {:error, Error.t()})
  @type phase :: :calling | :answering | :confirmed | :ending | :ended
  @typep invite_ack :: {:ok, Dialog.t()} | :error | {:deferred, integer()}
  @typep ack_result :: :ok | {:error, Error.t()}
  @typep bye_cause :: CallCancellation.cause() | :session_expired
  @type cleanup ::
          :no_request
          | :final_acked
          | :remote_bye
          | :cancelled
          | {:bye, :confirmed | :gone, :unchallenged | :retried}
          | {:failed | :unconfirmed, Error.t()}
  @typep invite_window :: :open | :closed
  @type reliable :: :disabled | :supported | :required
  @type session_role :: :local | :remote

  @typep answer_mode :: :candidate | :loser | {:cancelled, bye_cause()}
  @typep hop ::
           {Sipper.Credential.service_key() | nil,
            {:inet.ip_address(), :inet.port_number()} | nil}
  @typep answer_entry :: %{
           required(:mode) => answer_mode(),
           required(:arrival) => integer(),
           required(:exchange) => reference(),
           required(:response) => Message.t(),
           required(:ref) => reference(),
           required(:offer) => {binary(), binary()} | nil,
           required(:timer) => reference() | nil,
           required(:deadline) => integer(),
           optional(:prack) => pos_integer(),
           optional(:prack_dialog) => Dialog.t(),
           optional(:prack_endpoint) => pid(),
           optional(:prack_hop) => hop(),
           optional(:bye_after) => {Dialog.t(), :loser | {:cancelled, bye_cause()}},
           optional(:retrying) => true,
           optional(:fallback) => {{binary(), binary()}, boolean()}
         }

  @typep inbound :: %{
           key: term(),
           request: Message.t(),
           exchange: reference(),
           deadline: integer()
         }
  @type retry_context :: %{
          optional(:exchange) => Sipper.Exchange.t(),
          optional(:seen) => MapSet.t(integer()),
          optional(:stage) => OfferAnswer.stage(),
          optional(:description) => OfferAnswer.description()
        }
  @type session :: %{
          interval: pos_integer(),
          role: session_role(),
          expires_at: integer(),
          generation: reference(),
          clock: (-> integer()),
          retry_count: 0..2,
          glare_retried: boolean(),
          retry_context: retry_context(),
          auth_attempts: non_neg_integer(),
          rejected: MapSet.t({Sipper.Auth.scope(), binary()}),
          fallback: boolean(),
          timers: %{optional(Sipper.SessionTimer.tick()) => reference()}
        }

  @typep early_leg :: %{
           required(:exchange) => reference(),
           optional(:cleanup) => cleanup(),
           optional(:timer_cause) => {integer(), bye_cause()},
           optional(:refused_timer) => true,
           optional(:session) => session(),
           optional(:peer_grant) => reference(),
           optional(:through_ack) => reference(),
           optional(:session_floor) => non_neg_integer(),
           optional(:answer_failure) => {:unconfirmed, Error.t()},
           optional(:blocked_ack) => Error.t(),
           optional(:final_received) => integer(),
           optional(:ack_grant) => {Sipper.SessionTimer.grant(), integer()},
           optional(:prack_answer) => OfferAnswer.early_answer(),
           optional(:route) => {:known, Dialog.t()},
           optional(:progress) => integer(),
           optional(:stage) => OfferAnswer.stage(),
           optional(:description) => OfferAnswer.description(),
           optional(:mismatch?) => boolean(),
           optional(:last_mismatch) => Sipper.Exchange.t(),
           optional(:gap) => pos_integer() | nil,
           optional(:rseq) => pos_integer(),
           optional(:sdp_due) => pos_integer(),
           optional(:premature) => true,
           optional(:private_ack) => {reference() | :waiting, Message.t()},
           optional(:allow_update) => boolean(),
           optional(:changed_body) => OfferAnswer.description() | nil,
           optional(:target_generation) => non_neg_integer(),
           optional(:glare_until) => integer(),
           optional(:lost) => true,
           optional(:local_cseq) => pos_integer()
         }

  @type t :: %__MODULE__{
          endpoint: pid(),
          stop_ref: reference(),
          call: Sipper.Call.t(),
          owner: pid(),
          uri: binary(),
          offer: :delayed | {binary(), binary()},
          opts: keyword(),
          dialog: Dialog.t() | nil,
          invite: Message.t() | nil,
          invite_ref: reference() | nil,
          invite_cseq: integer() | nil,
          phase: phase(),
          discovery: %{
            min_retry: pos_integer() | nil,
            timer_retries: 0..2,
            candidates: [map()],
            previous_cleanup: cleanup() | nil,
            auth_progress: {non_neg_integer(), map()}
          },
          reliable: reliable(),
          peer_support: %{tdialog: boolean(), update: boolean()},
          pending: %{reference() => map()},
          early: %{optional(binary() | nil) => early_leg()},
          committed: {binary(), binary()} | nil,
          target_generation: non_neg_integer(),
          session: session() | nil,
          session_timer: Sipper.SessionTimer.config(),
          transfer: map() | nil,
          tls_reference: binary() | nil,
          account: pid() | nil,
          monitors: %{
            endpoint: reference() | nil,
            account: reference() | nil,
            responder: reference() | nil
          },
          ending:
            %{required(:ack_result) => ack_result(), optional(:failed_leg) => binary() | nil}
            | nil,
          answers: %{reference() => answer_entry()},
          invite_window: invite_window(),
          cancel_timer: reference() | nil,
          cancel_cause: bye_cause() | nil,
          deadlines: %{
            setup_timeout: pos_integer() | :infinity,
            ring_timeout: pos_integer() | :infinity,
            setup_timer: reference() | nil,
            ring_timer: reference() | nil,
            limit: {integer(), :setup_timeout | :ring_timeout} | nil,
            inbound: %{optional(reference()) => inbound()},
            server_windows: %{optional(term()) => non_neg_integer()},
            client_windows: MapSet.t(reference()),
            latest_invite: non_neg_integer() | nil,
            glare_until: integer() | nil,
            ring_started?: boolean()
          }
        }

  defstruct endpoint: nil,
            stop_ref: nil,
            call: nil,
            owner: nil,
            uri: nil,
            offer: nil,
            opts: [],
            dialog: nil,
            invite: nil,
            invite_ref: nil,
            invite_cseq: nil,
            phase: :calling,
            discovery: %{
              min_retry: nil,
              timer_retries: 0,
              candidates: [],
              previous_cleanup: nil,
              auth_progress: {0, %{}}
            },
            reliable: :disabled,
            peer_support: %{tdialog: false, update: false},
            pending: %{},
            early: %{},
            committed: nil,
            target_generation: 0,
            session: nil,
            session_timer: :disabled,
            transfer: nil,
            tls_reference: nil,
            account: nil,
            monitors: %{endpoint: nil, account: nil, responder: nil},
            ending: nil,
            answers: %{},
            invite_window: :closed,
            cancel_timer: nil,
            cancel_cause: nil,
            deadlines: %{
              setup_timeout: :infinity,
              ring_timeout: :infinity,
              setup_timer: nil,
              ring_timer: nil,
              limit: nil,
              inbound: %{},
              server_windows: %{},
              client_windows: MapSet.new(),
              latest_invite: nil,
              glare_until: nil,
              ring_started?: false
            }

  @spec start(map()) :: GenServer.on_start()
  def start(config) do
    GenServer.start(__MODULE__, config)
  end

  @type command ::
          {:reoffer, Sipper.Exchange.body()}
          | {:update, term(), keyword()}
          | {:refer, binary()}
          | {:transfer, term(), term()}
          | {:answer, reference(), term()}
          | {:reject, reference(), term()}
  @type answer_result :: Sipper.answer_result()
  @type result :: :ok | {:ok, reference() | Sipper.Transfer.t()} | answer_result()

  @spec command(GenServer.server(), Call.t(), command()) :: result()
  def command(account, %Call{account: pinned, flow: flow} = call, action)
      when (is_pid(account) or is_atom(account)) and is_pid(pinned) and is_pid(flow) do
    if GenServer.whereis(account) == pinned and Process.alive?(pinned) and Process.alive?(flow) do
      timeout =
        if match?({:answer, _, _}, action),
          do: 65_000,
          else: 5_000

      GenServer.call(flow, {:command, call, action}, timeout)
    else
      {:error, Error.new(:stale_handle, command_stage(action))}
    end
  catch
    # Loss after submission cannot prove whether the command took effect.
    :exit, _ -> {:error, Error.new(:admission_unknown, command_stage(action))}
  end

  def command(_account, _call, action),
    do: {:error, Error.new(:stale_handle, command_stage(action))}

  @spec command_stage(command()) :: :negotiate | :update | :refer
  defp command_stage({:reoffer, _}), do: :negotiate
  defp command_stage({:update, _, _}), do: :update
  defp command_stage({:transfer, _, _}), do: :refer
  defp command_stage({:refer, _}), do: :refer
  defp command_stage({:answer, _, _}), do: :negotiate
  defp command_stage({:reject, _, _}), do: :negotiate

  @impl true
  @spec init(map()) :: {:ok, t(), {:continue, {:start, lookup() | nil}}}
  def init(config) do
    {lookup, config} = Map.pop(config, :lookup)
    state = struct(__MODULE__, config)
    state = put_in(state.discovery.candidates, Map.get(config, :candidates, []))
    state = %{state | call: %{state.call | flow: self()}}
    state = monitor_account(state)
    state = put_in(state.monitors.endpoint, Process.monitor(state.endpoint))
    state = schedule_setup(state)
    {:ok, state, {:continue, {:start, lookup}}}
  end

  @spec monitor_account(t()) :: t()
  defp monitor_account(%{account: account} = state) when is_pid(account),
    do: put_in(state.monitors.account, Process.monitor(account))

  defp monitor_account(state), do: state

  @spec schedule_setup(t()) :: t()
  defp schedule_setup(%{deadlines: %{setup_timeout: :infinity}} = state), do: state

  defp schedule_setup(%{deadlines: %{setup_timeout: timeout}} = state)
       when is_integer(timeout) do
    deadline = System.monotonic_time(:millisecond) + timeout
    timer = Process.send_after(self(), {:call_deadline, :setup}, deadline, abs: true)
    window = :atomics.new(1, [])
    :ok = :atomics.put(window, 1, deadline)
    state = %{state | opts: Keyword.put(state.opts, :retry_window, window)}

    %{
      state
      | deadlines: %{state.deadlines | limit: {deadline, :setup_timeout}, setup_timer: timer}
    }
  end

  @typep attempt ::
           {:ok, t()}
           | {:error, Error.t(), t()}
           | {:stopped | :uncertain, CallCancellation.cause(), t()}

  @impl true
  @spec handle_continue({:start, lookup() | nil}, t()) :: {:noreply, t()} | {:stop, :normal, t()}
  def handle_continue({:start, lookup}, state) do
    case await_referral(state, state.opts[:refer_deadline]) do
      :accepted -> start_attempt(state, lookup)
      {:denied, cause} -> {:stop, :normal, finish(state, cause, :no_request)}
    end
  end

  @spec await_referral(t(), integer() | nil) :: :accepted | {:denied, term()}
  defp await_referral(_, nil), do: :accepted

  defp await_referral(state, deadline) do
    stop = state.stop_ref
    account = state.monitors.account
    endpoint = state.monitors.endpoint
    denied = {:denied, {:failed, Error.new(:refer_denied, :refer)}}

    receive do
      {:refer_commit, ^stop, true} -> :accepted
      {:refer_commit, ^stop, false} -> denied
      {:stop_call, ^stop, cause} -> {:denied, cause}
      {:DOWN, ref, :process, _, _} when ref in [account, endpoint] -> denied
    after
      max(0, deadline - System.monotonic_time(:millisecond) + 1000) -> denied
    end
  end

  @spec start_attempt(t(), lookup() | nil) :: {:noreply, t()} | {:stop, :normal, t()}
  defp start_attempt(state, lookup) do
    case resolve_and_send(state, lookup) do
      {:ok, state} ->
        {:noreply, state}

      {:uncertain, cause, state} ->
        {:stop, :normal, finish(state, cause, {:unconfirmed, Error.new(:transport, :invite)})}

      {:stopped, cause, state} ->
        {:stop, :normal, finish(state, cause, :no_request)}

      {:error, error, state} ->
        {:stop, :normal, finish(state, {:failed, error}, :no_request)}
    end
  catch
    :exit, _reason ->
      {:stop, :normal, finish(state, {:failed, Error.new(:ua_down, :invite)}, :no_request)}
  end

  @spec resolve_and_send(t(), lookup() | nil) ::
          attempt()
  defp resolve_and_send(%{discovery: %{candidates: []}} = state, nil), do: send_invite(state)

  defp resolve_and_send(state, nil) do
    {deadline, _} = state.deadlines.limit
    select_route(state, state.discovery.candidates, deadline)
  end

  defp resolve_and_send(state, lookup) do
    {deadline, _} = state.deadlines.limit
    flow = self()
    account = state.account

    {worker, monitor} =
      spawn_monitor(fn ->
        pid = self()
        guardian = spawn(fn -> Endpoint.guard_worker(pid, flow, account) end)

        receive do
          {:protected, ^guardian} -> send(flow, {:resolved_call, pid, lookup.(deadline)})
        end
      end)

    {state, result} = await_setup(state, :lookup, worker, monitor)
    Process.demonitor(monitor, [:flush])
    Process.exit(worker, :kill)

    case result do
      {:ok, routes} -> select_route(state, routes, deadline)
      other -> dispatch_route(state, other, deadline)
    end
  end

  @spec select_route(t(), nonempty_list(map()), integer()) ::
          attempt()
  defp select_route(state, routes, deadline) do
    token = make_ref()
    send(state.account, {:call_routes, state.call.ref, self(), token, routes})
    {state, result} = await_setup(state, :route, token, nil)
    dispatch_route(state, result, deadline)
  end

  @typep route_result ::
           {:ok, pid(), nonempty_list(map())}
           | {:error, Error.t()}
           | {:stopped, CallCancellation.cause()}
  # A previous branch may still owe a private PRACK while the next
  # candidate is being prepared. Preserve both the original cutoff and
  # any transactions created by the fallback, including on dial failure.
  @typep wait_stage :: :lookup | :route | :dial | :submit
  @typep setup_result :: route_result() | {:ok, nonempty_list(map())} | submission() | :ready
  @spec await_setup(t(), wait_stage(), pid() | reference(), reference() | nil) ::
          {t(), setup_result()}
  defp await_setup(state, stage, token, monitor) do
    stop = state.stop_ref
    endpoint = state.monitors.endpoint
    account = state.monitors.account

    receive do
      {:resolved_call, ^token, result} when stage in [:lookup, :route] ->
        {state, result}

      {:invite_submission, ^token, result} when stage == :submit ->
        {state, result}

      {:sipper, ^token, :stream_ready} when stage == :dial ->
        {state, :ready}

      {:sipper, ^token, {:tls_error, kind}} when stage == :dial ->
        {state, {:error, {kind, :dial}}}

      {:sipper, ^token, {:transport_error, reason}} when stage == :dial ->
        {state, {:error, {:dial, reason}}}

      {:"$gen_call", from, {:command, _, {:answer, key, _}} = command}
      when is_map_key(state.answers, key) ->
        case private_command(state, command, from) do
          {:continue, next} -> await_setup(next, stage, token, monitor)
          {:stop, stopped} -> lost_setup(stopped, stage, token)
        end

      {:answer_timeout, key} when is_map_key(state.answers, key) ->
        await_setup(private_timeout(state, key), stage, token, monitor)

      {:DOWN, ref, :process, _, _} when is_reference(ref) and ref == state.monitors.responder ->
        stop_setup(state, stage, token, :media_failed)

      {:stop_call, ^stop, cause} ->
        stop_setup(state, stage, token, cause)

      :account_close ->
        stop_setup(state, stage, token, :closing)

      :owner_down ->
        stop_setup(state, stage, token, :owner_down)

      {:call_deadline, :ring} ->
        stop_setup(state, stage, token, :ring_timeout)

      {:call_deadline, :setup} ->
        stop_setup(state, stage, token, :setup_timeout)

      {:DOWN, ^monitor, :process, _, _} when is_reference(monitor) ->
        {state, {:error, Error.new(:dns_unavailable, :route)}}

      {:DOWN, ref, :process, _, _} when ref in [endpoint, account] ->
        lost_setup(state, stage, token)
    end
  end

  # Leave the endpoint DOWN in the mailbox for the normal callback.
  # The nested receive must still fence any queued candidate write.
  @spec private_command(t(), {:command, Call.t(), command()}, GenServer.from()) ::
          {:continue | :stop, t()}
  defp private_command(state, command, from) do
    case execute_command(command, from, state) do
      {:reply, result, next} ->
        GenServer.reply(from, result)
        {:continue, next}

      {:stop, :normal, result, stopped} ->
        GenServer.reply(from, result)
        {:stop, stopped}
    end
  end

  @spec private_timeout(t(), reference()) :: t()
  defp private_timeout(state, key) do
    {answer, remaining} = Map.pop(state.answers, key)
    timeout_answer(%{state | answers: remaining}, answer)
  end

  @spec stop_setup(t(), wait_stage(), reference() | pid(), CallCancellation.cause()) ::
          {t(), submission()}
  defp stop_setup(state, :submit, token, cause), do: withdraw(state, token, cause)
  defp stop_setup(state, _, _, cause), do: {state, {:stopped, cause}}

  @spec lost_setup(t(), wait_stage(), reference() | pid()) :: {t(), submission()}
  defp lost_setup(state, stage, token) do
    uncertain = stage == :submit and not Endpoint.withdraw_invite(token)
    if uncertain, do: fence_write(state, token)
    outcome = if uncertain, do: :uncertain, else: :stopped
    {state, {outcome, {:failed, Error.new(:ua_down, :invite)}}}
  end

  @spec dispatch_route(t(), route_result(), integer()) ::
          attempt()
  defp dispatch_route(state, {:stopped, cause}, _), do: {:stopped, cause, state}

  defp dispatch_route(state, result, deadline) do
    cond do
      not Endpoint.commit_allowed?(System.monotonic_time(:millisecond), deadline) ->
        {:stopped, elem(state.deadlines.limit, 1), state}

      not Process.alive?(state.owner) ->
        {:stopped, :owner_down, state}

      is_reference(state.monitors.responder) and not Process.alive?(state.opts[:responder]) ->
        {:stopped, :media_failed, state}

      not Call.may_send?(state.stop_ref, :accept) ->
        {:stopped, :local, state}

      true ->
        case result do
          {:error, error} ->
            {:error, error, state}

          {:ok, endpoint, routes} ->
            Process.demonitor(state.monitors.endpoint, [:flush])
            state = put_in(state.monitors.endpoint, Process.monitor(endpoint))
            state = put_in(state.discovery.candidates, routes)
            send_invite(%{state | endpoint: endpoint})
        end
    end
  end

  @impl true
  @spec handle_call({:command, Call.t(), command()}, GenServer.from(), t()) ::
          {:reply, result(), t()} | {:stop, :normal, result(), t()} | {:noreply, t()}
  def handle_call({:command, _, {:answer, x, _}} = command, {caller, _} = from, state) do
    case execute_command(command, from, state) do
      {:reply, {:error, %Error{kind: :expired_exchange}}, next} = reply ->
        # A deferred final reached the endpoint ahead of a primary PRACK
        # write. Classify queued finals before one fresh admission check.
        if reconsider_primary?(next, x, caller) do
          send(self(), {:reconsider_primary, command, from})
          {:noreply, next}
        else
          reply
        end

      reply ->
        reply
    end
  end

  def handle_call(command, from, state), do: execute_command(command, from, state)

  @spec reconsider_primary?(t(), reference(), pid()) :: boolean()
  defp reconsider_primary?(state, x, caller) do
    case state.answers[x] do
      %{prack: _, mode: mode} = answer ->
        caller == state.opts[:responder] and
          OfferAnswer.reconsider?(mode, primary_open?(state, answer))

      _ ->
        false
    end
  end

  @spec execute_command({:command, Call.t(), command()}, GenServer.from(), t()) ::
          {:reply, result(), t()} | {:stop, :normal, result(), t()}
  defp execute_command({:command, %Call{} = call, action}, {caller, _tag}, state) do
    # The visible end retires owner commands, but not an outstanding
    # fallback decision on a later dialog of the same INVITE.
    current =
      case {state.phase, action} do
        {:ended, {:answer, key, {:decline, _}}} ->
          if caller == state.opts[:fallback] and Map.has_key?(state.answers, key), do: state.call

        {:ended, _} ->
          nil

        _ ->
          state.call
      end

    {authorized?, reason} = authorize_command(action, caller, current, call, state)

    if authorized? do
      dispatch_command(action, caller, state)
    else
      {:reply, {:error, Error.new(reason, command_stage(action))}, state}
    end
  end

  @spec dispatch_command(command(), pid(), t()) ::
          {:reply, result(), t()} | {:stop, :normal, result(), t()}
  defp dispatch_command(action, caller, state) do
    if Process.alive?(state.endpoint) do
      Process.put(:sipper_command_caller, caller)

      try do
        dispatch(action, state)
      catch
        :exit, reason ->
          if Process.alive?(state.endpoint), do: exit(reason)
          lost_command(state, action, :submitted)
      after
        Process.delete(:sipper_command_caller)
      end
    else
      lost_command(state, action, :lookup)
    end
  end

  @spec lost_command(t(), command(), :lookup | :submitted) ::
          {:stop, :normal, {:error, Error.t()}, t()}
  defp lost_command(state, action, phase) do
    {:stop, :normal, stopped} = stop_without_endpoint(state)
    error = Error.new(Sipper.Account.admission_loss(phase), command_stage(action))
    {:stop, :normal, {:error, error}, stopped}
  end

  @spec authorize_command(command(), pid(), Call.t() | nil, Call.t(), t()) ::
          {boolean(), atom()}
  defp authorize_command(
         {action, x, _},
         caller,
         current,
         call,
         %{deadlines: %{inbound: inbound}} = state
       )
       when action in [:answer, :reject] and is_map_key(inbound, x) do
    case Call.authorize(current, call, caller, state.opts[:responder] || state.owner) do
      :ok -> {true, :not_owner}
      reason -> {false, reason}
    end
  end

  defp authorize_command({:answer, _exchange, body}, caller, current, call, state) do
    decline? = match?({:decline, _}, body)

    if current == nil or call != current do
      {false, :stale_handle}
    else
      case answer_role(
             caller,
             state.opts[:responder],
             state.opts[:fallback],
             state.owner,
             decline?
           ) do
        :reject -> {false, :not_owner}
        _role -> {true, :not_owner}
      end
    end
  end

  defp authorize_command({:reject, _exchange, _reason}, caller, current, call, state) do
    cond do
      current == nil or call != current -> {false, :stale_handle}
      caller == state.opts[:responder] -> {true, :not_owner}
      true -> {false, :not_owner}
    end
  end

  defp authorize_command(_action, caller, current, call, state) do
    case Call.authorize(current, call, caller, state.owner) do
      :ok -> {true, :not_owner}
      reason -> {false, reason}
    end
  end

  @spec answer_exchange(reference(), term(), boolean(), t()) :: {:reply, result(), t()}
  defp answer_exchange(exchange, body, decline?, state) do
    state = check_answerers(state)

    case Map.get(state.answers, exchange) do
      %{exchange: ^exchange} = answer ->
        case normalize_answer(body) do
          :error ->
            {:reply, {:error, Error.new(:invalid_option, :negotiate)}, state}

          {:ok, prepared} ->
            route_answer(state, answer, prepared, decline?)
        end

      _other ->
        {:reply, {:error, Error.new(:expired_exchange, :negotiate)}, state}
    end
  end

  # Only the fallback may choose bytes for an unwanted dialog. Decide
  # before Endpoint.ack/4, since the wire result is cached for all replays.
  @doc false
  @spec answer_decision(
          answer_mode() | :retrying,
          :primary | :fallback | :reject,
          {binary(), binary()}
        ) ::
          :primary | :reserve | :expired | :reject | {:decline, {binary(), binary()}}
  def answer_decision(:retrying, _, _), do: :expired
  def answer_decision(_, :reject, _), do: :reject
  def answer_decision(:candidate, :primary, _), do: :primary
  def answer_decision(:candidate, :fallback, _), do: :reserve
  def answer_decision(_, :primary, _), do: :expired
  def answer_decision(_, :fallback, body), do: {:decline, body}

  @doc false
  @spec primary_decision(boolean(), {binary(), binary()}) ::
          :owner_down | {:answer, {binary(), binary()}}
  def primary_decision(false, _body), do: :owner_down
  def primary_decision(true, body), do: {:answer, body}

  @spec route_answer(t(), answer_entry(), {binary(), binary()}, boolean()) ::
          {:reply, result(), t()}
  defp route_answer(state, answer, prepared, decline?) do
    caller = Process.get(:sipper_command_caller)

    role =
      answer_role(caller, state.opts[:responder], state.opts[:fallback], state.owner, decline?)

    live = retry_ack?(System.monotonic_time(:millisecond), answer.deadline)
    mode = if answer[:retrying] || not live, do: :retrying, else: answer.mode

    case answer_decision(mode, role, prepared) do
      :reject ->
        {:reply, {:error, Error.new(:not_owner, :negotiate)}, state}

      :expired ->
        {:reply, {:error, Error.new(:expired_exchange, :negotiate)}, state}

      :reserve ->
        reserve_answer(state, answer, prepared)

      {:decline, body} ->
        prepared_answer(state, answer, body, true)

      :primary ->
        route_primary(state, answer, prepared, decline?)
    end
  end

  @spec route_primary(t(), answer_entry(), {binary(), binary()}, boolean()) ::
          {:reply, result(), t()}
  defp route_primary(state, answer, prepared, decline?) do
    case primary_decision(Process.alive?(state.owner), prepared) do
      :owner_down ->
        state = abandon_answers(state, :owner_down)
        {:reply, {:error, Error.new(:expired_exchange, :negotiate)}, state}

      {:answer, body} ->
        if primary_open?(state, answer) do
          prepared_answer(state, answer, body, decline?)
        else
          expired_primary(state, answer)
        end
    end
  end

  @spec reserve_answer(t(), answer_entry(), {binary(), binary()}) :: {:reply, result(), t()}
  defp reserve_answer(state, %{prack: n} = answer, prepared) do
    request =
      prack_request(answer.prack_dialog, n, prepared)
      |> Sipper.SessionTimer.advertise(state.session_timer)

    fits =
      not Map.has_key?(answer, :fallback) and Endpoint.prack_fits?(answer.prack_endpoint, request)

    cond do
      not Endpoint.commit_allowed?(System.monotonic_time(:millisecond), answer.deadline) ->
        {:reply, {:error, Error.new(:expired_exchange, :negotiate)}, state}

      not fits and not Map.has_key?(answer, :fallback) ->
        {:reply, {:error, Error.new(:limit, :prack)}, state}

      true ->
        retain_reserve(state, answer, prepared, fits)
    end
  end

  defp reserve_answer(state, answer, prepared) do
    {mime, bytes} = prepared

    fits =
      not Map.has_key?(answer, :fallback) and
        Endpoint.ack_fits?(state.endpoint, state.invite_ref, answer.response,
          content_type: mime,
          body: bytes
        )

    if Endpoint.commit_allowed?(System.monotonic_time(:millisecond), answer.deadline) do
      retain_reserve(state, answer, prepared, fits)
    else
      {:reply, {:error, Error.new(:expired_exchange, :negotiate)}, state}
    end
  end

  @spec retain_reserve(t(), answer_entry(), {binary(), binary()}, boolean()) ::
          {:reply, result(), t()}
  defp retain_reserve(state, answer, prepared, fits) do
    case reserve_action(Map.has_key?(answer, :fallback), fits) do
      :too_large ->
        {:reply, {:error, Error.new(:ack_failed, :ack)}, state}

      :reserve ->
        reserved = Map.put(answer, :fallback, {prepared, true})
        answers = Map.put(state.answers, answer.exchange, reserved)
        state = %{state | answers: answers}

        state =
          cond do
            primary_open?(state, reserved) ->
              state

            OfferAnswer.inline_reserve?(Map.has_key?(reserved, :prack), true) ->
              timeout_answer(state, reserved)

            true ->
              # A queued final owns its place ahead of this reserve. Recheck
              # even when the original cutoff ran before the fallback replied.
              send(self(), {:primary_cutoff, answer.exchange})
              state
          end

        {:reply, {:ok, :reserved}, state}

      :reject ->
        {:reply, {:error, Error.new(:expired_exchange, :negotiate)}, state}
    end
  end

  # The final T1 belongs to the reserve. A late primary reply cannot displace
  # it and leaves the exchange closed for answers.
  @spec expired_primary(t(), answer_entry()) :: {:reply, result(), t()}
  defp expired_primary(state, answer) do
    state =
      if Call.may_send?(state.stop_ref, :accept) and
           OfferAnswer.inline_reserve?(
             Map.has_key?(answer, :prack),
             Map.has_key?(answer, :fallback)
           ),
         do: timeout_answer(state, answer),
         else: state

    {:reply, {:error, Error.new(:expired_exchange, :negotiate)}, state}
  end

  @spec prepared_answer(t(), answer_entry(), {binary(), binary()}, boolean()) ::
          {:reply, result(), t()}
  defp prepared_answer(state, %{prack: _} = answer, body, decline?),
    do: decide_prack(state, answer, body, decline?)

  defp prepared_answer(state, answer, {content_type, bytes}, decline?) do
    deadline =
      if answer.mode == :candidate, do: answer.deadline - state.opts[:t1], else: answer.deadline

    case Endpoint.managed_ack(state.endpoint, state.invite_ref, answer.response,
           acceptance: not decline?,
           commit_before: deadline,
           body: bytes,
           content_type: content_type
         ) do
      {:ok, %{dialog: dialog} = receipt} ->
        state = await_ack_grant(state, dialog.remote_tag, receipt[:peer_grant])
        finish_answer(state, answer, {content_type, bytes}, decline?, dialog)

      {:error, :endpoint_unavailable} ->
        {:reply, {:error, Error.new(:admission_unknown, :negotiate)}, state}

      {:error, :expired_exchange} ->
        expired_primary(state, answer)

      {:error, _reason} ->
        {:reply, {:error, Error.new(:ack_failed, :ack)}, state}
    end
  end

  # Preserve endpoint mailbox order through the ACK. Earlier UPDATE responses
  # still own their application results, but cannot publish superseded grants.
  @spec await_ack_grant(t(), binary(), reference() | nil) :: t()
  defp await_ack_grant(state, leg, token) do
    if Sipper.SessionTimer.pending_grant?(state.early[leg][:peer_grant], token),
      do: put_in(state.early[leg][:through_ack], token),
      else: state
  end

  @spec finish_answer(t(), answer_entry(), {binary(), binary()} | nil, boolean(), Dialog.t()) ::
          {:reply, result(), t()}
  defp finish_answer(state, answer, body, decline?, dialog) do
    if answer.timer, do: Process.cancel_timer(answer.timer)

    state = %{state | answers: Map.delete(state.answers, answer.exchange)}
    state = if answer.mode == :loser, do: state, else: drop_pending(state, answer.ref)

    case answer.mode do
      :loser ->
        {:reply, {:ok, :declined}, private_bye(state, dialog)}

      {:cancelled, cause} ->
        {:noreply, state} = send_bye(%{state | dialog: dialog}, cause)
        {:reply, {:ok, :declined}, state}

      :candidate when decline? ->
        {:noreply, state} = send_bye(%{state | dialog: dialog}, :media_failed)
        {:reply, {:ok, :declined}, release_losers(state)}

      :candidate ->
        # The endpoint can already have used a queued refresh. Apply its
        # event in mailbox order against the last target seen by this flow.
        dialog = selected_target(state, dialog)

        state = %{
          state
          | dialog: dialog,
            phase: :confirmed,
            peer_support: %{
              tdialog: Sipper.TransferRoute.supported?(answer.response),
              update: Sipper.Update.supported?(answer.response)
            }
        }

        state =
          state
          |> select_commitment(dialog.remote_tag, body)
          |> cancel_deadlines()
          |> emit({:connected, Message.to_tag(answer.response)})
          |> start_session(answer.response)

        {:reply, {:ok, :connected}, release_losers(state)}
    end
  end

  @spec selected_target(t(), Dialog.t()) :: Dialog.t()
  defp selected_target(state, dialog) do
    case state.early[dialog.remote_tag] do
      %{route: {:known, previous}} -> %{dialog | remote_target: previous.remote_target}
      _ -> dialog
    end
  end

  # No other pending answer may win, even when both offers arrived before
  # either application decision. Existing reservations belong to one leg.
  @spec release_losers(t()) :: t()
  defp release_losers(state), do: release_losers(state, :all)

  @spec release_losers(t(), :all | :early_only) :: t()
  defp release_losers(state, scope) do
    state.answers
    |> Enum.filter(fn {_, entry} ->
      OfferAnswer.release_pending?(scope, Map.has_key?(entry, :prack))
    end)
    |> Enum.reduce(state, fn {key, _}, acc -> release_private_answer(acc, key) end)
  end

  @spec release_private_answer(t(), reference()) :: t()
  defp release_private_answer(state, key) do
    loser = %{state.answers[key] | mode: :loser}
    state = put_in(state.answers[key], loser)

    case decline_body(loser[:fallback]) do
      nil -> state
      body -> automatic_decline(state, loser, body)
    end
  end

  @spec dispatch(command(), t()) :: {:reply, result(), t()}
  defp dispatch({action, x, body}, %{deadlines: %{inbound: inbound}} = state)
       when action in [:answer, :reject] and is_map_key(inbound, x) do
    pending = inbound[x]

    cond do
      System.monotonic_time(:millisecond) >= pending.deadline ->
        {:reply, {:error, Error.new(:expired_exchange, :negotiate)}, state}

      action == :reject and body == :unacceptable ->
        {:reply, :ok, refuse_incoming(state, pending, 488)}

      action == :reject or match?({:decline, _}, body) ->
        {:reply, {:error, Error.new(:invalid_option, :negotiate)}, state}

      true ->
        accept_incoming(state, pending, normalize_answer(body))
    end
  end

  defp dispatch({:answer, exchange, body}, state) do
    caller = Process.get(:sipper_command_caller)
    decline? = match?({:decline, _}, body)

    if caller == state.opts[:fallback] and not decline? do
      {:reply, {:error, Error.new(:not_owner, :negotiate)}, state}
    else
      answer_exchange(exchange, body, decline?, state)
    end
  end

  defp dispatch({:reject, _exchange, _reason}, state),
    do: {:reply, {:error, Error.new(:unsupported, :negotiate)}, state}

  defp dispatch({:reoffer, body}, %{phase: :confirmed} = state) do
    with false <-
           map_size(state.deadlines.server_windows) > 0 or busy?(state) or
             glare_wait?(state.deadlines.glare_until),
         {mime, bytes} when is_binary(bytes) and bytes != "" <- CallContentType.offer(body, nil),
         true <- CallContentType.valid?(mime) do
      submit_change(state, {mime, bytes}, %{})
    else
      true -> {:reply, {:error, Error.new(:busy, :negotiate)}, state}
      _ -> {:reply, {:error, Error.new(:invalid_option, :negotiate)}, state}
    end
  end

  defp dispatch({:reoffer, _body}, state) do
    {:reply, {:error, Error.new(:invalid_target, :negotiate)}, state}
  end

  defp dispatch({:update, leg, opts}, %{phase: :calling} = state) do
    with %{route: {:known, dialog}} = entry <- state.early[leg],
         :ok <- early_admission(state, leg, entry),
         {:ok, body} <- Sipper.Update.offer(opts) do
      send_update(state, body, carry_sequence(state, dialog), %{})
    else
      :error -> {:reply, {:error, Error.new(:invalid_option, :update)}, state}
      :busy -> {:reply, {:error, Error.new(:busy, :update)}, state}
      _ -> {:reply, {:error, Error.new(:update_disallowed, :update)}, state}
    end
  end

  defp dispatch({:update, _leg, _opts}, %{phase: phase} = state)
       when phase != :confirmed do
    {:reply, {:error, Error.new(:update_disallowed, :update)}, state}
  end

  defp dispatch({:update, leg, opts}, state) do
    enabled = Keyword.get(state.opts, :update, false) and state.peer_support.update
    busy = busy?(state) or glare_wait?(state.deadlines.glare_until)

    with :ok <- Sipper.Update.admit(enabled, leg, state.dialog.remote_tag, busy),
         {:ok, body} <- Sipper.Update.offer(opts) do
      send_update(state, body, state.dialog, %{})
    else
      :error -> {:reply, {:error, Error.new(:invalid_option, :update)}, state}
      kind -> {:reply, {:error, Error.new(kind, :update)}, state}
    end
  end

  defp dispatch({:transfer, target, opts}, state) do
    result =
      cond do
        opts != [] ->
          {:error, Error.new(:invalid_option, :refer)}

        state.phase != :confirmed or state.opts[:transfer] != true or
          not state.peer_support.tdialog or
            state.transfer != nil ->
          {:error, Error.new(:refer_denied, :refer)}

        not Sipper.TransferRoute.target?(target) ->
          {:error, Error.new(:invalid_target, :refer)}

        true ->
          Sipper.Account.transfer(
            state.call,
            state.dialog,
            state.opts[:contact],
            state.endpoint,
            target
          )
      end

    {:reply, result, state}
  end

  defp dispatch({:refer, target}, %{phase: :confirmed} = state)
       when is_binary(target) do
    cond do
      not Gruu.legacy_allowed?(
        Gruu.marked?(state.opts[:contact]),
        Gruu.marked?(state.dialog.remote_target)
      ) ->
        {:reply, {:error, Error.new(:refer_denied, :refer)}, state}

      state.transfer != nil ->
        {:reply, {:error, Error.new(:busy, :refer)}, state}

      true ->
        request =
          Dialog.request(state.dialog, "REFER")
          |> Message.add("Refer-To", "<#{target}>")
          |> Message.add("Referred-By", "<#{state.call.account_aor}>")
          |> Message.add("Contact", "<#{state.call.account_aor}>")

        exchange = make_ref()

        case send_in_dialog(state, request, %{kind: :refer, exchange: exchange, target: target}) do
          {:ok, state} ->
            state = %{state | transfer: %{exchange: exchange, target: target, result: nil}}
            {:reply, {:ok, exchange}, state}

          {:error, error} ->
            {:reply, {:error, error}, state}
        end
    end
  end

  defp dispatch({:refer, _target}, state) do
    {:reply, {:error, Error.new(:protocol, :refer)}, state}
  end

  @impl true
  @spec format_status(map()) :: map()
  def format_status(status), do: Sipper.Status.redact(status)

  @impl true
  @spec handle_info(term(), t()) :: {:noreply, t()} | {:stop, :normal, t()}
  def handle_info(
        {:reconsider_primary, {:command, %Call{}, {:answer, _, _}} = command, {caller, _} = from},
        state
      )
      when is_pid(caller) do
    case execute_command(command, from, state) do
      {:reply, result, next} ->
        GenServer.reply(from, result)
        {:noreply, next}

      {:stop, :normal, result, next} ->
        GenServer.reply(from, result)
        {:stop, :normal, next}
    end
  end

  def handle_info({:stop_call, ref, cause}, %{stop_ref: ref} = state) when is_reference(ref) do
    case CallCancellation.termination(state.phase, cause) do
      :keep -> {:noreply, state}
      {:decline, cause} -> {:noreply, abandon_answers(state, cause)}
      {:bye, cause} -> send_bye(state, cause)
      {:cancel, cause} -> {:noreply, begin_cancel(state, cause)}
    end
  end

  def handle_info(
        {:local_refresh, {id, local, remote}, contact},
        %{dialog: %{call_id: id, local_tag: local, remote_tag: remote}} = state
      )
      when is_binary(contact) do
    if is_reference(state.opts[:formation_guard]) and state.opts[:transfer] == true do
      next = %{state | opts: Keyword.put(state.opts, :contact, contact)}

      {:noreply, next}
    else
      {:noreply, state}
    end
  end

  def handle_info({:bye_retried, ref}, state) do
    case state.pending[ref] do
      %{kind: kind} when kind in [:fork_bye, :bye] ->
        {:noreply, put_in(state.pending[ref].auth, :retried)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:dialog_signed, ref, seq, attempts, rejected}, state) do
    case state.pending[ref] do
      %{leg: leg} = pending ->
        pending = Map.merge(pending, %{auth_attempts: attempts, rejected: rejected})
        state = put_in(state.pending[ref], pending)
        state = remember_refresh_auth(state, pending)
        {:noreply, advance_signed(state, leg, seq)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:formation_guard, ref, physical}, %{invite_ref: ref} = state) do
    {:noreply, %{state | opts: Keyword.put(state.opts, :formation_guard, physical)}}
  end

  def handle_info({:sipper_request, ref, request}, state) do
    if ref == state.invite_ref do
      {cseq, _method} = Message.cseq(request)
      # RFC 3261 §13.2.2.3. A Digest retry replaces the failed early dialogs.
      state =
        if cseq == state.invite_cseq do
          state
        else
          state = state |> refuse_incoming(487) |> release_losers()
          state = put_in(state.pending[ref].seen_response?, false)
          %{clear_early_timers(state) | early: %{}}
        end

      # The endpoint knows the selected transport and advertised address.
      # Use the actual INVITE Contact for both sides of target refresh.
      contact =
        Message.get(request, "Contact") |> String.trim_leading("<") |> String.trim_trailing(">")

      opts = Keyword.put(state.opts, :contact, contact)

      {:noreply, %{state | opts: opts, invite: request, invite_cseq: cseq}}
    else
      {:noreply, state}
    end
  end

  def handle_info(
        {:sipper, ref, {:invite_ack, response, {:blocked, kind}}},
        %{invite_ref: ref} = state
      )
      when is_reference(ref) do
    error = Error.new(kind, :ack)
    leg = Message.to_tag(response)
    entry = state.early[leg] || %{exchange: make_ref()}

    entry =
      entry
      |> Map.delete(:description)
      |> Map.put(:blocked_ack, error)
      |> Map.put(:cleanup, {:unconfirmed, error})

    state = %{state | invite_window: :open, early: Map.put(state.early, leg, entry)}

    if SecureRoute.finish_setup?(
         Map.has_key?(state.pending, ref),
         state.phase == :ending and state.cancel_cause != nil
       ) do
      {:noreply,
       finish(retire_cancel_timer(state), state.cancel_cause, {:unconfirmed, error}, ref)}
    else
      {:noreply, state}
    end
  end

  def handle_info({:sipper, ref, {:offer_ack_failed, key}}, %{invite_ref: ref} = state)
      when is_reference(ref) do
    error = get_in(state.early, [elem(key, 2), :blocked_ack]) || Error.new(:ack_failed, :ack)
    {:noreply, report_private_failure(state, error)}
  end

  def handle_info(
        {:sipper, ref, {:prack_written, cseq, leg, n}},
        %{invite_ref: ref, invite_cseq: cseq, early: early} = state
      ) do
    case early[leg] do
      %{sdp_due: ^n} = entry -> {:noreply, put_in(state.early[leg], Map.delete(entry, :sdp_due))}
      _ -> {:noreply, state}
    end
  end

  def handle_info({:sipper, _, {:prack_written, _, _, _}}, state), do: {:noreply, state}

  def handle_info({:sipper, ref, {:received_final, leg, received}}, %{invite_ref: ref} = state) do
    state =
      if state.session_timer != :disabled do
        entry = state.early[leg] || %{exchange: make_ref()}
        state = put_in(state.early[leg], Map.put_new(entry, :final_received, received))
        check_early_deadline(state, leg, received)
      else
        state
      end

    case state.early[leg] do
      %{sdp_due: _} -> {:noreply, put_in(state.early[leg][:premature], true)}
      _ -> {:noreply, state}
    end
  end

  # A fresh managed success has already been ACKed or failed at receipt.
  # Selection removes the busy exchange, but a further dialog still needs
  # cleanup even if Timer M fired while this message was in the mailbox.
  def handle_info(
        {:sipper, ref, {:invite_ack, response, ack}},
        %{invite_ref: ref} = state
      )
      when is_reference(ref) do
    state = %{state | invite_window: :open}
    state = notice_withdrawal(state)

    early = get_in(state.early, [Message.to_tag(response), :prack_answer])

    cond do
      early != nil and match?({:deferred, _}, ack) ->
        {:noreply, early_final(state, ref, response, early)}

      not SecureRoute.candidate?(
        get_in(state.early, [Message.to_tag(response), :blocked_ack]) != nil,
        Map.has_key?(state.pending, ref)
      ) ->
        {:noreply, late_success(state, ref, response, ack)}

      state.cancel_cause != nil ->
        {:noreply, cancelled_response(state, ref, response, ack)}

      true ->
        {:noreply, handle_invite_success(ref, response, ack, state)}
    end
  end

  def handle_info({:sipper, ref, :ack_replay_failed}, %{invite_ref: ref} = state)
      when is_reference(ref) do
    {:noreply, report_private_failure(state, Error.new(:ack_failed, :ack))}
  end

  def handle_info({:sipper, ref, {:duplicate_final, leg}}, %{invite_ref: ref} = state) do
    case state.early[leg] do
      %{private_ack: {:waiting, response}} ->
        {:noreply, recover_final(state, leg, response, :duplicate)}

      _ ->
        {:noreply, state}
    end
  catch
    :exit, _ -> stop_without_endpoint(state)
  end

  # An unusable final was already ACKed and released privately while
  # another reliable answer remained eligible until the end of Timer M.
  def handle_info(
        {:sipper, ref, :invite_expired},
        %{invite_ref: ref, phase: :calling, invite_window: :open} = state
      )
      when is_reference(ref) do
    {:noreply,
     finish(
       close_window(state),
       selection_cause(state),
       no_winner_cleanup(state),
       ref
     )}
  end

  def handle_info({:sipper, ref, :invite_expired}, %{invite_ref: ref} = state)
      when is_reference(ref) do
    {:noreply, arm_retirement(close_window(state))}
  end

  def handle_info({:sipper, ref, {:provisional, response, received}}, %{invite_ref: ref} = state) do
    state =
      if Map.has_key?(state.pending, ref),
        do: put_in(state.pending[ref][:received], received),
        else: state

    handle_info({:sipper, ref, {:response, response}}, notice_withdrawal(state))
  end

  def handle_info({:retry_ready, endpoint, key, token}, %{endpoint: endpoint} = state) do
    send(endpoint, {:retry_ready, key, token, state.phase == :calling})
    {:noreply, state}
  end

  def handle_info({:client_complete, ref}, state) do
    next = update_in(state.deadlines.client_windows, &MapSet.delete(&1, ref))
    {:noreply, arm_retirement(next)}
  end

  def handle_info({:timer_bounds, ref, minimum, interval}, state)
      when is_binary(minimum) and is_binary(interval) do
    case state.pending[ref] do
      %{timer_request: request} ->
        updated =
          request |> Message.put("Min-SE", minimum) |> Message.put("Session-Expires", interval)

        {:noreply, put_in(state.pending[ref].timer_request, updated)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:timer_final, ref, grant, received}, %{phase: :confirmed} = state)
      when grant != :invalid do
    case state.pending[ref] do
      # A crossing peer refresh supersedes the tick, but a re-INVITE
      # already on the wire still owes its answer and ACK.
      %{kind: :reinvite, refresh: _} ->
        if is_nil(state.session) or
             Sipper.SessionTimer.timely?(received, state.session.expires_at) do
          next = put_in(state.pending[ref][:accepted_refresh], true)
          {:noreply, install_session(next, grant, received)}
        else
          {:noreply, refresh_failed(drop_pending(state, ref))}
        end

      %{kind: :reinvite} ->
        {:noreply, install_session(state, grant, received)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:timer_final, _, _, _}, state), do: {:noreply, state}

  def handle_info({:sipper, ref, {:received_final, _, received}}, state) do
    case state.pending[ref] do
      %{timer_request: _} = pending ->
        {:noreply, put_in(state.pending[ref], Map.put_new(pending, :received, received))}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:sipper, ref, event}, state) do
    case Map.fetch(state.pending, ref) do
      :error -> {:noreply, state}
      {:ok, pending} -> handle_transaction(ref, pending, event, state)
    end
  end

  def handle_info({:early_tick, leg, event, generation}, state)
      when event in [:refresh, :session_expiry] do
    entry = state.early[leg]

    current =
      state.phase == :calling and entry[:session][:generation] == generation and
        entry[:lost] != true and entry[:final_received] == nil

    case Sipper.SessionTimer.callback(current, event) do
      :ignore -> {:noreply, state}
      tick -> {:noreply, early_tick(state, leg, tick)}
    end
  end

  def handle_info({event, generation}, state) when event in [:refresh, :session_expiry] do
    current =
      state.phase == :confirmed and state.session != nil and
        state.session.generation == generation

    case Sipper.SessionTimer.callback(current, event) do
      :ignore -> {:noreply, state}
      tick -> {:noreply, session_tick(state, tick)}
    end
  end

  def handle_info({:server_open, key, {n, _}}, state) do
    state = put_in(state.deadlines.server_windows[key], n)
    {:noreply, put_in(state.deadlines.latest_invite, n)}
  end

  def handle_info({:refresh_failed, leg}, state) do
    error = Error.new(:transport, :update)
    {:noreply, emit(state, {:change, leg, Sipper.Exchange.new(), {:failed, error}})}
  end

  def handle_info(
        {:timer_floor, leg, {ref, n}, floor},
        %{invite_ref: ref, invite_cseq: n} = state
      ) do
    entry = state.early[leg] || %{exchange: make_ref()}

    {:noreply,
     put_in(
       state.early[leg],
       Map.put(entry, :session_floor, max(entry[:session_floor] || 0, floor))
     )}
  end

  def handle_info({:timer_floor, _, _, _}, state), do: {:noreply, state}

  def handle_info(
        {:timer_granted, leg, grant, floor, sent, token},
        %{phase: :confirmed, dialog: %{remote_tag: leg}} = state
      ) do
    current = state.early[leg][:session_floor] || 0
    state = put_in(state.early[leg][:session_floor], max(floor, current))
    state = put_in(state.early[leg][:peer_grant], token)

    if Sipper.SessionTimer.wait_for_peer?(state.early[leg][:through_ack], token) do
      {:noreply, state}
    else
      state = update_in(state.early[leg], &Map.delete(&1, :through_ack))
      {:noreply, install_session(state, grant, sent)}
    end
  end

  def handle_info({:timer_granted, leg, grant, _, sent, token}, %{phase: phase} = state)
      when phase in [:calling, :answering] do
    entry = state.early[leg] || %{exchange: make_ref()}
    state = put_in(state.early[leg], Map.put(entry, :peer_grant, token))

    if entry[:final_received] != nil do
      {:noreply, put_in(state.early[leg][:ack_grant], {grant, sent})}
    else
      {:noreply, early_grant(state, leg, grant, sent)}
    end
  end

  def handle_info({:timer_granted, _, _, _, _, _}, state), do: {:noreply, state}

  def handle_info({:refresh_target, request, _}, %{phase: phase} = state)
      when phase in [:calling, :answering] do
    leg = Message.from_tag(request)

    case state.early[leg] do
      %{route: {:known, _}} -> {:noreply, refresh_early(state, leg, request)}
      _ -> {:noreply, state}
    end
  end

  def handle_info({:refresh_target, request, target}, %{phase: :confirmed} = state) do
    if state.dialog.remote_tag == Message.from_tag(request) do
      {:noreply, apply_change(state, %{body: :none}, :missing, target)}
    else
      {:noreply, state}
    end
  end

  def handle_info({:incoming_change, key, request, offer, received}, state) do
    deadline = answer_deadline(state, received, :candidate)
    {:noreply, open_incoming(state, key, request, offer, deadline)}
  end

  def handle_info({:change_final, key, status}, state) do
    case Enum.find(state.deadlines.inbound, fn {_, p} -> p.key == key end) do
      {_, pending} -> {:noreply, close_incoming(state, pending, status)}
      nil -> {:noreply, state}
    end
  end

  # RFC 6141 §5.4. A later re-INVITE demonstrates that the peer is still present.
  def handle_info({:server_complete, key, missing}, state) do
    {n, remaining} = Map.pop(state.deadlines.server_windows, key)
    next = put_in(state.deadlines.server_windows, remaining)

    if missing and n != nil and n == state.deadlines.latest_invite and state.phase == :confirmed,
      do: send_bye(next, {:failed, Error.new(:ack_failed, :ack)}),
      else: {:noreply, arm_retirement(next)}
  end

  def handle_info({:notify, request, terminal}, state) do
    {:noreply, handle_refer_notify(state, request, terminal)}
  end

  def handle_info({:remote_bye, request}, %{phase: :confirmed, dialog: dialog} = state) do
    if Message.from_tag(request) == dialog.remote_tag and
         Message.to_tag(request) == dialog.local_tag and
         Message.call_id(request) == dialog.call_id do
      {:noreply, finish(state, :remote, :remote_bye)}
    else
      {:noreply, state}
    end
  end

  def handle_info({:call_deadline, kind}, %{phase: :calling} = state)
      when kind in [:setup, :ring] do
    cause = if kind == :ring, do: :ring_timeout, else: :setup_timeout

    {:noreply, begin_cancel(state, expiry_cause(state, cause))}
  end

  def handle_info({:timeout, timer, :cancel_bound}, %{cancel_timer: timer} = state)
      when is_reference(timer) do
    case Endpoint.expire_cancel(state.endpoint, state.invite_ref) do
      :expired ->
        error = Error.new(:protocol, :cancel, summary: "INVITE final missing after CANCEL")
        {:noreply, finish(state, state.cancel_cause, {:unconfirmed, error}, state.invite_ref)}

      :final ->
        {:noreply, state}
    end
  end

  def handle_info({:timeout, timer, {:private_final, response, leg, deadline}}, state) do
    if match?({^timer, _}, get_in(state.early, [leg, :private_ack])) do
      {:noreply, recover_final(state, leg, response, deadline)}
    else
      {:noreply, state}
    end
  catch
    :exit, _ -> stop_without_endpoint(state)
  end

  def handle_info(:owner_down, state), do: process_loss(:owner, state)

  def handle_info({:primary_cutoff, exchange}, state) do
    state = check_answerers(state)

    case state.answers[exchange] do
      %{mode: :candidate, fallback: _, retrying: true} -> {:noreply, state}
      %{mode: :candidate, fallback: _} = answer -> {:noreply, timeout_answer(state, answer)}
      _ -> {:noreply, state}
    end
  catch
    :exit, _ -> stop_without_endpoint(state)
  end

  def handle_info({:answer_timeout, exchange}, state) do
    state = check_answerers(state)

    case Map.fetch(state.answers, exchange) do
      {:ok, answer} ->
        state = %{state | answers: Map.delete(state.answers, exchange)}
        {:noreply, timeout_answer(state, answer)}

      :error ->
        {:noreply, state}
    end
  catch
    :exit, _ -> stop_without_endpoint(state)
  end

  def handle_info({:call_deadline, kind}, %{phase: :answering} = state)
      when kind in [:setup, :ring] do
    cause = if kind == :ring, do: :ring_timeout, else: :setup_timeout
    {:noreply, end_answer(state, expiry_cause(state, cause))}
  end

  def handle_info(:retire, %{phase: :ended} = state), do: {:stop, :normal, state}
  def handle_info(:retire, state), do: {:noreply, state}

  def handle_info(:account_close, %{phase: phase} = state) when phase in [:ending, :ended],
    do: {:noreply, state}

  def handle_info(:account_close, state), do: {:noreply, close_flow(state)}

  def handle_info(
        {:DOWN, ref, :process, pid, _reason},
        %{monitors: %{account: ref}, account: pid} = state
      )
      when is_reference(ref),
      do: process_loss(:account, state)

  def handle_info(
        {:DOWN, ref, :process, pid, _reason},
        %{endpoint: pid, monitors: %{endpoint: ref}} = state
      )
      when is_reference(ref) do
    stop_without_endpoint(state)
  end

  def handle_info({:DOWN, ref, :process, _pid, _reason}, %{monitors: %{responder: ref}} = state)
      when is_reference(ref),
      do: process_loss(:responder, state)

  def handle_info(_message, state), do: {:noreply, state}

  @spec send_invite(t()) ::
          attempt()
  defp send_invite(%{offer: :delayed} = state) do
    send_invite_request(state, nil, "application/sdp", defer_ack: true)
  end

  defp send_invite(state) do
    {content_type, body} = state.offer
    send_invite_request(state, body, content_type, [])
  end

  @spec invite_write_deadline(t()) :: integer() | nil
  defp invite_write_deadline(%{deadlines: %{limit: {deadline, _}}}), do: deadline

  defp invite_write_deadline(_), do: nil

  @spec send_invite_request(t(), binary() | nil, binary(), keyword()) ::
          attempt()
  defp send_invite_request(state, body, content_type, extra) do
    candidate = List.first(state.discovery.candidates)
    destination = candidate_destination(candidate)
    route = candidate[:registered_route]

    enabled = state.opts[:outbound_enabled] == true
    transfer = state.opts[:transfer] == true
    support = if transfer, do: [{"Supported", "gruu"}, {"Supported", "tdialog"}], else: []
    deadline = invite_write_deadline(state)

    request_opts =
      [
        destination: destination,
        from_uri: state.opts[:from_uri] || state.uri,
        to_uri: state.uri,
        user: state.opts[:user],
        credential_holder: state.opts[:credential_holder],
        auth_profile: state.opts[:auth_profile],
        credentials: state.opts[:credentials],
        body: body,
        content_type: content_type,
        tls_reference: state.tls_reference,
        notify_request: true,
        stop_ref: state.stop_ref,
        commit_before: deadline,
        secure_contact:
          Sipper.RegistrationRoute.secure_contact?(route, state.opts[:secure_contact] == true),
        tls_route: state.opts[:tls_route],
        referral_target: is_integer(state.opts[:refer_deadline]),
        submission: state.opts[:submission],
        managed_invite: true,
        registered_route: route,
        outbound_enabled: enabled,
        transfer_contact: transfer and not is_nil(route),
        session_timer: state.session_timer,
        answer_timeout: Keyword.get(state.opts, :answer_timeout, @answer_timeout),
        route_service: state.opts[:route_service],
        retry_window: state.opts[:retry_window],
        ring_timeout: state.deadlines.ring_timeout,
        reliable_policy: state.reliable,
        managed_dialog: true,
        headers:
          Sipper.RegistrationRoute.initial_headers(route, enabled, state.uri) ++
            support ++
            reliable_headers(state) ++
            Sipper.SessionTimer.initial(state.session_timer, state.discovery.min_retry)
      ] ++ extra ++ invite_identity(state)

    {state, result} = submit_invite(state, request_opts)

    routes = retry_routes(result, state.discovery.candidates)

    case routes do
      :reselect ->
        select_route(state, state.discovery.candidates, deadline)

      [] ->
        invite_result(state, result, deadline)

      routes ->
        case select_route(state, routes, deadline) do
          {:error, %Error{kind: :no_route}, state} -> invite_result(state, result, deadline)
          next -> next
        end
    end
  end

  @spec retry_routes(submission(), [map()]) :: [map()] | :reselect
  # An unsent request has no transaction identity to retire. Recheck the
  # same candidate against the current registration within the setup budget.
  defp retry_routes({:error, :flow_lost}, _), do: :reselect
  defp retry_routes({:error, {:dial, :flow_lost}}, _), do: :reselect
  defp retry_routes(_, []), do: []

  defp retry_routes({:error, :limit}, [_ | rest]),
    do: Enum.filter(rest, &Endpoint.reliable_transport?(&1.transport))

  defp retry_routes(result, [_ | rest]),
    do: if(advance_dial?(result, rest != []), do: rest, else: [])

  # RFC 3263 §4.3. Rebuild the request without the former peer's
  # authorization fields. The endpoint allocates a fresh Via branch.
  @spec invite_identity(t()) :: keyword()
  defp invite_identity(%{invite: nil}), do: []

  defp invite_identity(state) do
    [
      call_id: Message.call_id(state.invite),
      from_tag: Message.from_tag(state.invite),
      cseq: state.invite_cseq,
      auth_progress: state.discovery.auth_progress
    ]
  end

  # RFC 3263 §4.3. Only a definite failure before the write gate
  # qualifies here. TLS policy and handshake failures are terminal.
  @doc false
  @spec advance_dial?(submission(), boolean()) :: boolean()
  def advance_dial?({:error, {:dial, :closed}}, true), do: true
  def advance_dial?({:error, :stream_lost_before_write}, true), do: true
  def advance_dial?(_, _), do: false

  @typep submission ::
           {:ok, reference()}
           | {:error, term()}
           | {:stopped | :uncertain, CallCancellation.cause()}
           | {:sent, reference(), CallCancellation.cause()}

  @spec invite_result(
          t(),
          submission(),
          integer() | nil
        ) ::
          attempt()
  defp invite_result(state, {:error, :attempt_cancelled}, _) do
    cause = if Process.alive?(state.owner), do: :local, else: :owner_down
    {:stopped, cause, state}
  end

  defp invite_result(state, {:error, :withdrawn}, _),
    do: {:error, Error.new(:withdrawn, :admit, correlation: state.call.ref), state}

  defp invite_result(state, {:uncertain, cause}, _deadline), do: {:uncertain, cause, state}

  defp invite_result(state, {:sent, ref, cause}, deadline) do
    {:ok, active} = invite_result(state, {:ok, ref}, deadline)
    {:ok, begin_cancel(active, cause)}
  end

  defp invite_result(state, result, deadline) do
    now = System.monotonic_time(:millisecond)

    case result do
      {:error, _} when is_integer(deadline) and now >= deadline ->
        {:stopped, elem(state.deadlines.limit, 1), state}

      {:stopped, cause} ->
        {:stopped, cause, state}

      {:ok, ref} ->
        pending = %{
          kind: :invite,
          seen_response?: false,
          exchange: make_ref(),
          candidates: state.discovery.candidates
        }

        {:ok,
         %{
           state
           | invite_ref: ref,
             pending: Map.put(state.pending, ref, pending)
         }}

      {:error, {kind, _}} when kind in [:tls_handshake, :tls_identity] ->
        {:error, Error.new(kind, :route), state}

      {:error, reason} when reason in [:limit, :message_limit] ->
        {:error, Error.new(:limit, :invite), state}

      {:error, _reason} ->
        {:error, Error.new(:transport, :invite, summary: "INVITE rejected"), state}
    end
  end

  @spec submit_invite(t(), keyword()) :: {t(), submission()}
  defp submit_invite(state, opts) do
    transport =
      case state.discovery.candidates do
        [%{transport: transport} | _] -> transport
        _ -> if state.tls_reference, do: :tls, else: :udp
      end

    if Endpoint.reliable_transport?(transport) do
      prepare_stream(state, opts)
    else
      ready = Keyword.put(opts, :accept_ref, state.stop_ref)
      gate = Endpoint.queue_invite(state.endpoint, state.uri, ready)
      await_setup(state, :submit, gate, nil)
    end
  end

  @spec prepare_stream(t(), keyword()) :: {t(), submission()}
  defp prepare_stream(state, opts) do
    ref = Endpoint.prepare_invite(state.endpoint, state.uri, opts)

    case await_setup(state, :dial, ref, nil) do
      {state, :ready} ->
        ready = Keyword.merge(opts, stream_ready: true, accept_ref: state.stop_ref)
        submit_stream(state, ready)

      result ->
        Endpoint.abort_async(state.endpoint, ref)
        result
    end
  end

  # A fallback can already be blocked in its own endpoint when the
  # administrator or owner stops the call. Watch the attempt independently.
  @spec submit_stream(t(), keyword()) :: {t(), submission()}
  defp submit_stream(state, opts) do
    guard =
      if map_size(state.answers) > 0 do
        flow = self()
        endpoint = state.endpoint
        stop = state.stop_ref
        cutoff = invite_write_deadline(state)
        spawn(fn -> monitor_submission(flow, endpoint, stop, cutoff) end)
      end

    ready = Keyword.put(opts, :write_guard, guard)
    gate = Endpoint.queue_invite(state.endpoint, state.uri, ready)
    result = await_setup(state, :submit, gate, nil)
    if guard, do: send(guard, :done)
    result
  end

  @spec monitor_submission(pid(), pid(), reference(), integer() | nil) :: :ok
  defp monitor_submission(flow, endpoint, stop, cutoff) do
    monitor = Process.monitor(flow)

    receive do
      {:writing_invite, gate, socket, tcp} ->
        wait_for_stop({endpoint, gate, socket, tcp}, stop, cutoff)

      {:DOWN, ^monitor, :process, _, _} ->
        :ok

      :done ->
        :ok
    end
  end

  @typep claimed_write ::
           {pid(), reference(), :ssl.sslsocket() | :gen_tcp.socket(), :gen_tcp.socket()}
  @spec wait_for_stop(claimed_write(), reference(), integer() | nil) :: :ok
  defp wait_for_stop(write, stop, cutoff) do
    receive do
      :done -> :ok
      {:DOWN, _, :process, _, _} -> retire_claim(write)
    after
      10 ->
        if Call.may_send?(stop, :accept) and
             Endpoint.commit_allowed?(System.monotonic_time(:millisecond), cutoff) do
          wait_for_stop(write, stop, cutoff)
        else
          Process.sleep(500)
          retire_claim(write)
        end
    end
  end

  @spec retire_claim(claimed_write()) :: :ok
  defp retire_claim({endpoint, gate, socket, tcp}) do
    if :atomics.compare_exchange(gate, 1, 1, 4) == :ok,
      do: Endpoint.retire_stream(endpoint, socket, tcp)

    :ok
  end

  @spec withdraw(t(), reference(), CallCancellation.cause()) :: {t(), submission()}
  defp withdraw(state, gate, cause) do
    if Endpoint.withdraw_invite(gate) do
      {state, {:stopped, cause}}
    else
      state = emit_ending(state, cause)
      deadline = System.monotonic_time(:millisecond) + 500
      guard_write(state.endpoint, gate, deadline)
      await_write(state, gate, cause, deadline)
    end
  end

  # The writer publishes the socket before claiming the gate. A private
  # PRACK may block on a different endpoint, so fence the claimed stream
  # independently of this process and only for this write generation.
  @spec guard_write(pid(), reference(), integer()) :: :ok
  defp guard_write(endpoint, gate, deadline) do
    receive do
      {:writing_invite, ^gate, socket, tcp} ->
        spawn(fn ->
          receive do
          after
            max(0, deadline - System.monotonic_time(:millisecond)) ->
              retire_claim({endpoint, gate, socket, tcp})
          end
        end)

        :ok
    after
      0 -> :ok
    end
  end

  @spec await_write(t(), reference(), CallCancellation.cause(), integer()) :: {t(), submission()}
  defp await_write(state, gate, cause, deadline) do
    endpoint = state.monitors.endpoint
    remaining = max(0, deadline - System.monotonic_time(:millisecond))

    receive do
      {:invite_submission, ^gate, {:ok, ref}} ->
        {state, {:sent, ref, cause}}

      {:invite_submission, ^gate, {:error, _}} ->
        {state, {:uncertain, cause}}

      {:"$gen_call", from, {:command, _, {:answer, key, _}} = command}
      when remaining > 0 and is_map_key(state.answers, key) ->
        case private_command(state, command, from) do
          {:continue, next} ->
            await_write(next, gate, cause, deadline)

          {:stop, stopped} ->
            fence_write(stopped, gate)
            {stopped, {:uncertain, cause}}
        end

      {:answer_timeout, key} when remaining > 0 and is_map_key(state.answers, key) ->
        await_write(private_timeout(state, key), gate, cause, deadline)

      {:DOWN, ^endpoint, :process, _, _} ->
        fence_write(state, gate)
        {state, {:uncertain, cause}}
    after
      remaining ->
        fence_write(state, gate)
        {state, {:uncertain, cause}}
    end
  end

  @spec fence_write(t(), reference()) :: :ok
  defp fence_write(state, gate) do
    receive do
      {:writing_invite, ^gate, socket, tcp} ->
        Endpoint.retire_stream(state.endpoint, socket, tcp)
    after
      0 -> :ok
    end
  end

  @spec candidate_destination(map() | nil) :: {:inet.ip_address(), :inet.port_number()} | nil
  defp candidate_destination(nil), do: nil
  defp candidate_destination(candidate), do: {candidate.address, candidate.port}

  @spec reliable_headers(t()) :: [{binary(), binary()}]
  defp reliable_headers(state) do
    allow =
      if state.opts[:update],
        do: "INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE",
        else: "INVITE, ACK, CANCEL, BYE, OPTIONS"

    case state.reliable do
      :disabled -> [{"Allow", allow}]
      :supported -> [{"Supported", "100rel"}, {"Allow", allow <> ", PRACK"}]
      :required -> [{"Require", "100rel"}, {"Supported", "100rel"}, {"Allow", allow <> ", PRACK"}]
    end
  end

  @spec glare_wait?(integer() | nil) :: boolean()
  defp glare_wait?(nil), do: false

  defp glare_wait?(deadline),
    do: OfferAnswer.glare_wait?(System.monotonic_time(:millisecond), deadline)

  @spec submit_change(t(), OfferAnswer.description(), map()) :: {:reply, result(), t()}
  defp submit_change(state, body, operation) do
    case SecureRoute.resolve(
           state.dialog,
           state.opts[:tls_route],
           false,
           operation[:write_deadline]
         ) do
      {:ok, dialog, route} -> submit_routed_change(state, dialog, body, route, operation)
      {:error, kind} -> {:reply, {:error, Error.new(kind, :negotiate)}, state}
    end
  end

  @spec submit_routed_change(t(), Dialog.t(), OfferAnswer.description(), keyword(), map()) ::
          {:reply, result(), t()}
  defp submit_routed_change(state, dialog, {mime, bytes} = body, route, operation) do
    exchange = Map.get_lazy(operation, :exchange, &Sipper.Exchange.new/0)

    request =
      Dialog.request(dialog, "INVITE", body: bytes, content_type: mime)
      |> Message.add("Contact", "<#{state.opts[:contact]}>")

    pending = %{
      kind: :reinvite,
      leg: dialog.remote_tag,
      exchange: exchange,
      body: body,
      stage: :none,
      seen: MapSet.new(),
      reinvite: dialog,
      tls_route: state.opts[:tls_route],
      tls_reference: route[:tls_reference],
      destination: route[:destination],
      dialog_target: unless(route[:destination], do: Dialog.routing(dialog).destination),
      prack_hop: cleanup_options(state)[:authorized_hop]
    }

    case send_in_dialog(state, request, Map.merge(pending, operation)) do
      {:ok, next} -> {:reply, {:ok, exchange}, %{next | dialog: Dialog.advance(next.dialog)}}
      {:error, error} -> {:reply, {:error, error}, state}
    end
  end

  @spec timer_request(t(), Message.t(), map()) :: {Message.t(), map()}
  defp timer_request(%{session_timer: :disabled}, request, pending), do: {request, pending}

  defp timer_request(%{phase: :confirmed} = state, request, %{kind: kind} = pending)
       when kind in [:update, :reinvite] do
    pending = Map.put_new(pending, :write_deadline, state.session && state.session.expires_at)
    {request, Map.put(pending, :timer_request, request)}
  end

  defp timer_request(%{phase: :calling} = state, request, %{kind: :update} = pending) do
    bounds = [
      pending[:write_deadline],
      invite_write_deadline(state),
      state.early[pending.leg][:session][:expires_at]
    ]

    deadline = bounds |> Enum.reject(&is_nil/1) |> Enum.min(fn -> nil end)
    pending = Map.put(pending, :write_deadline, deadline)
    {request, Map.put(pending, :timer_request, request)}
  end

  defp timer_request(_, request, pending), do: {request, pending}

  @spec send_in_dialog(t(), Message.t(), map()) :: {:ok, t()} | {:error, Error.t()}
  defp send_in_dialog(state, request, pending) do
    {request, pending} = timer_request(state, request, pending)
    endpoint = pending[:endpoint] || state.endpoint

    case Endpoint.request_message(endpoint, request, dialog_options(state, pending)) do
      {:ok, ref} ->
        state =
          if pending.kind == :reinvite,
            do: update_in(state.deadlines.client_windows, &MapSet.put(&1, ref)),
            else: state

        {:ok, %{state | pending: Map.put(state.pending, ref, pending)}}

      {:error, :refer_denied} ->
        {:error, Error.new(:refer_denied, :refer)}

      {:error, :busy} ->
        {:error, Error.new(:busy, stage(pending.kind))}

      {:error, :expired_exchange} ->
        {:error, Error.new(:expired_exchange, :negotiate)}

      {:error, reason} when reason in [:limit, :message_limit] ->
        {:error, Error.new(:limit, stage(pending.kind))}

      {:error, reason} ->
        {:error, Error.new(SecureRoute.failure(reason, :transport), stage(pending.kind))}
    end
  end

  @spec remember_refresh_auth(t(), map()) :: t()
  defp remember_refresh_auth(
         %{session: %{generation: token}} = state,
         %{refresh: token} = pending
       ) do
    update_in(
      state.session,
      &%{&1 | auth_attempts: pending.auth_attempts, rejected: pending.rejected}
    )
  end

  defp remember_refresh_auth(state, _), do: state

  @spec advance_signed(t(), binary(), pos_integer()) :: t()
  defp advance_signed(%{dialog: %{remote_tag: leg}} = state, leg, seq),
    do: update_in(state.dialog.local_cseq, &max(&1, seq))

  defp advance_signed(state, leg, seq) do
    if state.early[leg],
      do: update_in(state.early[leg][:local_cseq], &max(&1 || 0, seq)),
      else: state
  end

  @spec change_auth(t(), map()) :: keyword()
  defp change_auth(state, %{kind: kind} = pending) when kind in [:update, :reinvite] do
    [
      credentials: state.opts[:credentials],
      credential_holder: state.opts[:credential_holder],
      auth_profile: state.opts[:auth_profile],
      auth_progress: {pending[:auth_attempts] || 0, %{}},
      auth_rejected: pending[:rejected] || MapSet.new(),
      stop_ref: state.stop_ref
    ]
  end

  defp change_auth(_, _), do: []

  @spec refresh_guard(t(), map()) :: nil | {:peer, reference() | nil}
  defp refresh_guard(state, pending) do
    if pending[:refresh] || pending[:early_refresh],
      do: {:peer, state.early[pending.leg][:peer_grant]}
  end

  @spec dialog_options(t(), map()) :: keyword()
  defp dialog_options(state, pending) do
    [
      session_timer: state.session_timer,
      reinvite: pending[:reinvite],
      update_leg: if(pending.kind == :update, do: pending.leg),
      update_dialog: pending[:update_dialog],
      refresh_guard: refresh_guard(state, pending),
      timer_receipt: Map.has_key?(pending, :timer_request),
      prack_dialog: pending[:prack_dialog],
      managed_dialog: pending.kind == :reinvite,
      tls_route: pending[:tls_route],
      route_service: state.opts[:route_service],
      dialog_target: pending[:dialog_target],
      prack_hop: pending[:prack_hop],
      destination: pending[:destination],
      commit_before: pending[:write_deadline] || pending[:cutoff],
      accept_ref:
        if(pending[:cutoff] || pending.kind in [:update, :reinvite], do: state.stop_ref),
      invite_generation: pending[:generation],
      early_generation: pending[:early_generation],
      private_finals: if(pending[:early_generation], do: private_finals(state)),
      accepting_invite:
        pending[:cutoff] && {pending.generation, pending.leg, private_finals(state)},
      tls_reference: pending[:tls_reference] || state.tls_reference,
      notify_request: true
    ] ++ change_auth(state, pending)
  end

  @spec private_finals(t()) :: MapSet.t(binary())
  defp private_finals(state) do
    for {tag, entry} <- state.early,
        entry[:private_ack] != nil or entry[:cleanup] != nil,
        into: MapSet.new(),
        do: tag
  end

  @spec stage(atom()) :: Error.stage()
  defp stage(:reinvite), do: :negotiate
  defp stage(:update), do: :update
  defp stage(:refer), do: :refer
  defp stage(:prack), do: :prack
  defp stage(:bye), do: :bye
  defp stage(_other), do: :invite

  @spec early_admission(t(), binary(), early_leg()) :: Sipper.Update.admission()
  defp early_admission(state, leg, entry) do
    enabled = state.opts[:update] == true and entry[:allow_update] == true
    available = entry[:stage] == :complete or match?({:answered, _}, entry[:prack_answer])

    eligible =
      enabled and available and is_nil(entry[:lost]) and is_nil(entry[:cleanup]) and
        is_nil(entry[:premature])

    Sipper.Update.early(
      eligible,
      early_locked?(state, leg, entry) or glare_wait?(entry[:glare_until])
    )
  end

  @spec early_locked?(t(), binary(), early_leg()) :: boolean()
  defp early_locked?(state, leg, entry) do
    outstanding =
      outstanding_change?(state, leg)

    outstanding or inbound_pending?(state, leg) or entry[:gap] != nil
  end

  @spec send_update(t(), Sipper.Update.offer(), Dialog.t(), map()) :: {:reply, result(), t()}
  defp send_update(state, body, original, operation) do
    exchange = Map.get_lazy(operation, :exchange, &Sipper.Exchange.new/0)

    case SecureRoute.resolve(original, state.opts[:tls_route], false, operation[:write_deadline]) do
      {:ok, dialog, route} ->
        opts = if body == :none, do: [], else: decline_options(body)

        request =
          Dialog.request(dialog, "UPDATE", opts)
          |> Message.add("Contact", "<#{state.opts[:contact]}>")

        pending = %{
          kind: :update,
          early_generation:
            if(state.phase == :calling, do: {state.invite_ref, state.invite_cseq}),
          update_dialog: dialog,
          exchange: exchange,
          body: body,
          leg: dialog.remote_tag,
          tls_route: state.opts[:tls_route],
          tls_reference: route[:tls_reference],
          destination: route[:destination],
          dialog_target: unless(route[:destination], do: Dialog.routing(dialog).destination),
          prack_hop: cleanup_options(state)[:authorized_hop]
        }

        case send_in_dialog(state, request, Map.merge(pending, operation)) do
          {:ok, next} when state.phase == :calling ->
            advanced =
              put_in(
                next.early[dialog.remote_tag][:local_cseq],
                Dialog.advance(dialog).local_cseq
              )

            {:reply, {:ok, exchange}, advanced}

          {:ok, next} ->
            {:reply, {:ok, exchange}, %{next | dialog: Dialog.advance(next.dialog)}}

          {:error, error} ->
            {:reply, {:error, error}, state}
        end

      {:error, kind} ->
        {:reply, {:error, Error.new(kind, :update)}, state}
    end
  end

  @spec inbound_pending?(t(), binary()) :: boolean()
  defp inbound_pending?(state, leg),
    do: Enum.any?(state.deadlines.inbound, fn {_, p} -> Message.from_tag(p.request) == leg end)

  @spec busy?(t()) :: boolean()
  defp busy?(state) do
    leg = state.dialog.remote_tag

    inbound_pending?(state, leg) or outstanding_change?(state, leg) or
      Enum.any?(state.pending, fn {_, op} -> op.kind in [:invite, :reinvite] end)
  end

  @spec outstanding_change?(t(), binary()) :: boolean()
  defp outstanding_change?(state, leg) do
    current = {state.invite_ref, state.invite_cseq}

    Enum.any?(state.pending, fn
      {_, %{kind: kind} = op} when kind in [:prack, :update] ->
        generation = op[:generation] || op[:early_generation] || current
        Sipper.Update.occupied?(generation == current, op.leg == leg)

      _ ->
        false
    end)
  end

  # Unconsumed challenges have no matching authority. The holder reports
  # repeated rejection and exhausted budgets separately.
  @spec challenge_failure(t(), 401 | 407) :: Error.t()
  defp challenge_failure(state, status) do
    had = is_pid(state.opts[:credential_holder])

    kind =
      Sipper.Account.auth_outcome(
        status,
        state.opts[:auth] || :account,
        state.opts[:proxy_configured],
        had,
        had
      )

    Error.new(kind, :authenticate, status: status)
  end

  @spec challenge_cause(t(), Error.t()) :: bye_cause()
  defp challenge_cause(state, error) do
    now = System.monotonic_time(:millisecond)

    case state.deadlines.limit do
      {deadline, cause} when now >= deadline -> cause
      _ -> state.cancel_cause || {:failed, error}
    end
  end

  @doc false
  @spec retry_cleanup(:challenge_ack | :retry_write, Error.t()) :: cleanup()
  def retry_cleanup(:retry_write, _), do: :final_acked
  def retry_cleanup(:challenge_ack, error), do: {:unconfirmed, error}

  @doc false
  @spec attempt_cleanup(cleanup() | nil, cleanup()) :: cleanup()
  def attempt_cleanup({:unconfirmed, _} = first, _), do: first
  def attempt_cleanup(_, last), do: last

  @doc false
  @spec advance_transport?(term(), phase()) :: boolean()
  def advance_transport?(:send_failed, _), do: false
  def advance_transport?(:retry_write, _), do: false
  def advance_transport?(:challenge_ack, _), do: false
  def advance_transport?(_, :calling), do: true
  def advance_transport?(_, _), do: false

  @spec retry_invite(t(), reference(), Error.t(), cleanup()) :: t()
  defp retry_invite(state, ref, error, cleanup) do
    old = state |> refuse_incoming(487) |> release_losers() |> drop_pending(ref)
    old = %{old | invite_ref: nil}
    prior = attempt_cleanup(old.discovery.previous_cleanup, cleanup)

    old = if match?({:unconfirmed, _}, cleanup), do: report_private_failure(old, error), else: old

    case old.discovery.candidates do
      [_, _ | _] ->
        send(old.account, {:call_retried, old.call.ref, self()})
        old = put_in(old.discovery.previous_cleanup, prior)
        next = %{clear_early_timers(old) | early: %{}}
        continue_invite(next, error, prior)

      _ ->
        finish(old, challenge_cause(old, error), prior)
    end
  end

  @spec continue_invite(t(), Error.t(), cleanup()) :: t()
  defp continue_invite(state, last, cleanup) do
    case select_route(state, tl(state.discovery.candidates), invite_write_deadline(state)) do
      {:ok, next} ->
        next

      {:error, %Error{kind: :no_route}, state} ->
        finish(state, challenge_cause(state, last), cleanup)

      {:error, error, state} ->
        finish(state, challenge_cause(state, error), cleanup)

      {:stopped, cause, state} ->
        finish(state, cause, cleanup)

      {:uncertain, cause, state} ->
        finish(state, cause, {:unconfirmed, Error.new(:transport, :invite)})
    end
  end

  # RFC 4028 §§7.3–7.4 and verified erratum 1681. This is a new
  # initial INVITE. Keep the attempt budget and Call-ID but discard tags.
  @spec retry_interval(t(), reference(), Message.t()) :: t()
  defp retry_interval(state, ref, response) do
    case Sipper.SessionTimer.retry(state.invite, response, state.discovery.timer_retries) do
      :error ->
        error = Error.new(:interval_refused, :invite, status: 422)
        finish(release_losers(state), challenge_cause(state, error), :final_acked, ref)

      {:ok, minimum} ->
        old = state |> refuse_incoming(487) |> release_losers() |> drop_pending(ref)
        send(old.account, {:call_retried, old.call.ref, self()})
        request = Message.put_first(old.invite, "From", "<#{old.opts[:from_uri] || old.uri}>")

        next = %{
          clear_early_timers(old)
          | early: %{},
            invite: request,
            invite_ref: nil,
            invite_cseq: old.invite_cseq + 1,
            discovery: %{
              old.discovery
              | candidates:
                  List.update_at(old.discovery.candidates, 0, fn candidate ->
                    Map.update(
                      candidate,
                      :registered_route,
                      nil,
                      &Sipper.RegistrationRoute.retry/1
                    )
                  end),
                min_retry: minimum,
                timer_retries: old.discovery.timer_retries + 1
            }
        }

        case send_invite(next) do
          {:ok, active} ->
            active

          {:error, error, failed} ->
            finish(failed, challenge_cause(failed, error), :final_acked)

          {:stopped, cause, failed} ->
            finish(failed, cause, :final_acked)

          {:uncertain, cause, failed} ->
            finish(failed, cause, {:unconfirmed, Error.new(:transport, :invite)})
        end
    end
  end

  @spec handle_transaction(reference(), map(), term(), t()) :: {:noreply, t()}
  defp handle_transaction(
         ref,
         %{early_refresh: _, leg: leg, early_generation: gen} = pending,
         result,
         %{phase: :confirmed, dialog: %{remote_tag: leg}} = state
       )
       when gen == {state.invite_ref, state.invite_cseq} do
    active =
      case result do
        {:response, response} -> Sipper.SessionTimer.selected_result?(response.status)
        _ -> true
      end

    {:noreply, refresh_event(state, ref, pending, result, active)}
  end

  defp handle_transaction(ref, %{early_refresh: token, leg: leg} = pending, result, state) do
    if state.phase == :calling and state.early[leg][:session][:generation] == token do
      {:noreply, early_result(state, ref, pending, result)}
    else
      {:noreply, drop_pending(state, ref)}
    end
  end

  defp handle_transaction(ref, %{refresh: generation} = pending, event, state) do
    # A superseded grant cannot authorize a retry. The in-flight INVITE
    # still owns its provisional answers, final response and failure cleanup.
    current = state.session != nil and state.session.generation == generation
    outstanding = pending.kind == :reinvite and not match?({:response, %{status: 422}}, event)
    active = state.phase == :confirmed and (current or outstanding)
    {:noreply, refresh_event(state, ref, pending, event, active)}
  end

  defp handle_transaction(ref, %{kind: kind} = pending, {:response, %{status: status}}, state)
       when kind in [:invite, :bye, :fork_bye, :reinvite, :update] and status in [401, 407] do
    handle_transaction(ref, pending, {:auth_error, challenge_failure(state, status)}, state)
  end

  defp handle_transaction(ref, pending, {kind, status}, state)
       when kind in [:auth_rejected, :auth_exhausted] do
    error = Error.new(kind, :authenticate, status: status)
    handle_transaction(ref, pending, {:auth_error, error}, state)
  end

  defp handle_transaction(ref, %{kind: kind} = pending, {:auth_error, error}, state)
       when kind in [:update, :reinvite],
       do: {:noreply, commit_failure(state, pending, error, ref)}

  defp handle_transaction(ref, %{kind: kind} = pending, reason, state)
       when kind in [:update, :reinvite] and reason in [:auth_unavailable, :limit],
       do: {:noreply, commit_failure(state, pending, Error.new(reason, :authenticate), ref)}

  defp handle_transaction(ref, %{kind: :invite} = pending, :auth_unavailable, state) do
    error = Error.new(:auth_unavailable, :authenticate)
    handle_transaction(ref, pending, {:auth_error, error}, state)
  end

  defp handle_transaction(ref, %{kind: :invite}, {:auth_error, error}, state) do
    cause = challenge_cause(state, error)
    {:noreply, finish(release_losers(state), cause, :final_acked, ref)}
  end

  defp handle_transaction(ref, %{kind: :bye}, {:auth_error, error}, state) do
    {:noreply, finish(state, state.cancel_cause || :local, {:failed, error}, ref)}
  end

  defp handle_transaction(ref, %{kind: :bye}, :auth_unavailable, state) do
    {:noreply,
     finish(
       state,
       state.cancel_cause || :local,
       {:failed, Error.new(:auth_unavailable, :bye)},
       ref
     )}
  end

  defp handle_transaction(_ref, %{kind: :fork_bye}, {:response, %{status: status}}, state)
       when status < 200,
       do: {:noreply, state}

  defp handle_transaction(ref, %{kind: :fork_bye, leg: leg, auth: auth}, result, state) do
    state = note_disposition(state, leg, result, auth)

    state =
      case private_bye_error(result) do
        nil -> recovered_leg(state, leg)
        error -> report_private_failure(state, error)
      end

    {:noreply, state |> drop_pending(ref) |> arm_retirement()}
  end

  defp handle_transaction(
         ref,
         %{kind: :invite},
         {:response, response},
         %{cancel_cause: cause} = state
       )
       when not is_nil(cause) do
    {:noreply, cancelled_response(state, ref, response, :not_applicable)}
  end

  defp handle_transaction(
         ref,
         %{kind: :invite},
         {:timeout, reason},
         %{cancel_cause: cause} = state
       )
       when not is_nil(cause) do
    error = Error.new(timer_kind(reason), :invite)
    {:noreply, finish(state, cause, {:unconfirmed, error}, ref)}
  end

  defp handle_transaction(ref, %{kind: :invite}, {:transport_error, reason}, state)
       when reason in [:challenge_ack, :retry_write] do
    cleanup = retry_cleanup(reason, Error.new(:ack_failed, :ack))
    cause = state.cancel_cause || {:failed, Error.new(:transport, :invite)}
    {:noreply, finish(release_losers(state), cause, cleanup, ref)}
  end

  defp handle_transaction(
         ref,
         %{kind: :invite},
         {:transport_error, _reason},
         %{cancel_cause: cause} = state
       )
       when not is_nil(cause) do
    {:noreply, finish(state, cause, {:unconfirmed, Error.new(:transport, :invite)}, ref)}
  end

  defp handle_transaction(ref, %{kind: :invite}, {:transport_error, reason}, state) do
    error = Error.new(:transport, :invite)
    cleanup = {:unconfirmed, error}

    if advance_transport?(reason, state.phase) do
      {:noreply, retry_invite(state, ref, error, cleanup)}
    else
      {:noreply, finish(release_losers(state), {:failed, error}, cleanup, ref)}
    end
  end

  defp handle_transaction(ref, %{kind: :invite}, :limit, state) do
    error = Error.new(:limit, :invite)
    routes = retry_routes({:error, :limit}, state.discovery.candidates)

    case {state.cancel_cause, routes} do
      {nil, [_ | _]} ->
        old = hd(state.discovery.candidates)
        state = put_in(state.discovery.candidates, [old | routes])
        {:noreply, retry_invite(state, ref, error, :final_acked)}

      _ ->
        {:noreply,
         finish(release_losers(state), challenge_cause(state, error), :final_acked, ref)}
    end
  end

  defp handle_transaction(_, %{kind: :invite}, {:invite_auth, attempts, counts}, state) do
    {:noreply, put_in(state.discovery.auth_progress, {attempts, counts})}
  end

  defp handle_transaction(_, %{kind: :invite}, {:suppress, delay}, state) do
    if candidate = List.first(state.discovery.candidates) do
      send(state.account, {:call_suppression, state.call.ref, self(), candidate, delay})
    end

    {:noreply, state}
  end

  defp handle_transaction(
         ref,
         %{kind: :invite},
         {:response, %{status: 422} = response},
         %{phase: :calling, session_timer: config} = state
       )
       when config != :disabled do
    {:noreply, retry_interval(state, ref, response)}
  end

  defp handle_transaction(ref, %{kind: :invite}, {:response, %{status: 503} = response}, state) do
    delay = Sipper.Retry.delay_seconds(Message.get_all(response, "Retry-After"))

    error = Error.new(:sip_final, :invite, status: 503, retry_after: delay)
    {:noreply, retry_invite(state, ref, error, :final_acked)}
  end

  defp handle_transaction(
         ref,
         %{kind: :invite, seen_response?: false},
         {:timeout, :timer_b},
         state
       ) do
    error = Error.new(:timer_b, :invite)
    {:noreply, retry_invite(state, ref, error, {:unconfirmed, error})}
  end

  defp handle_transaction(ref, %{kind: :invite} = pending, {:response, response}, state) do
    {:noreply, handle_invite_response(ref, pending, response, state)}
  end

  # The endpoint continues ACK replay independently of the owner's BYE.
  defp handle_transaction(ref, %{kind: kind}, _, %{phase: phase} = state)
       when kind in [:reinvite, :update] and phase in [:ending, :ended],
       do: {:noreply, drop_pending(state, ref)}

  defp handle_transaction(
         ref,
         %{kind: :update, early_generation: {_, _} = gen, leg: leg} = pending,
         result,
         state
       )
       when state.dialog == nil or state.dialog.remote_tag != leg or
              gen != {state.invite_ref, state.invite_cseq} do
    current = gen == {state.invite_ref, state.invite_cseq}
    live = state.early[leg] != nil and state.early[leg][:lost] != true

    if Sipper.SessionTimer.accept_result?(current, live) do
      {:noreply, early_result(state, ref, pending, result)}
    else
      {:noreply, drop_pending(state, ref)}
    end
  end

  defp handle_transaction(
         ref,
         %{kind: :reinvite} = pending,
         {:transport_error, :challenge_ack},
         state
       ) do
    error = Error.new(:transport, :negotiate)
    next = commit_failure(lose_dialog(state), pending, error, ref)
    {:noreply, finish(next, {:failed, error}, {:unconfirmed, Error.new(:ack_failed, :ack)})}
  end

  defp handle_transaction(ref, %{kind: kind} = pending, {:transport_error, _}, state)
       when kind in [:reinvite, :update] do
    state = lose_dialog(state)
    error = Error.new(:transport, stage(kind))
    next = commit_failure(state, pending, error, ref)
    {:noreply, finish(next, {:failed, error}, {:unconfirmed, error})}
  end

  defp handle_transaction(
         ref,
         %{kind: :reinvite} = pending,
         {:invite_ack, response, {:ok, dialog}},
         state
       ) do
    {:noreply, complete_change(state, ref, pending, response, dialog)}
  end

  defp handle_transaction(ref, %{kind: :reinvite} = pending, {:invite_ack, _, _}, state) do
    error = Error.new(:ack_failed, :ack)
    next = commit_failure(state, pending, error, ref)
    {:noreply, finish(next, {:failed, error}, {:unconfirmed, error})}
  end

  defp handle_transaction(ref, %{kind: :reinvite} = pending, {:provisional, response, _}, state) do
    {:noreply, handle_change_response(ref, pending, response, state)}
  end

  defp handle_transaction(ref, %{kind: :reinvite} = pending, {:response, response}, state) do
    {:noreply, handle_change_response(ref, pending, response, state)}
  end

  defp handle_transaction(ref, %{kind: :update} = pending, {:response, response}, state) do
    {:noreply, handle_change_response(ref, pending, response, state)}
  end

  defp handle_transaction(_ref, %{kind: :prack}, {:response, %{status: status}}, state)
       when status < 200, do: {:noreply, state}

  defp handle_transaction(ref, %{kind: :prack}, {:response, %{status: status}}, state)
       when status < 300, do: {:noreply, arm_retirement(drop_pending(state, ref))}

  defp handle_transaction(ref, %{kind: :prack, leg: leg, generation: generation}, result, state) do
    opts =
      case result do
        {:response, response} -> [status: response.status]
        _ -> []
      end

    error = Error.new(:prack_failed, :prack, opts)
    state = drop_pending(state, ref)

    current = OfferAnswer.current_invite?({state.invite_ref, state.invite_cseq}, generation)

    if OfferAnswer.private_prack?(state.phase, current) or
         get_in(state.early, [leg, :premature]) == true or state.early[leg][:timer_cause] != nil do
      {:noreply, state |> report_private_failure(error) |> arm_retirement()}
    else
      {:noreply, prack_failed(state, leg, error)}
    end
  end

  defp handle_transaction(ref, %{kind: :refer} = pending, {:response, response}, state) do
    {:noreply, handle_refer_response(ref, pending, response, state)}
  end

  defp handle_transaction(ref, %{kind: :bye, auth: auth}, {:response, response}, state) do
    if bye_final?(response.status) do
      {:noreply, finish(state, :local, bye_disposition(response.status, auth), ref)}
    else
      {:noreply, state}
    end
  end

  defp handle_transaction(ref, %{kind: kind} = pending, {:timeout, reason}, state)
       when kind in [:reinvite, :update] do
    state = lose_dialog(state)
    error = Error.new(timer_kind(reason), stage(kind))
    next = commit_failure(state, pending, error, ref)
    {:noreply, finish(next, {:failed, error}, {:unconfirmed, error})}
  end

  defp handle_transaction(ref, pending, {:timeout, reason}, state) do
    case pending.kind do
      :invite ->
        {:noreply,
         finish(state, {:failed, Error.new(timer_kind(reason), :invite)}, :no_request, ref)}

      :bye ->
        {:noreply,
         finish(state, :local, {:unconfirmed, Error.new(timer_kind(reason), :bye)}, ref)}

      :refer ->
        {:noreply,
         finish(state, {:failed, Error.new(:notify_timeout, :notify)}, :no_request, ref)}

      other ->
        {:noreply,
         finish(state, {:failed, Error.new(timer_kind(reason), stage(other))}, :no_request, ref)}
    end
  end

  defp handle_transaction(ref, pending, {:transport_error, _reason}, state) do
    kind = if pending.kind == :bye, do: :bye, else: stage(pending.kind)
    error = Error.new(:transport, kind)
    {:noreply, finish(state, {:failed, error}, transport_cleanup(kind, error), ref)}
  end

  defp handle_transaction(ref, _pending, _other, state) do
    {:noreply, drop_pending(state, ref)}
  end

  @spec handle_invite_response(reference(), map(), Message.t(), t()) :: t()
  defp handle_invite_response(ref, pending, response, state) do
    if response.status < 200 do
      handle_provisional(ref, pending, response, state)
    else
      header = if response.status == 420, do: "Unsupported", else: "Require"

      kind =
        if response.status == 420 and state.session_timer != :disabled and
             state.session_timer[:mode] == :required and
             Sipper.SessionTimer.tagged?(response, header),
           do: :interval_refused,
           else:
             OfferAnswer.failure_kind(response.status, OfferAnswer.rel_option?(response, header))

      error = Error.new(kind, :invite, status: response.status)
      finish(release_losers(state), {:failed, error}, :final_acked, ref)
    end
  end

  @spec handle_provisional(reference(), map(), Message.t(), t()) :: t()
  defp handle_provisional(ref, pending, response, state) do
    leg = Message.to_tag(response)

    case reliability(state, response, leg) do
      {:gap, n} ->
        highest = get_in(state.early, [leg, :gap]) || 0
        put_in(state.early[leg][:gap], max(n, highest))

      n when is_integer(n) and state.reliable == :disabled ->
        # RFC 3262 §4, errata 4601–4602. The peer violated negotiation
        # but still needs PRACK. Only a fallback may answer on this leg.
        state
        |> Map.put(:phase, :ending)
        |> remember_route(leg, response)
        |> reliable_progress(response, leg, n)
        |> begin_cancel(
          {:failed, Error.new(:reliable_required, :invite, status: response.status)}
        )

      :incompatible ->
        begin_cancel(
          state,
          {:failed, Error.new(:reliable_required, :invite, status: response.status)}
        )

      :discard ->
        state

      reliability ->
        state =
          progress_timer(state, response.status, pending)

        state =
          state
          |> remember_route(leg, response)
          |> note_progress(leg, response, reliability)
          |> notify_call_id(response)

        state = progress_answer(state, leg, response, reliability)
        update_pending(state, ref, %{pending | seen_response?: true})
    end
  end

  @spec progress_timer(t(), integer(), map()) :: t()
  defp progress_timer(%{phase: :calling} = state, 180, pending),
    do: maybe_start_ring(state, pending.received)

  defp progress_timer(state, _, _), do: state

  @spec progress_answer(t(), binary() | nil, Message.t(), :preview | pos_integer()) :: t()
  defp progress_answer(state, leg, response, reliability) do
    {state, phase} =
      case reliability do
        :preview ->
          {state, :preview}

        rseq ->
          state = emit(state, {:reliable, leg, rseq})
          state = reliable_progress(state, response, leg, rseq)
          {state, :reliable}
      end

    if state.offer != :delayed and leg != nil and response.status != 100 and
         state.phase == :calling do
      {:ok, state} = stage_answer(state, leg, phase, response)
      state
    else
      state
    end
  end

  @spec reliability(t(), Message.t(), binary() | nil) ::
          :preview | :discard | :incompatible | {:gap, pos_integer()} | pos_integer()
  defp reliability(_, %{status: 100}, _), do: :preview

  defp reliability(state, response, leg) do
    case OfferAnswer.provisional(state.reliable, OfferAnswer.rel_option?(response, "Require")) do
      mode when mode in [:reliable, :unsolicited] -> reliable_sequence(state, response, leg)
      action -> action
    end
  end

  @spec reliable_sequence(t(), Message.t(), binary() | nil) ::
          :discard | {:gap, pos_integer()} | pos_integer()
  defp reliable_sequence(state, response, leg) do
    with true <- is_binary(leg),
         false <- get_in(state.early, [leg, :prack_answer]) == :waiting,
         n when is_integer(n) <- OfferAnswer.rseq(response) do
      previous = get_in(state.early, [leg, :rseq])

      cond do
        OfferAnswer.in_order?(previous, n) -> n
        OfferAnswer.gap?(previous, n) -> {:gap, n}
        true -> :discard
      end
    else
      _ -> :discard
    end
  end

  # RFC 3261 §13.2.2.1. Early routing survives suppressed progress during CANCEL.
  @spec remember_route(t(), binary() | nil, Message.t()) :: t()
  defp remember_route(state, leg, response) do
    if leg != nil and response.status != 100 and Message.get(response, "Contact") != nil do
      entry = state.early[leg] || %{exchange: make_ref()}
      dialog = early_dialog(state, state.invite, response)

      entry =
        if Message.get_all(response, "Allow") == [],
          do: entry,
          else: Map.put(entry, :allow_update, Sipper.Update.supported?(response))

      put_in(state.early[leg], Map.put(entry, :route, {:known, dialog}))
    else
      state
    end
  end

  @spec note_progress(t(), binary() | nil, Message.t(), :preview | pos_integer()) :: t()
  defp note_progress(state, leg, response, reliability) do
    entry = state.early[leg] || %{exchange: make_ref()}
    key = response.status
    seen = Map.get(entry, :progress)

    if reliability == :preview and seen == key do
      state
    else
      entry = Map.put(entry, :progress, key)
      emit(put_in(state.early[leg], entry), {:progress, leg, response.status})
    end
  end

  @spec answer_mismatch?(map(), OfferAnswer.description() | nil) :: boolean()
  defp answer_mismatch?(entry, description) do
    changed =
      description != nil and entry[:description] != nil and entry.description != description

    OfferAnswer.copy_mismatch?(Map.get(entry, :mismatch?, false), changed)
  end

  @spec stage_answer(t(), binary(), OfferAnswer.phase(), Message.t()) :: {:ok, t()} | :missing
  defp stage_answer(state, leg, phase, response) do
    entry = state.early[leg] || %{exchange: make_ref()}
    description = OfferAnswer.description(response)
    stage = Map.get(entry, :stage, :none)

    mismatch = answer_mismatch?(entry, description)

    case OfferAnswer.delivery(stage, phase, description != nil) do
      :deliver ->
        next = if phase == :preview, do: :preview, else: :complete
        entry = Map.merge(entry, %{description: description, stage: next, mismatch?: false})

        {:ok,
         emit(put_in(state.early[leg], entry), {:answer, leg, entry.exchange, phase, description})}

      :confirm ->
        entry = %{entry | stage: :complete, mismatch?: mismatch}

        {:ok,
         emit(put_in(state.early[leg], entry), {:answer_confirmed, leg, entry.exchange, phase})}

      :ignore ->
        {:ok, if(mismatch, do: put_in(state.early[leg][:mismatch?], true), else: state)}

      :missing ->
        :missing
    end
  end

  # RFC 3261 §12.2.1.1. PRACK consumes a sequence number even when
  # the final response arrives before the PRACK transaction completes.
  @spec carry_sequence(t(), Dialog.t()) :: Dialog.t()
  defp carry_sequence(state, dialog) do
    seq = get_in(state.early, [dialog.remote_tag, :local_cseq])
    %{dialog | local_cseq: seq || dialog.local_cseq}
  end

  # RFC 3262 §§4–5 and RFC 6337 §3.1.2. Only the first reliable
  # response to an offerless INVITE can create a PRACK answer duty.
  @spec reliable_progress(t(), Message.t(), binary(), pos_integer()) :: t()
  defp reliable_progress(state, response, leg, rseq) do
    previous = get_in(state.early, [leg, :rseq])
    description = OfferAnswer.description(response)

    # RFC 3262 §4 orders received responses independently of PRACK transport.
    entry = state.early[leg] || %{exchange: make_ref()}

    state = reliable_target(state, leg, entry, response)
    entry = Map.get(state.early, leg, entry)

    admitted =
      Map.merge(entry, %{
        rseq: rseq,
        gap: OfferAnswer.remaining_gap(entry[:gap], rseq)
      })

    admitted = if description, do: Map.put(admitted, :sdp_due, rseq), else: admitted
    state = put_in(state.early[leg], admitted)

    case OfferAnswer.prack_action(state.offer, previous, description != nil) do
      :offer ->
        dialog = carry_sequence(state, early_dialog(state, state.invite, response))

        case SecureRoute.plan(dialog, state.opts[:tls_route], false) do
          {:ok, routed, _} -> open_prack(state, response, leg, rseq, description, routed)
          {:error, reason} -> prack_failed(state, leg, Error.new(reason, :prack))
        end

      :empty ->
        send_prack(state, response, leg, rseq)

      :missing ->
        state = send_prack(state, response, leg, rseq)
        state = put_in(state.early[leg][:prack_answer], :declined)

        if state.phase == :calling,
          do: begin_cancel(state, {:failed, Error.new(:missing_offer, :invite)}),
          else: state
    end
  end

  # RFC 6141 §§4.7–4.9. Only admitted reliable progress can change
  # an established early target. Its initial route set remains intact.
  @spec reliable_target(t(), binary(), early_leg(), Message.t()) :: t()
  defp reliable_target(state, leg, %{route: {:known, dialog}}, response) do
    target =
      OfferAnswer.early_target(
        SecureRoute.refresh_contact?(response),
        dialog.remote_target,
        Dialog.remote_target(response)
      )

    commit_early_target(state, leg, dialog, target)
  end

  defp reliable_target(state, _, _, _), do: state

  @spec open_prack(t(), Message.t(), binary(), pos_integer(), {binary(), binary()}, Dialog.t()) ::
          t()
  defp open_prack(state, response, leg, rseq, offer, dialog) do
    exchange = exchange(state, leg)

    received =
      get_in(state.pending, [state.invite_ref, :received]) || System.monotonic_time(:millisecond)

    mode =
      if state.phase in [:calling, :answering] and Call.may_send?(state.stop_ref, :accept),
        do: :candidate,
        else: :loser

    deadline = answer_deadline(state, received, mode)

    entry = %{
      exchange: exchange,
      arrival: System.unique_integer([:monotonic]),
      mode: mode,
      ref: state.invite_ref,
      response: response,
      offer: offer,
      deadline: deadline,
      prack: rseq,
      prack_dialog: dialog,
      prack_hop: cleanup_options(state)[:authorized_hop],
      prack_endpoint: state.endpoint,
      timer: Process.send_after(self(), {:answer_timeout, exchange}, deadline, abs: true)
    }

    early =
      Map.merge(state.early[leg] || %{exchange: exchange}, %{prack_answer: :waiting, rseq: rseq})

    state = put_in(state.early[leg], early)
    state = put_in(state.answers[exchange], entry)

    send(
      state.opts[:fallback],
      {:sipper_fallback, state.call, {:decline_needed, leg, exchange, offer, deadline}}
    )

    if mode == :candidate do
      monitor = state.monitors.responder || Process.monitor(state.opts[:responder])

      Process.send_after(self(), {:primary_cutoff, exchange}, deadline - state.opts[:t1],
        abs: true
      )

      notify_answerer(
        state.opts[:responder],
        state.call,
        {:offer, leg, exchange, :prack, offer, deadline}
      )

      put_in(state.monitors.responder, monitor)
    else
      state
    end
  end

  @spec prack_request(Dialog.t(), pos_integer(), {binary(), binary()} | nil) :: Message.t()
  defp prack_request(dialog, rseq, body) do
    request = Dialog.request(dialog, "PRACK", decline_options(body))
    Message.add(request, "RAck", "#{rseq} #{dialog.invite_cseq} INVITE")
  end

  @spec send_prack(t(), Message.t(), binary(), pos_integer()) :: t()
  defp send_prack(state, response, leg, rseq) do
    dialog = carry_sequence(state, early_dialog(state, state.invite, response))

    result =
      write_prack(
        state,
        %{
          prack_dialog: dialog,
          prack: rseq,
          ref: state.invite_ref,
          prack_hop: cleanup_options(state)[:authorized_hop],
          prack_endpoint: state.endpoint
        },
        nil,
        nil
      )

    now = System.monotonic_time(:millisecond)

    case {state.deadlines.limit, result} do
      {{deadline, cause}, _} when now >= deadline ->
        active =
          case result do
            {:ok, sent} -> sent
            {:error, _} -> state
          end

        begin_cancel(active, expiry_cause(active, cause))

      {_, {:ok, sent}} ->
        sent

      {_, {:error, %Error{kind: kind}}} ->
        prack_failed(state, leg, Error.new(SecureRoute.prack_failure(kind), :prack))
    end
  end

  @typep prack_source :: %{
           required(:prack_dialog) => Dialog.t(),
           required(:prack) => pos_integer(),
           required(:ref) => reference(),
           required(:prack_endpoint) => pid(),
           required(:prack_hop) => hop(),
           optional(atom()) => term()
         }
  @spec write_prack(t(), prack_source(), {binary(), binary()} | nil, integer() | nil) ::
          {:ok, t()} | {:error, Error.t()}
  defp write_prack(state, source, body, cutoff) do
    deadline = cutoff || invite_write_deadline(state)

    dialog = current_prack_dialog(state, source)

    case SecureRoute.resolve(dialog, state.opts[:tls_route], false, deadline) do
      {:ok, routed, route} -> submit_prack(state, source, routed, body, cutoff, route)
      {:error, reason} -> {:error, Error.new(reason, :prack)}
    end
  end

  # Preserve the sequence allocated for this PRACK and the original route set.
  @spec current_prack_dialog(t(), prack_source()) :: Dialog.t()
  defp current_prack_dialog(state, source) do
    dialog = source.prack_dialog
    current = {state.invite_ref, state.invite_cseq}

    case {current, state.early[dialog.remote_tag]} do
      {{ref, seq}, %{route: {:known, refreshed}}}
      when ref == source.ref and seq == dialog.invite_cseq ->
        %{dialog | remote_target: refreshed.remote_target}

      _ ->
        dialog
    end
  end

  @spec submit_prack(
          t(),
          prack_source(),
          Dialog.t(),
          {binary(), binary()} | nil,
          integer() | nil,
          keyword()
        ) ::
          {:ok, t()} | {:error, Error.t()}
  defp submit_prack(state, source, dialog, body, cutoff, route) do
    request = prack_request(dialog, source.prack, body)
    leg = dialog.remote_tag
    generation = {source.ref, dialog.invite_cseq}
    current = OfferAnswer.current_invite?({state.invite_ref, state.invite_cseq}, generation)

    pending = %{
      kind: :prack,
      prack_dialog: dialog,
      tls_route: state.opts[:tls_route],
      leg: leg,
      rseq: source.prack,
      endpoint: source.prack_endpoint,
      prack_hop: source.prack_hop,
      destination: route[:destination],
      tls_reference: route[:tls_reference],
      dialog_target: unless(route[:destination], do: Dialog.routing(dialog).destination),
      generation: generation,
      write_deadline: cutoff || invite_write_deadline(state),
      cutoff: cutoff
    }

    case send_in_dialog(state, request, pending) do
      {:ok, state} when current ->
        entry =
          Map.merge(state.early[leg] || %{exchange: make_ref()}, %{
            local_cseq: Dialog.advance(dialog).local_cseq
          })

        {:ok, put_in(state.early[leg], entry)}

      error ->
        error
    end
  end

  @spec decide_prack(t(), answer_entry(), {binary(), binary()} | nil, boolean()) ::
          {:reply, result(), t()}
  defp decide_prack(state, answer, body, decline?) do
    cutoff = unless decline?, do: answer.deadline - state.opts[:t1]

    case write_prack(state, answer, body, cutoff) do
      {:ok, state} ->
        Process.cancel_timer(answer.timer)
        leg = Message.to_tag(answer.response)
        decision = if decline?, do: :declined, else: {:answered, body}

        state =
          if OfferAnswer.current_invite?(
               {state.invite_ref, state.invite_cseq},
               {answer.ref, answer.prack_dialog.invite_cseq}
             ),
             do: put_in(state.early[leg][:prack_answer], decision),
             else: state

        state = %{state | answers: Map.delete(state.answers, answer.exchange)}
        state = after_prack(state, answer, decision, body) |> resume_bye(answer)
        {:reply, {:ok, if(decline?, do: :declined, else: :answered)}, arm_retirement(state)}

      # The endpoint may already have queued a sibling success or a retry.
      # Let that event or the existing cutoff own the fallback decision.
      {:error, error} ->
        {:reply, {:error, error}, state}
    end
  end

  @spec after_prack(t(), answer_entry(), OfferAnswer.early_answer(), {binary(), binary()} | nil) ::
          t()
  defp after_prack(state, %{mode: :candidate}, :declined, nil) do
    error = Error.new(:answer_unavailable, :prack)
    cause = prack_cause(state, {:failed, error})
    state |> emit_ending(cause, {:error, error}) |> begin_cancel(cause)
  end

  defp after_prack(state, %{mode: :candidate}, :declined, _),
    do: begin_cancel(state, prack_cause(state, :media_failed))

  defp after_prack(state, %{mode: :loser} = answer, :declined, nil),
    do: record_prack_failure(state, answer, Error.new(:answer_unavailable, :prack))

  defp after_prack(state, _, _, _), do: state

  @spec expiry_cause(t(), :setup_timeout | :ring_timeout) :: bye_cause()
  defp expiry_cause(%{phase: :calling, invite_window: :open} = state, deadline),
    do: first_timer_failure(state) || setup_expiry(state, deadline)

  defp expiry_cause(state, deadline), do: setup_expiry(state, deadline)

  @spec setup_expiry(t(), :setup_timeout | :ring_timeout) :: bye_cause()
  defp setup_expiry(state, deadline) do
    gap =
      Enum.any?(state.early, fn {_, entry} -> entry[:gap] != nil and entry[:cleanup] == nil end)

    case exhaustion(state, OfferAnswer.expiry(gap, deadline)) do
      :interval_refused -> {:failed, Error.new(:interval_refused, :session)}
      :sequence_gap -> {:failed, Error.new(:sequence_gap, :prack)}
      cause -> cause
    end
  end

  @spec maybe_start_ring(t(), integer()) :: t()
  defp maybe_start_ring(%{deadlines: %{ring_started?: true}} = state, _), do: state
  defp maybe_start_ring(%{deadlines: %{ring_timeout: :infinity}} = state, _), do: state

  defp maybe_start_ring(state, received) do
    deadline = received + state.deadlines.ring_timeout
    # Receipt and owner delivery share the earliest admitted cutoff.
    if window = state.opts[:retry_window] do
      limit = Endpoint.retry_cutoff(:atomics.get(window, 1), deadline)
      :ok = :atomics.put(window, 1, limit)
    end

    timer = Process.send_after(self(), {:call_deadline, :ring}, deadline, abs: true)

    limit =
      case state.deadlines.limit do
        {setup, _} when setup <= deadline -> state.deadlines.limit
        _ -> {deadline, :ring_timeout}
      end

    %{
      state
      | deadlines: %{state.deadlines | limit: limit, ring_started?: true, ring_timer: timer}
    }
  end

  @doc false
  @spec missing_offer_mode(boolean(), Error.t()) :: :loser | {:cancelled, {:failed, Error.t()}}
  def missing_offer_mode(true, _), do: :loser
  def missing_offer_mode(false, error), do: {:cancelled, {:failed, error}}

  @spec deferred_offer(reference(), Message.t(), integer(), t()) :: t()
  defp deferred_offer(ref, response, received, state) do
    case body(response) do
      nil ->
        pending = Enum.any?(state.answers, fn {_, entry} -> entry.mode == :candidate end)
        mode = missing_offer_mode(pending, Error.new(:missing_offer, :invite))
        state = if mode == :loser, do: state, else: drop_pending(state, ref)
        missing_offer_ack(state, response, mode)

      {_content_type, _bytes} = offer ->
        leg = Message.to_tag(response)
        exchange = exchange(state, leg)

        if Map.has_key?(state.answers, exchange) do
          state
        else
          deadline = answer_deadline(state, received, :candidate)
          early = state.early[leg] || %{exchange: exchange}
          final_dialog = Dialog.from_response(state.invite, response)
          state = put_in(state.early[leg], Map.put(early, :route, {:known, final_dialog}))
          event = {:offer, leg, exchange, :ack, offer, deadline}

          monitor = state.monitors.responder || Process.monitor(state.opts[:responder])
          state = put_in(state.monitors.responder, monitor)
          notify_answerer(state.opts[:responder], state.call, event)

          send(
            state.opts[:fallback],
            {:sipper_fallback, state.call, {:decline_needed, leg, exchange, offer, deadline}}
          )

          Process.send_after(self(), {:primary_cutoff, exchange}, deadline - state.opts[:t1],
            abs: true
          )

          timer = Process.send_after(self(), {:answer_timeout, exchange}, deadline, abs: true)

          entry = %{
            arrival: System.unique_integer([:monotonic]),
            mode: :candidate,
            exchange: exchange,
            response: response,
            ref: ref,
            offer: offer,
            timer: timer,
            deadline: deadline
          }

          %{
            state
            | phase: :answering,
              answers: Map.put(state.answers, exchange, entry)
          }
          |> release_losers(:early_only)
        end
    end
  end

  @spec notify_answerer(pid() | nil, Call.t(), term()) :: :ok
  defp notify_answerer(pid, call, event) when is_pid(pid) do
    send(pid, {:sipper_call, call, event})
    :ok
  end

  defp notify_answerer(_pid, _call, _event), do: :ok

  # RFC 6337 §3.1.2. The final cannot introduce another offer on this leg.
  @spec early_final(t(), reference(), Message.t(), OfferAnswer.early_answer()) :: t()
  defp early_final(state, ref, response, early) do
    leg = Message.to_tag(response)
    mode = if state.early[leg][:lost], do: :loser, else: final_mode(state, ref, early, leg)

    {state, mode} =
      if mode == :candidate and invalid_grant?(state, response),
        do: {refuse_grant(state, leg), :loser},
        else: {state, mode}

    case Endpoint.managed_ack(state.endpoint, ref, response, []) do
      {:ok, %{dialog: dialog} = receipt} ->
        state = await_ack_grant(state, dialog.remote_tag, receipt[:peer_grant])
        dialog = carry_sequence(state, dialog)

        case OfferAnswer.prack_final(early, mode) do
          :select ->
            {:answered, body} = early
            state = state |> drop_pending(ref) |> cancel_deadlines()

            %{
              state
              | phase: :confirmed,
                dialog: dialog,
                committed: body,
                peer_support: %{
                  tdialog: Sipper.TransferRoute.supported?(response),
                  update: Sipper.Update.supported?(response)
                }
            }
            |> select_commitment(dialog.remote_tag, body)
            |> release_previews(dialog.remote_tag)
            |> emit({:connected, dialog.remote_tag})
            |> start_session(response)
            |> release_losers()

          :retire ->
            retire_early_final(state, ref, dialog, mode)
        end

      {:error, _} ->
        retain_failed_final(state, ref, response, mode)
    end
  end

  @spec retain_failed_final(t(), reference(), Message.t(), answer_mode()) :: t()
  defp retain_failed_final(state, ref, response, mode) do
    leg = Message.to_tag(response)
    exchange = state.early[leg].exchange

    state =
      if state.answers[exchange],
        do: put_in(state.answers[exchange].mode, :loser),
        else: state

    deadline = answer_deadline(state, System.monotonic_time(:millisecond), :loser)
    state = retry_private_final(state, response, leg, deadline)

    case mode do
      :loser ->
        send(state.account, {:retrying_ack, state.call.ref, self()})
        state

      _ ->
        error = Error.new(:ack_failed, :ack)

        cause =
          case mode do
            :candidate -> {:failed, error}
            {:cancelled, original} -> original
          end

        # A visible failure ends selection. The reserved decline on the
        # failed leg follows its ACK, even after the visible end.
        state =
          Enum.reduce(
            Map.keys(state.answers) -- [exchange],
            state,
            &release_private_answer(&2, &1)
          )

        state = finish(state, cause, {:unconfirmed, error}, ref)
        put_in(state.ending[:failed_leg], leg)
    end
  end

  # RFC 3261 §13.2.2.4. The first receipt fixes the ACK target. A duplicate
  # wakes a dormant retry without changing the route or opening a new offer.
  @spec recover_final(t(), binary(), Message.t(), integer() | :duplicate | :expiry) :: t()
  defp recover_final(state, leg, response, trigger) do
    case Endpoint.managed_ack(state.endpoint, state.invite_ref, response, []) do
      {:ok, %{dialog: dialog}} ->
        state = update_in(state.early[leg], &Map.delete(&1, :private_ack))
        retire_early_final(state, state.invite_ref, dialog, :loser)

      {:error, _} when trigger == :expiry ->
        state = update_in(state.early[leg], &Map.delete(&1, :private_ack))
        state = report_private_failure(state, Error.new(:ack_failed, :ack))
        release_private_exchange(state, leg)

      {:error, _} when trigger == :duplicate ->
        state

      {:error, _} ->
        retry_private_final(state, response, leg, trigger)
    end
  end

  @spec close_window(t()) :: t()
  defp close_window(state) do
    # All newly recovered BYEs must be registered before any branch
    # can observe the last INVITE window as closed.
    state =
      Enum.reduce(state.early, state, fn
        {leg, %{private_ack: {_, response}}}, acc -> recover_final(acc, leg, response, :expiry)
        _, acc -> acc
      end)

    %{state | invite_window: :closed}
  end

  @spec release_private_exchange(t(), binary()) :: t()
  defp release_private_exchange(state, leg) do
    x = state.early[leg].exchange
    if state.answers[x], do: release_private_answer(state, x), else: arm_retirement(state)
  end

  # A failed ACK is still owed but no longer competes for selection.
  @spec retry_private_final(t(), Message.t(), binary(), integer()) :: t()
  defp retry_private_final(state, response, leg, deadline) do
    remaining = deadline - System.monotonic_time(:millisecond)

    if remaining > 0 do
      timer =
        :erlang.start_timer(
          min(200, remaining),
          self(),
          {:private_final, response, leg, deadline}
        )

      put_in(state.early[leg][:private_ack], {timer, response})
    else
      state = put_in(state.early[leg][:private_ack], {:waiting, response})
      release_private_exchange(state, leg)
    end
  end

  # RFC 3262 §5. A premature final gets its ACK immediately. The PRACK
  # must consume its dialog sequence number before BYE can be submitted.
  @spec retire_early_final(t(), reference(), Dialog.t(), :loser | {:cancelled, bye_cause()}) ::
          t()
  defp retire_early_final(state, ref, dialog, mode) do
    state = retire_attempt(state, ref, mode)

    state =
      if mode == :loser,
        do:
          put_in(
            state.early[dialog.remote_tag][:cleanup],
            {:unconfirmed, Error.new(:drain_incomplete, :bye)}
          ),
        else: state

    entry = state.early[dialog.remote_tag]

    waiting =
      OfferAnswer.bye_order(entry.prack_answer, mode) == :wait and
        Map.has_key?(state.answers, entry.exchange)

    state =
      if waiting,
        do: put_in(state.answers[entry.exchange][:bye_after], {dialog, mode}),
        else: state

    cond do
      waiting and mode == :loser ->
        release_private_answer(state, entry.exchange)

      waiting ->
        release_losers(state)

      OfferAnswer.visible_retirement?(mode) ->
        finish_early_bye(release_losers(state), dialog, mode)

      true ->
        finish_early_bye(state, dialog, mode)
    end
  end

  @spec retire_attempt(t(), reference(), :loser | {:cancelled, bye_cause()}) :: t()
  defp retire_attempt(state, _, :loser), do: state

  defp retire_attempt(state, ref, {:cancelled, cause}) do
    state =
      state
      |> drop_pending(ref)
      |> retire_cancel_timer()
      |> cancel_deadlines()
      |> emit_ending(cause)

    %{state | phase: :ending, cancel_cause: cause}
  end

  @spec resume_bye(t(), answer_entry()) :: t()
  defp resume_bye(state, %{bye_after: {dialog, mode}}), do: finish_early_bye(state, dialog, mode)
  defp resume_bye(state, _), do: state

  @spec finish_early_bye(t(), Dialog.t(), :loser | {:cancelled, bye_cause()}) :: t()
  defp finish_early_bye(state, dialog, :loser),
    do: private_bye(state, carry_sequence(state, dialog))

  defp finish_early_bye(state, dialog, {:cancelled, cause}) do
    {:noreply, state} = send_bye(%{state | dialog: carry_sequence(state, dialog)}, cause)
    state
  end

  @spec final_mode(t(), reference(), OfferAnswer.early_answer(), binary()) :: answer_mode()
  defp final_mode(state, ref, early, leg) do
    now = System.monotonic_time(:millisecond)

    eligibility =
      case state.deadlines.limit do
        {deadline, cause} when deadline <= now ->
          {:expired, expiry_cause(state, cause)}

        _ when early in [:waiting, :declined] ->
          {:expired, {:failed, Error.new(:protocol, :prack)}}

        _ ->
          :live
      end

    eligible = OfferAnswer.early_eligible?(state.phase, Map.has_key?(state.pending, ref))
    mode = OfferAnswer.early_mode(eligible, state.cancel_cause, eligibility)

    if state.phase == :calling and state.early[leg][:premature] do
      case premature_mode(state, leg) do
        :loser -> :loser
        :terminate -> {:cancelled, {:failed, Error.new(:protocol, :prack)}}
      end
    else
      mode
    end
  end

  @spec premature_mode(t(), binary()) :: :loser | :terminate
  defp premature_mode(state, leg) do
    sibling =
      Enum.any?(state.early, fn {tag, entry} ->
        is_binary(tag) and tag != leg and entry[:cleanup] == nil and entry[:premature] == nil
      end)

    OfferAnswer.premature_mode(state.offer != :delayed, sibling)
  end

  @spec invalid_grant?(t(), Message.t()) :: boolean()
  defp invalid_grant?(state, response),
    do: Sipper.SessionTimer.grant(state.session_timer, state.invite, response) == :invalid

  # A later 2xx can establish a dialog that sent no provisional response.
  @spec refuse_grant(t(), binary()) :: t()
  defp refuse_grant(state, leg) do
    entry = state.early[leg] || %{exchange: make_ref()}

    retired =
      entry
      |> Map.delete(:description)
      |> record_timer_failure({:failed, Error.new(:interval_refused, :session)})
      |> Map.merge(%{
        lost: true,
        refused_timer: true,
        cleanup: {:unconfirmed, Error.new(:drain_incomplete, :bye)}
      })

    put_in(state.early[leg], retired)
  end

  @spec select_grant(t(), reference(), Message.t(), invite_ack()) :: t()
  defp select_grant(state, ref, response, receipt) do
    if invalid_grant?(state, response) do
      state |> refuse_grant(Message.to_tag(response)) |> late_success(ref, response, receipt)
    else
      eligible_success(ref, response, receipt, state)
    end
  end

  # The owner may have withdrawn while the account relay is stalled.
  @spec notice_withdrawal(t()) :: t()
  defp notice_withdrawal(%{phase: :calling} = state) do
    cancelled = Sipper.Attempt.cancelling?(state.opts[:submission])
    cause = Sipper.Attempt.cancellation(state.cancel_cause, cancelled)

    if cause && is_nil(state.cancel_cause) do
      state = state |> cancel_deadlines() |> emit_ending(cause)
      release_losers(%{state | phase: :ending, cancel_cause: cause})
    else
      state
    end
  end

  defp notice_withdrawal(state), do: state

  @spec handle_invite_success(reference(), Message.t(), invite_ack(), t()) :: t()
  defp handle_invite_success(ref, response, receipt, state) do
    now = System.monotonic_time(:millisecond)

    case state.deadlines.limit do
      {deadline, cause} when deadline <= now and state.phase == :answering ->
        late_success(end_answer(state, expiry_cause(state, cause)), ref, response, receipt)

      {deadline, cause} when deadline <= now ->
        cause = expiry_cause(state, cause)
        state = state |> cancel_deadlines() |> emit_ending(cause) |> drop_pending(ref)

        cancelled_success(
          %{state | phase: :ending, cancel_cause: cause},
          response,
          receipt,
          cause
        )

      _ ->
        select_grant(state, ref, response, receipt)
    end
  end

  @spec disqualified?(t(), binary()) :: boolean()
  defp disqualified?(state, leg) do
    state.early[leg][:lost] == true or
      (state.early[leg][:premature] == true and premature_mode(state, leg) == :loser)
  end

  @spec eligible_success(reference(), Message.t(), invite_ack(), t()) :: t()
  defp eligible_success(ref, response, {:deferred, received} = receipt, state) do
    if disqualified?(state, Message.to_tag(response)),
      do: late_success(state, ref, response, receipt),
      else: deferred_offer(ref, response, received, state)
  end

  defp eligible_success(ref, response, {:ok, dialog}, state) do
    leg = Message.to_tag(response)
    dialog = carry_sequence(state, dialog)

    # A fork can arrive without provisional progress until Timer M.
    other = state.invite_window == :open

    {result, state} =
      if disqualified?(state, leg) do
        {:missing, state}
      else
        case stage_answer(state, leg, :final, response) do
          :missing -> {:missing, state}
          {:ok, updated} -> {:answered, updated}
        end
      end

    case OfferAnswer.selection(result, other) do
      :private ->
        entry = state.early[leg] || %{exchange: make_ref()}

        entry =
          entry
          |> Map.delete(:description)
          |> Map.put(:cleanup, {:unconfirmed, Error.new(:drain_incomplete, :bye)})

        private_bye(put_in(state.early[leg], entry), dialog)

      :fail ->
        state = state |> drop_pending(ref) |> cancel_deadlines()

        {:noreply, state} =
          send_bye(%{state | dialog: dialog}, {:failed, Error.new(:missing_answer, :invite)})

        state

      :select ->
        state = state |> drop_pending(ref) |> cancel_deadlines()
        state = %{state | dialog: dialog}

        state = %{
          state
          | phase: :confirmed,
            committed: state.offer,
            peer_support: %{
              tdialog: Sipper.TransferRoute.supported?(response),
              update: Sipper.Update.supported?(response)
            }
        }

        state
        |> select_commitment(leg, state.offer)
        |> release_previews(leg)
        |> emit({:connected, leg})
        |> notify_call_id(response)
        |> start_session(response)
    end
  end

  defp eligible_success(ref, response, :error, state) do
    error = Error.new(:ack_failed, :ack)
    state = finish(state, {:failed, error}, {:unconfirmed, error}, ref)
    put_in(state.ending[:failed_leg], Message.to_tag(response))
  end

  @spec recovered_leg(t(), binary() | nil) :: t()
  defp recovered_leg(%{ending: %{failed_leg: failed}} = state, leg) do
    if is_binary(failed) and recovered_ack?(failed, leg),
      do: send(state.account, {:ack_recovered, state.call.ref, self()})

    state
  end

  defp recovered_leg(%{phase: :ended} = state, _leg) do
    done = match?({:bye, _, _}, no_winner_cleanup(state))

    if private_recovery?(state.dialog, done) do
      send(state.account, {:ack_recovered, state.call.ref, self()})
    end

    state
  end

  defp recovered_leg(state, _), do: state

  @doc false
  @spec recovered_ack?(binary(), binary() | nil) :: boolean()
  def recovered_ack?(failed, completed), do: failed == completed

  @doc false
  @spec private_recovery?(Dialog.t() | nil, boolean()) :: boolean()
  def private_recovery?(dialog, done), do: SecureRoute.recovered?(is_nil(dialog), done)

  @spec late_success(t(), reference(), Message.t(), invite_ack()) :: t()
  defp late_success(state, _ref, _response, :error), do: state

  defp late_success(state, ref, response, {:deferred, received}) do
    case body(response) do
      nil ->
        missing_offer_ack(state, response, :loser)

      {_content_type, _bytes} = offer ->
        register_late_answer(state, ref, response, received, offer, :loser)
    end
  end

  defp late_success(state, _ref, _response, {:ok, dialog}) do
    selected = state.dialog && state.dialog.remote_tag

    if Ack.late_action(:fresh, selected, dialog.remote_tag) == :bye do
      private_bye(state, carry_sequence(state, dialog))
    else
      state
    end
  end

  @doc false
  @spec private_bye_failure?(200..699) :: boolean()
  def private_bye_failure?(481), do: false
  def private_bye_failure?(status), do: status >= 300

  @spec private_bye_error(term()) :: Error.t() | nil
  defp private_bye_error({:response, %{status: status}}) do
    if private_bye_failure?(status), do: Error.new(:sip_final, :bye, status: status)
  end

  defp private_bye_error({:error, reason}),
    do: Error.new(SecureRoute.failure(reason, :transport), :bye)

  defp private_bye_error({:auth_error, error}), do: error
  defp private_bye_error(:auth_unavailable), do: Error.new(:auth_unavailable, :bye)
  defp private_bye_error({:timeout, _}), do: Error.new(:timer_f, :bye)
  defp private_bye_error(_), do: Error.new(:transport, :bye)

  @spec note_disposition(t(), binary(), term(), :retried | :unchallenged) :: t()
  defp note_disposition(state, leg, result, auth) do
    case state.early[leg] do
      %{cleanup: _} ->
        outcome =
          case result do
            :remote_bye -> :remote_bye
            {:response, response} -> bye_disposition(response.status, auth)
            {:auth_error, error} -> {:failed, error}
            _ -> {:unconfirmed, private_bye_error(result)}
          end

        put_in(state.early[leg].cleanup, outcome)

      _ ->
        state
    end
  end

  @doc false
  @spec transport_cleanup(atom(), Error.t()) :: :no_request | {:unconfirmed, Error.t()}
  def transport_cleanup(:bye, error), do: {:unconfirmed, error}
  def transport_cleanup(_, _), do: :no_request

  @spec cleanup_options(t()) :: keyword()
  defp cleanup_options(state) do
    destination = state.discovery.candidates |> List.first() |> candidate_destination()

    [
      session_timer: state.session_timer,
      authorized_hop: {state.opts[:route_service], destination},
      tls_route: state.opts[:tls_route],
      credential_holder: state.opts[:credential_holder],
      auth_profile: state.opts[:auth_profile],
      credentials: state.opts[:credentials]
    ]
  end

  @spec private_bye(t(), Dialog.t()) :: t()
  defp private_bye(state, dialog) do
    case Endpoint.managed_bye(state.endpoint, dialog, cleanup_options(state)) do
      {:error, :peer_ended} ->
        note_disposition(state, dialog.remote_tag, :remote_bye, :unchallenged)

      {:ok, ref} ->
        put_in(state.pending[ref], %{kind: :fork_bye, leg: dialog.remote_tag, auth: :unchallenged})

      {:error, _reason} = failure ->
        state
        |> note_disposition(dialog.remote_tag, failure, :unchallenged)
        |> report_private_failure(private_bye_error(failure))
        |> arm_retirement()
    end
  end

  # RFC 3261 §13.2.2.4: a 2xx on an unwanted fork still owes an ACK and a
  # BYE for that leg. Reuse the private answer exchange so the fallback can
  # supply the declining answer without disturbing the selected dialog.
  @spec register_late_answer(
          t(),
          reference(),
          Message.t(),
          integer(),
          {binary(), binary()},
          answer_mode()
        ) ::
          t()
  defp register_late_answer(state, ref, response, received, offer, mode) do
    leg = Message.to_tag(response)
    exchange = exchange(state, leg)

    if Map.has_key?(state.answers, exchange) do
      state
    else
      deadline = answer_deadline(state, received, mode)

      send(
        state.opts[:fallback],
        {:sipper_fallback, state.call, {:decline_needed, leg, exchange, offer, deadline}}
      )

      timer =
        Process.send_after(self(), {:answer_timeout, exchange}, deadline, abs: true)

      entry = %{
        arrival: System.unique_integer([:monotonic]),
        mode: mode,
        exchange: exchange,
        response: response,
        ref: ref,
        offer: offer,
        timer: timer,
        deadline: deadline
      }

      %{state | answers: Map.put(state.answers, exchange, entry)}
    end
  end

  @spec open_incoming(t(), term(), Message.t(), OfferAnswer.description(), integer()) :: t()
  defp open_incoming(state, key, request, offer, deadline) do
    leg = Message.from_tag(request)

    case incoming_policy(state, leg, request.method, deadline) do
      :offer ->
        x = Sipper.Exchange.new()
        pending = %{exchange: x, key: key, request: request, deadline: deadline}
        method = if request.method == "UPDATE", do: :update_response, else: :invite_response
        send(state.endpoint, {:decision_limit, self(), key, deadline})
        deliver_offer(state, {:offer, leg, x, method, offer, deadline})
        put_in(state.deadlines.inbound[x], pending)

      status ->
        negative_change(state, key, request, status)
    end
  end

  @spec incoming_policy(t(), binary(), binary(), integer()) :: :offer | integer()
  defp incoming_policy(state, leg, method, deadline) do
    cond do
      not Sipper.Call.may_send?(state.stop_ref, :accept) ->
        487

      System.monotonic_time(:millisecond) >= deadline ->
        change_timeout(method)

      state.phase == :confirmed and state.dialog.remote_tag == leg ->
        if busy?(state), do: 491, else: :offer

      state.phase == :calling and method == "UPDATE" ->
        incoming_early(state, leg, state.early[leg])

      true ->
        481
    end
  end

  @spec change_timeout(binary()) :: 504 | 488
  defp change_timeout("UPDATE"), do: 504
  defp change_timeout(_), do: 488

  @spec incoming_early(t(), binary(), early_leg() | nil) :: :offer | integer()
  defp incoming_early(state, leg, %{route: {:known, _}} = entry) do
    cond do
      entry[:lost] || entry[:cleanup] || entry[:premature] ->
        481

      state.offer != :delayed and entry[:stage] != :complete ->
        491

      true ->
        complete = entry[:stage] == :complete or match?({:answered, _}, entry[:prack_answer])

        Sipper.Update.early_offer(
          entry[:prack_answer] == :waiting,
          complete,
          early_locked?(state, leg, entry)
        )
    end
  end

  defp incoming_early(_, _, _), do: 481

  @spec deliver_offer(t(), tuple()) :: :ok
  defp deliver_offer(state, event) do
    case state.opts[:responder] do
      pid when is_pid(pid) and pid != state.owner ->
        send(pid, {:sipper_call, state.call, event})

      _ ->
        emit(state, event)
    end

    :ok
  end

  @spec negative_change(t(), term(), Message.t(), integer()) :: t()
  defp negative_change(state, key, request, status) do
    headers =
      if status == 500, do: [{"Retry-After", Integer.to_string(Enum.random(0..10))}], else: []

    Endpoint.respond(
      state.endpoint,
      key,
      Message.response(request, status, Message.reason_phrase(status), headers)
    )

    state
  catch
    :exit, _ -> state
  end

  @spec refuse_incoming(t(), integer()) :: t()
  defp refuse_incoming(state, status),
    do:
      Enum.reduce(state.deadlines.inbound, state, fn {_, p}, acc ->
        refuse_incoming(acc, p, status)
      end)

  @spec refuse_incoming(t(), inbound(), integer()) :: t()
  defp refuse_incoming(state, pending, status) do
    response = Message.response(pending.request, status, Message.reason_phrase(status))

    case Endpoint.respond(state.endpoint, pending.key, response) do
      {:ok, actual} -> close_incoming(state, pending, actual.status)
      _ -> fail_incoming(state, pending, Error.new(:transport, :negotiate))
    end
  catch
    :exit, _ -> fail_incoming(state, pending, Error.new(:ua_down, :negotiate))
  end

  @spec close_incoming(t(), inbound(), integer()) :: t()
  defp close_incoming(state, pending, status) do
    stage = if pending.request.method == "UPDATE", do: :update, else: :negotiate
    fail_incoming(state, pending, Error.new(:change_rejected, stage, status: status))
  end

  @spec resolve_update(t(), binary(), Sipper.Update.resolution()) :: t()
  defp resolve_update(%{dialog: %{remote_tag: leg}} = state, leg, result),
    do: update_in(state.committed, &Sipper.Update.local_body(&1, result))

  defp resolve_update(state, leg, result) do
    if Map.has_key?(state.early, leg),
      do: update_in(state.early[leg][:changed_body], &Sipper.Update.local_body(&1, result)),
      else: state
  end

  @spec fail_incoming(t(), inbound(), Error.t()) :: t()
  defp fail_incoming(state, pending, error) do
    state =
      if pending.request.method == "UPDATE",
        do: resolve_update(state, Message.from_tag(pending.request), :rejected),
        else: state

    emit(
      update_in(state.deadlines.inbound, &Map.delete(&1, pending.exchange)),
      {:change, Message.from_tag(pending.request), pending.exchange, {:failed, error}}
    )
  end

  @spec accept_incoming(t(), inbound(), {:ok, OfferAnswer.description()} | :error) ::
          {:reply, result(), t()}
  defp accept_incoming(state, _, :error),
    do: {:reply, {:error, Error.new(:invalid_option, :negotiate)}, state}

  defp accept_incoming(state, pending, {:ok, {mime, bytes} = body}) do
    response =
      Message.response(pending.request, 200, "OK", [{"Contact", "<#{state.opts[:contact]}>"}])
      |> Message.set_body(bytes, mime)

    case Endpoint.answer_change(
           state.endpoint,
           pending.key,
           response,
           pending.deadline,
           state.stop_ref
         ) do
      {:ok, target} ->
        leg = Message.from_tag(pending.request)
        state = update_in(state.deadlines.inbound, &Map.delete(&1, pending.exchange))

        next =
          if state.phase == :confirmed do
            apply_change(state, %{body: body}, :answered, target)
          else
            state = resolve_update(state, leg, {:answered, body})
            refresh_early(state, leg, pending.request)
          end

        {:reply, {:ok, :answered}, emit(next, {:change, leg, pending.exchange, :committed})}

      {:error, reason} ->
        {:reply, {:error, Error.new(reason, :negotiate)}, state}
    end
  end

  @spec early_result(t(), reference(), map(), term()) :: t()
  defp early_result(state, _, _, {:response, %{status: status}}) when status < 200, do: state

  defp early_result(state, ref, pending, {:response, %{status: status} = response})
       when status < 300 do
    answer = OfferAnswer.description(response)
    state = refresh_early(state, pending.leg, response)

    grant =
      case pending do
        %{timer_request: request} ->
          Sipper.SessionTimer.grant(state.session_timer, request, response)

        _ ->
          :off
      end

    state = early_grant(drop_pending(state, ref), pending.leg, grant, pending[:received])

    cond do
      grant == :invalid ->
        fail_early(state, ref, pending, Error.new(:interval_refused, :session))

      state.early[pending.leg][:lost] == true ->
        retire_early_update(state, ref, pending)

      pending.body == :none ->
        complete_early(state, ref, pending)

      answer == nil ->
        fail_early(state, ref, pending, Error.new(:missing_answer, :update))

      true ->
        state = resolve_update(state, pending.leg, {:answered, pending.body})

        state
        |> emit({:answer, pending.leg, pending.exchange, :final, answer})
        |> complete_early(ref, pending)
    end
  end

  defp early_result(
         state,
         ref,
         %{timer_request: request} = pending,
         {:response, %{status: 422} = response}
       ) do
    leg = pending.leg
    floor = Sipper.SessionTimer.dialog_floor(state.early[leg][:session_floor] || 0, response)
    state = put_in(state.early[leg][:session_floor], floor)
    count = pending[:timer_retries] || 0

    case Sipper.SessionTimer.retry(request, response, count) do
      {:ok, _} -> retry_early(state, ref, pending, count + 1)
      :error -> fail_early(state, ref, pending, Error.new(:change_rejected, :update, status: 422))
    end
  end

  defp early_result(
         state,
         ref,
         %{early_refresh: _, leg: leg} = pending,
         {:response, %{status: 491}}
       ) do
    session = state.early[leg].session
    wait = Enum.random(210..400) * 10
    state = drop_pending(state, ref)
    guard = System.monotonic_time(:millisecond) + wait
    state = put_in(state.early[leg][:glare_until], guard)

    if glare_retry?(session, pending, wait) do
      state
      |> put_in([Access.key(:early), leg, :session], remember_glare(session, pending))
      |> arm_early(leg, :refresh, wait)
    else
      retire_timer_leg(state, leg)
    end
  end

  defp early_result(state, ref, pending, {:response, %{status: 491}}) do
    guard = System.monotonic_time(:millisecond) + Enum.random(210..400) * 10
    state = put_in(state.early[pending.leg][:glare_until], guard)
    fail_early(state, ref, pending, Error.new(:glare, :update, status: 491))
  end

  defp early_result(state, ref, pending, {:response, %{status: status}}),
    do: fail_early(state, ref, pending, Error.new(:change_rejected, :update, status: status))

  defp early_result(state, ref, pending, {:timeout, reason}),
    do: fail_early(state, ref, pending, Error.new(timer_kind(reason), :update))

  defp early_result(state, ref, pending, _),
    do: fail_early(state, ref, pending, Error.new(:transport, :update))

  @spec retry_early(t(), reference(), map(), 1..2) :: t()
  defp retry_early(state, ref, pending, count) do
    {:known, dialog} = state.early[pending.leg].route

    operation =
      pending
      |> Map.take([:exchange, :write_deadline, :early_refresh, :auth_attempts, :rejected])
      |> Map.put(:timer_retries, count)

    current = drop_pending(state, ref)

    case send_update(current, pending.body, carry_sequence(current, dialog), operation) do
      {:reply, {:ok, _}, next} -> next
      {:reply, {:error, error}, next} -> fail_early(next, ref, pending, error)
    end
  end

  @spec refresh_early(t(), binary(), Message.t()) :: t()
  defp refresh_early(state, leg, message) do
    {:known, dialog} = state.early[leg].route
    old = dialog.remote_target

    target =
      OfferAnswer.refresh_target(
        old,
        Dialog.remote_target(message),
        SecureRoute.refresh_contact?(message)
      )

    commit_early_target(state, leg, dialog, target)
  end

  @spec commit_early_target(t(), binary(), Dialog.t(), binary()) :: t()
  defp commit_early_target(state, leg, dialog, target) do
    previous = Map.get(state.early[leg], :target_generation, 0)
    generation = OfferAnswer.target_generation(dialog.remote_target, target, previous)

    if generation == previous do
      state
    else
      entry =
        Map.merge(state.early[leg], %{
          route: {:known, %{dialog | remote_target: target}},
          target_generation: generation
        })

      # A fallback may be written after this INVITE has been replaced.
      state =
        case state.answers[entry.exchange] do
          %{prack_dialog: _} ->
            put_in(state.answers[entry.exchange].prack_dialog.remote_target, target)

          _ ->
            state
        end

      emit(put_in(state.early[leg], entry), {:target_changed, leg, generation})
    end
  end

  @spec complete_early(t(), reference(), map()) :: t()
  defp complete_early(state, ref, %{early_refresh: _}), do: drop_pending(state, ref)

  defp complete_early(state, ref, pending),
    do: emit(drop_pending(state, ref), {:change, pending.leg, pending.exchange, :committed})

  @spec fail_early(t(), reference(), map(), Error.t()) :: t()
  defp fail_early(state, ref, %{early_refresh: _, leg: leg}, _),
    do: state |> drop_pending(ref) |> retire_timer_leg(leg)

  defp fail_early(state, ref, pending, error) do
    state = resolve_update(state, pending.leg, :rejected)

    state =
      if Sipper.Update.disqualify?(error.kind, error.status) and
           state.early[pending.leg][:lost] != true do
        :ok = Endpoint.forget_dialog(state.endpoint, pending.update_dialog)
        put_in(state.early[pending.leg][:lost], true)
      else
        state
      end

    emit(drop_pending(state, ref), {:change, pending.leg, pending.exchange, {:failed, error}})
  end

  @spec select_commitment(t(), binary(), OfferAnswer.description()) :: t()
  defp select_commitment(state, leg, initial) do
    entry = state.early[leg] || %{}

    state =
      Enum.reduce(state.deadlines.inbound, state, fn {_, p}, acc ->
        if Message.from_tag(p.request) == leg, do: acc, else: refuse_incoming(acc, p, 487)
      end)

    state = put_in(state.deadlines.glare_until, entry[:glare_until])

    %{
      state
      | committed: entry[:changed_body] || initial,
        target_generation: entry[:target_generation] || 0
    }
  end

  @spec handle_change_response(reference(), map(), Message.t(), t()) :: t()
  defp handle_change_response(
         ref,
         %{kind: :reinvite} = pending,
         %{status: status} = response,
         state
       )
       when status < 200 do
    description = OfferAnswer.description(response)
    leg = state.dialog.remote_tag

    state =
      if MapSet.member?(pending.seen, status) do
        state
      else
        state
        |> put_in([Access.key(:pending), ref, :seen], MapSet.put(pending.seen, status))
        |> emit({:progress, Message.to_tag(response), status})
      end

    if OfferAnswer.delivery(pending.stage, :preview, description != nil) == :deliver do
      state =
        update_in(
          state.pending[ref],
          &Map.merge(&1, %{stage: :preview, description: description})
        )

      emit(state, {:answer, leg, pending.exchange, :preview, description})
    else
      record_difference(state, pending, description)
    end
  end

  defp handle_change_response(_, %{kind: :update}, %{status: status}, state) when status < 200,
    do: state

  defp handle_change_response(
         ref,
         %{timer_request: request} = pending,
         %{status: 422} = response,
         state
       ) do
    leg = state.dialog.remote_tag
    floor = Sipper.SessionTimer.dialog_floor(state.early[leg][:session_floor] || 0, response)
    state = put_in(state.early[leg][:session_floor], floor)
    count = pending[:timer_retries] || 0

    case Sipper.SessionTimer.retry(request, response, count) do
      {:ok, _} ->
        retry_change(state, ref, pending, count + 1)

      :error ->
        commit_failure(state, pending, Error.new(:interval_refused, :session, status: 422), ref)
    end
  end

  defp handle_change_response(ref, pending, %{status: 491}, state) do
    wait_ms = Enum.random(210..400) * 10
    state = put_in(state.deadlines.glare_until, System.monotonic_time(:millisecond) + wait_ms)
    commit_failure(state, pending, Error.new(:glare, stage(pending.kind), status: 491), ref)
  end

  defp handle_change_response(ref, pending, %{status: status} = response, state)
       when status in 200..299,
       do: complete_change(state, ref, pending, response, nil)

  defp handle_change_response(ref, pending, response, state) do
    kind = if pending.kind == :update, do: :change_rejected, else: :sip_final

    commit_failure(
      state,
      pending,
      Error.new(kind, stage(pending.kind), status: response.status),
      ref
    )
  end

  @spec retry_change(t(), reference(), map(), 1..2) :: t()
  defp retry_change(state, ref, pending, count) do
    operation =
      pending
      |> Map.take([
        :exchange,
        :write_deadline,
        :seen,
        :stage,
        :description,
        :refresh,
        :auth_attempts,
        :rejected
      ])
      |> Map.put(:timer_retries, count)

    current = drop_pending(state, ref)

    current =
      if pending[:refresh] do
        update_in(
          current.session,
          &%{&1 | retry_count: count, retry_context: retry_context(pending)}
        )
      else
        current
      end

    result =
      case pending.kind do
        :reinvite -> submit_change(current, pending.body, operation)
        :update -> send_update(current, pending.body, current.dialog, operation)
      end

    case result do
      {:reply, {:ok, _}, next} -> next
      {:reply, {:error, error}, next} -> commit_failure(next, pending, error, ref)
    end
  end

  @spec record_difference(t(), map(), OfferAnswer.description() | nil) :: t()
  defp record_difference(state, pending, copy) do
    if answer_mismatch?(pending, copy),
      do:
        update_in(state.early[state.dialog.remote_tag], fn entry ->
          Map.put(entry || %{exchange: pending.exchange}, :last_mismatch, pending.exchange)
        end),
      else: state
  end

  @spec complete_change(t(), reference(), map(), Message.t(), Dialog.t() | nil) :: t()
  defp complete_change(state, ref, pending, response, dialog) do
    grant =
      case pending do
        %{timer_request: request} ->
          Sipper.SessionTimer.grant(state.session_timer, request, response)

        _ ->
          :off
      end

    case grant do
      :invalid ->
        error = Error.new(:interval_refused, :session)
        target = if dialog, do: dialog.remote_target, else: update_target(state, response)

        next =
          state |> apply_change(pending, :missing, target) |> commit_failure(pending, error, ref)

        {:noreply, next} = send_bye(next, {:failed, error})
        next

      _ ->
        pending = Map.put(pending, :grant, grant)

        if dialog,
          do: acknowledged_change(state, ref, pending, response, dialog),
          else: handle_change_success(ref, pending, response, state)
    end
  end

  @spec update_target(t(), Message.t()) :: binary()
  defp update_target(state, response) do
    OfferAnswer.refresh_target(
      state.dialog.remote_target,
      Dialog.remote_target(response),
      SecureRoute.refresh_contact?(response)
    )
  end

  @spec acknowledged_change(t(), reference(), map(), Message.t(), Dialog.t()) :: t()
  defp acknowledged_change(state, ref, pending, response, dialog) do
    answer = OfferAnswer.description(response)
    leg = state.dialog.remote_tag

    case OfferAnswer.delivery(pending.stage, :final, answer != nil) do
      :missing ->
        error = Error.new(:missing_answer, :negotiate)

        next =
          state
          |> apply_change(pending, :missing, dialog.remote_target)
          |> commit_failure(pending, error, ref)

        {:noreply, next} = send_bye(next, {:failed, error})
        next

      delivery ->
        event =
          if delivery == :confirm,
            do: {:answer_confirmed, leg, pending.exchange, :final},
            else: {:answer, leg, pending.exchange, :final, answer}

        state
        |> record_difference(pending, answer)
        |> emit(event)
        |> apply_change(pending, :answered, dialog.remote_target)
        |> emit({:change, leg, pending.exchange, :committed})
        |> drop_pending(ref)
    end
  end

  @spec handle_change_success(reference(), map(), Message.t(), t()) :: t()
  defp handle_change_success(ref, %{kind: :update} = pending, response, state) do
    target = update_target(state, response)

    if pending.body == :none do
      state
      |> apply_change(pending, :missing, target)
      |> emit({:change, pending.leg, pending.exchange, :committed})
      |> install_session(pending.grant, pending[:received])
      |> drop_pending(ref)
    else
      case OfferAnswer.description(response) do
        nil ->
          error = Error.new(:missing_answer, :update)

          next =
            state
            |> apply_change(pending, :missing, target)
            |> commit_failure(pending, error, ref)

          {:noreply, next} = send_bye(next, {:failed, error})
          next

        answer ->
          state
          |> emit({:answer, pending.leg, pending.exchange, :final, answer})
          |> apply_change(pending, :answered, target)
          |> emit({:change, pending.leg, pending.exchange, :committed})
          |> install_session(pending.grant, pending[:received])
          |> drop_pending(ref)
      end
    end
  end

  @spec apply_change(t(), map(), OfferAnswer.change_result(), binary() | nil) :: t()
  defp apply_change(state, pending, result, contact) do
    old = state.dialog.remote_target
    {session, target} = OfferAnswer.change(result, state.committed, pending.body, old, contact)
    dialog = %{state.dialog | remote_target: target}

    generation = OfferAnswer.target_generation(old, target, state.target_generation)
    next = %{state | dialog: dialog, committed: session, target_generation: generation}

    if generation == state.target_generation,
      do: next,
      else: emit(next, {:target_changed, dialog.remote_tag, generation})
  end

  @spec lose_dialog(t()) :: t()
  defp lose_dialog(state) do
    :ok = Endpoint.forget_dialog(state.endpoint, state.dialog)
    state
  catch
    :exit, _ -> state
  end

  @spec commit_failure(t(), map(), Error.t(), reference()) :: t()
  defp commit_failure(state, %{refresh: _}, reason, ref),
    do: refresh_submission_error(drop_pending(state, ref), reason)

  defp commit_failure(state, %{kind: :reinvite} = pending, error, ref) do
    next =
      state
      |> apply_change(pending, :rejected, nil)
      |> emit({:change, state.dialog.remote_tag, pending.exchange, {:failed, error}})
      |> drop_pending(ref)

    if error.status in [408, 481],
      do: finish(lose_dialog(next), {:failed, error}, :final_acked),
      else: next
  end

  defp commit_failure(state, pending, error, ref) do
    next =
      state
      |> resolve_update(pending.leg, :rejected)
      |> emit({:change, pending.leg, pending.exchange, {:failed, error}})
      |> drop_pending(ref)

    if error.status in [408, 481],
      do: finish(lose_dialog(next), {:failed, error}, {:failed, error}),
      else: next
  end

  @spec prack_failed(t(), binary(), Error.t()) :: t()
  defp prack_failed(state, leg, error) do
    selected = state.dialog && state.dialog.remote_tag

    retired = get_in(state.early, [leg, :cleanup]) != nil or state.early[leg][:timer_cause] != nil

    case OfferAnswer.prack_failure(state.phase, selected, leg, retired) do
      :ignore ->
        state

      :cancel ->
        begin_cancel(state, {:failed, error})

      :bye ->
        {:noreply, state} = send_bye(state, {:failed, error})
        state
    end
  end

  @spec handle_refer_response(reference(), map(), Message.t(), t()) :: t()
  defp handle_refer_response(ref, _pending, response, state) do
    if response.status in [200, 202] do
      state = emit_transfer(state, :accepted)
      drop_pending(%{state | transfer: %{state.transfer | result: :accepted}}, ref)
    else
      error = Error.new(:sip_final, :refer, status: response.status)
      state = emit_transfer(state, {:ended, {:failed, error}})
      finish(state, {:failed, error}, :no_request, ref)
    end
  end

  @spec refresh_event(t(), reference(), map(), term(), boolean()) :: t()
  defp refresh_event(
         %{phase: :confirmed} = state,
         ref,
         %{accepted_refresh: true} = pending,
         {:invite_ack, response, {:ok, dialog}},
         _
       ) do
    if OfferAnswer.description(response) != nil do
      acknowledged_change(state, ref, pending, response, dialog)
    else
      state
      |> apply_change(pending, :missing, dialog.remote_target)
      |> drop_pending(ref)
      |> refresh_failed()
    end
  end

  defp refresh_event(%{phase: :confirmed} = state, ref, %{accepted_refresh: true}, _, _),
    do: refresh_failed(drop_pending(state, ref))

  defp refresh_event(state, ref, pending, {:provisional, response, _}, true),
    do: handle_change_response(ref, pending, response, state)

  defp refresh_event(state, ref, %{kind: :update} = pending, {:response, %{status: status}}, true)
       when status in [405, 501] do
    operation =
      Map.take(pending, [:refresh, :write_deadline, :timer_retries, :auth_attempts, :rejected])

    fallback_refresh(drop_pending(state, ref), status, operation)
  end

  defp refresh_event(state, ref, %{refresh: token} = pending, {:response, %{status: 491}}, _) do
    state = drop_pending(state, ref)

    if state.phase == :confirmed and state.session != nil and state.session.generation == token do
      retry_glare(state, pending)
    else
      state
    end
  end

  defp refresh_event(state, ref, pending, {:response, response}, current) do
    case Sipper.SessionTimer.refresh_result(current, response.status) do
      :ignore ->
        drop_pending(state, ref)

      :wait ->
        state

      :replace ->
        if is_nil(state.session) or
             Sipper.SessionTimer.timely?(pending.received, state.session.expires_at),
           do: replace_refresh(state, ref, pending, response),
           else: refresh_failed(drop_pending(state, ref))

      :retry ->
        handle_change_response(ref, pending, response, state)

      :fail ->
        refresh_failed(drop_pending(state, ref))
    end
  end

  defp refresh_event(state, ref, _, _, false), do: drop_pending(state, ref)
  defp refresh_event(state, ref, _, _, true), do: refresh_failed(drop_pending(state, ref))

  # RFC 3311 §5.3 and RFC 3261 §14.1. The local UA owns the Call-ID.
  @spec retry_glare(t(), map()) :: t()
  defp retry_glare(state, pending) do
    wait = Enum.random(210..400) * 10
    state = put_in(state.deadlines.glare_until, System.monotonic_time(:millisecond) + wait)

    if glare_retry?(state.session, pending, wait) do
      arm_session(%{state | session: remember_glare(state.session, pending)}, :refresh, wait)
    else
      refresh_failed(state)
    end
  end

  @spec glare_retry?(session(), map(), pos_integer()) :: boolean()
  defp glare_retry?(session, pending, wait) do
    room =
      session.clock.() + wait < session.expires_at and
        System.monotonic_time(:millisecond) + wait < pending.write_deadline

    Sipper.SessionTimer.retry_glare?(session.glare_retried, room)
  end

  @spec retry_context(map()) :: retry_context()
  defp retry_context(pending), do: Map.take(pending, [:exchange, :seen, :stage, :description])

  @spec remember_glare(session(), map()) :: session()
  defp remember_glare(session, pending) do
    %{
      session
      | glare_retried: true,
        retry_context: retry_context(pending),
        retry_count: pending[:timer_retries] || 0,
        auth_attempts: pending[:auth_attempts] || 0,
        rejected: pending[:rejected] || MapSet.new()
    }
  end

  @spec replace_refresh(t(), reference(), map(), Message.t()) :: t()
  defp replace_refresh(state, ref, pending, response) do
    next =
      state
      |> apply_change(pending, :missing, update_target(state, response))
      |> drop_pending(ref)

    case Sipper.SessionTimer.grant(state.session_timer, pending.timer_request, response) do
      :invalid -> refresh_failed(next)
      grant -> install_session(next, grant, pending.received)
    end
  end

  @spec refresh_submission_error(t(), Error.t()) :: t()
  defp refresh_submission_error(state, %{kind: kind}) when kind in [:busy, :expired_exchange],
    do: arm_session(state, :refresh, 100)

  defp refresh_submission_error(state, _), do: refresh_failed(state)

  @spec refresh_failed(t()) :: t()
  defp refresh_failed(state) do
    {:noreply, next} = send_bye(state, {:failed, Error.new(:refresh_failed, :session)})
    next
  end

  @spec handle_refer_notify(t(), Message.t(), boolean()) :: t()
  defp handle_refer_notify(%{transfer: nil} = state, _request, _terminal), do: state

  defp handle_refer_notify(state, request, terminal) do
    body = Message.body(request) || ""
    status = sipfrag_status(body)

    cond do
      status == nil ->
        state

      terminal ->
        result =
          if status in 200..299 do
            :succeeded
          else
            {:failed, Error.new(:sip_final, :refer, status: status)}
          end

        %{state | transfer: %{state.transfer | result: result}} |> emit_transfer({:ended, result})

      status >= 100 and status < 200 ->
        emit_transfer(state, {:progress, status})

      true ->
        state
    end
  end

  @spec sipfrag_status(binary()) :: integer() | nil
  defp sipfrag_status("SIP/2.0 " <> rest) do
    case Integer.parse(rest) do
      {status, _rest} when status in 100..699 -> status
      _other -> nil
    end
  end

  defp sipfrag_status(_body), do: nil

  # RFC 3261 §§13.2.2.4, 15.1.1. Seal every exchange before waiting on BYE.
  # A delayed primary reply or an already queued timer cannot reconnect it.
  @spec end_answer(t(), :setup_timeout | :ring_timeout) :: t()
  defp end_answer(state, cause) do
    state = abandon_answers(state, cause)

    Enum.reduce(state.answers, state, fn {key, entry}, acc ->
      if entry[:retrying] do
        acc
      else
        Process.cancel_timer(entry.timer)
        timeout_answer(%{acc | answers: Map.delete(acc.answers, key)}, entry)
      end
    end)
  end

  @spec timeout_answer(t(), answer_entry()) :: t()
  defp timeout_answer(state, %{prack: _} = answer),
    do: automatic_decline(state, answer, decline_body(answer[:fallback]))

  defp timeout_answer(state, %{offer: nil} = answer), do: automatic_decline(state, answer, nil)

  defp timeout_answer(state, answer) do
    case decline_body(answer[:fallback]) do
      {_, _} = body ->
        automatic_decline(state, answer, body)

      nil when answer.mode == :loser ->
        state =
          if answer[:retrying],
            do: state,
            else: private_answer_failure(state, answer, Error.new(:answer_unavailable, :ack))

        automatic_decline(state, answer, nil)

      nil ->
        error = Error.new(:answer_unavailable, :ack)
        cause = failure_cause(answer.mode, error)
        state = emit_ending(state, cause, {:error, error})
        state = drop_pending(state, answer.ref)
        state = if answer.mode == :candidate, do: release_losers(state), else: state
        automatic_decline(state, %{answer | mode: {:cancelled, cause}}, nil)
    end
  end

  @doc false
  @spec failure_cause(:candidate | {:cancelled, bye_cause()}, Error.t()) :: bye_cause()
  def failure_cause({:cancelled, cause}, _error), do: cause
  def failure_cause(:candidate, error), do: {:failed, error}

  @doc false
  @spec retry_ack?(integer(), integer()) :: boolean()
  def retry_ack?(now, deadline), do: now < deadline

  @doc false
  @spec decline_options({binary(), binary()} | nil) :: keyword()
  def decline_options(nil), do: []
  def decline_options({mime, bytes}), do: [content_type: mime, body: bytes]

  @spec automatic_decline(t(), answer_entry(), {binary(), binary()} | nil) :: t()
  defp automatic_decline(state, %{prack: _} = answer, body) do
    case decide_prack(state, answer, body, true) do
      {:reply, {:ok, _}, state} ->
        state

      {:reply, {:error, %Error{kind: kind}}, state} ->
        state = %{state | answers: Map.delete(state.answers, answer.exchange)}
        error = Error.new(SecureRoute.prack_failure(kind), :prack)

        fail_prack_write(state, answer, error)
    end
  end

  defp automatic_decline(state, answer, body) do
    opts = decline_options(body)

    case Endpoint.managed_ack(state.endpoint, state.invite_ref, answer.response, opts) do
      {:ok, %{dialog: dialog}} ->
        {:reply, _, state} = finish_answer(state, answer, body, true, dialog)
        state

      {:error, {:transport_error, _}} ->
        retry_decline(state, answer, Error.new(:ack_failed, :ack))

      {:error, _} ->
        failed_decline(state, answer, Error.new(:ack_failed, :ack))
    end
  end

  @spec record_prack_failure(t(), answer_entry(), Error.t()) :: t()
  defp record_prack_failure(state, answer, error) do
    case answer[:bye_after] do
      {_, {:cancelled, cause}} -> emit_ending(state, cause, {:error, error})
      _ -> report_private_failure(state, error)
    end
  end

  @spec fail_prack_write(t(), answer_entry(), Error.t()) :: t()
  defp fail_prack_write(state, %{mode: :loser} = answer, error) do
    state |> record_prack_failure(answer, error) |> resume_bye(answer) |> arm_retirement()
  end

  defp fail_prack_write(state, _, error) do
    cause = prack_cause(state, {:failed, error})
    begin_cancel(emit_ending(state, cause, {:error, error}), cause)
  end

  @spec prack_cause(t(), bye_cause()) :: bye_cause()
  defp prack_cause(%{deadlines: %{limit: {deadline, cause}}} = state, fallback) do
    if Endpoint.commit_allowed?(System.monotonic_time(:millisecond), deadline),
      do: fallback,
      else: expiry_cause(state, cause)
  end

  defp prack_cause(_, fallback) do
    fallback
  end

  @spec retry_decline(t(), answer_entry(), Error.t()) :: t()
  defp retry_decline(state, answer, error) do
    now = System.monotonic_time(:millisecond)

    if retry_ack?(now, answer.deadline) do
      if answer.timer, do: Process.cancel_timer(answer.timer)

      timer =
        Process.send_after(
          self(),
          {:answer_timeout, answer.exchange},
          min(200, answer.deadline - now)
        )

      entry = Map.put(%{answer | timer: timer}, :retrying, true)
      retain_decline(state, entry, error)
    else
      failed_decline(state, answer, error)
    end
  end

  @doc false
  @spec retry_cause(:candidate | {:cancelled, bye_cause()}) :: bye_cause()
  def retry_cause(:candidate), do: :media_failed
  def retry_cause({:cancelled, cause}), do: cause

  @spec retain_decline(t(), answer_entry(), Error.t()) :: t()
  defp retain_decline(state, %{mode: :loser} = answer, _error) do
    put_in(state.answers[answer.exchange], answer)
  end

  defp retain_decline(state, answer, _error) do
    cause = retry_cause(answer.mode)
    state = state |> emit_ending(cause) |> drop_pending(answer.ref)

    state = %{
      state
      | phase: :ending,
        cancel_cause: cause,
        answers: Map.delete(state.answers, answer.exchange)
    }

    state = if answer.mode == :candidate, do: release_losers(state), else: state
    put_in(state.answers[answer.exchange], %{answer | mode: {:cancelled, cause}})
  end

  @spec private_answer_failure(t(), answer_entry(), Error.t()) :: t()
  defp private_answer_failure(state, answer, error) do
    leg = Message.to_tag(answer.response)
    state = report_private_failure(state, error)

    case state.early[leg] do
      %{cleanup: _} -> put_in(state.early[leg][:answer_failure], {:unconfirmed, error})
      _ -> state
    end
  end

  @spec failed_decline(t(), answer_entry(), Error.t()) :: t()
  defp failed_decline(state, %{mode: :loser, exchange: key} = answer, error) do
    state = %{state | answers: Map.delete(state.answers, key)}
    state |> private_answer_failure(answer, error) |> arm_retirement()
  end

  defp failed_decline(state, answer, error) do
    state = %{state | answers: Map.delete(state.answers, answer.exchange)}
    state = state |> drop_pending(answer.ref) |> release_losers()
    finish(state, failure_cause(answer.mode, error), {:unconfirmed, error})
  end

  @spec report_private_failure(t(), Error.t()) :: t()
  defp report_private_failure(state, error) do
    send(
      state.account,
      {:private_failure, state.call.ref, self(), error.stage, error.kind, error.status}
    )

    state
  end

  @spec missing_offer_ack(t(), Message.t(), :loser | {:cancelled, bye_cause()}) :: t()
  defp missing_offer_ack(state, response, mode) do
    state = if mode == :loser, do: state, else: release_losers(state)

    entry = %{
      arrival: System.unique_integer([:monotonic]),
      mode: mode,
      exchange: make_ref(),
      response: response,
      ref: state.invite_ref,
      offer: nil,
      timer: nil,
      deadline: System.monotonic_time(:millisecond) + @answer_timeout
    }

    automatic_decline(state, entry, nil)
  end

  @doc false
  @spec decline_body({{binary(), binary()}, true} | nil) :: {binary(), binary()} | nil
  def decline_body({body, true}), do: body
  def decline_body(nil), do: nil

  # RFC 3261 §17.1.2.2 and RFC 4320 §4.1. Trying is never a final.
  @doc false
  @spec bye_final?(100..699) :: boolean()
  def bye_final?(status), do: status >= 200

  @spec bye_disposition(200..699, :retried | :unchallenged) :: cleanup()
  defp bye_disposition(status, auth) do
    case OfferAnswer.bye_result(status, auth) do
      :failed -> {:failed, Error.new(:sip_final, :bye, status: status)}
      disposition -> disposition
    end
  end

  @spec send_bye(t(), bye_cause()) :: {:noreply, t()}
  defp send_bye(state, cause) do
    state = refuse_incoming(state, 487)
    state = emit_ending(state, cause)

    case Endpoint.managed_bye(state.endpoint, state.dialog, cleanup_options(state)) do
      {:error, :peer_ended} ->
        {:noreply, finish(state, :remote, :remote_bye)}

      {:ok, ref} ->
        state = %{state | phase: :ending, cancel_cause: cause}

        state = %{
          state
          | pending: Map.put(state.pending, ref, %{kind: :bye, auth: :unchallenged})
        }

        {:noreply, state}

      {:error, _reason} = failure ->
        {:noreply, finish(state, cause, transport_cleanup(:bye, private_bye_error(failure)))}
    end
  catch
    :exit, _ -> {:noreply, finish(state, cause, {:unconfirmed, Error.new(:ua_down, :bye)})}
  end

  @spec clear_early_timers(t()) :: t()
  defp clear_early_timers(state) do
    early =
      Map.new(state.early, fn {leg, entry} ->
        cancel_session(entry[:session])
        {leg, Map.delete(entry, :session)}
      end)

    %{state | early: early}
  end

  @spec early_grant(t(), binary(), Sipper.SessionTimer.grant(), integer() | nil) :: t()
  defp early_grant(%{phase: :calling} = state, leg, grant, received) do
    entry = state.early[leg]
    prior = entry[:session]
    cancel_session(prior)

    cond do
      entry[:lost] == true or entry[:final_received] != nil ->
        state

      prior != nil and received >= prior.expires_at ->
        retire_timer_leg(state, leg)

      grant == :off ->
        put_in(state.early[leg], Map.delete(entry, :session))

      grant == :invalid ->
        mark_timer_lost(state, leg, {:failed, Error.new(:interval_refused, :session)})

      true ->
        {interval, role} = grant
        timer = new_session(interval, role, received)
        next = put_in(state.early[leg][:session], timer) |> arm_early(leg, :session_expiry, 0)
        if role == :local, do: arm_early(next, leg, :refresh, 0), else: next
    end
  end

  defp early_grant(state, _, _, _), do: state

  @spec arm_early(t(), binary(), Sipper.SessionTimer.tick(), non_neg_integer()) :: t()
  defp arm_early(state, leg, event, minimum) do
    session = state.early[leg].session
    if timer = session.timers[event], do: Process.cancel_timer(timer)
    delay = max(minimum, Sipper.SessionTimer.due_at(session, event) - session.clock.())

    timer =
      Process.send_after(
        self(),
        {:early_tick, leg, event, session.generation},
        min(4_294_967_295, delay)
      )

    put_in(state.early[leg][:session][:timers][event], timer)
  end

  @spec check_early_deadline(t(), binary(), integer()) :: t()
  defp check_early_deadline(state, leg, received) do
    case state.early[leg][:session] do
      %{expires_at: deadline} when received >= deadline ->
        mark_timer_lost(state, leg, timer_cause(state.early[leg]))

      _ ->
        state
    end
  end

  @spec timer_cause(early_leg()) :: bye_cause()
  defp timer_cause(%{session: %{role: :remote}}), do: :session_expired
  defp timer_cause(_), do: {:failed, Error.new(:refresh_failed, :session)}

  @spec record_timer_failure(early_leg(), bye_cause()) :: early_leg()
  defp record_timer_failure(entry, cause),
    do: Map.put_new(entry, :timer_cause, {System.unique_integer([:monotonic]), cause})

  @spec mark_timer_lost(t(), binary(), bye_cause()) :: t()
  defp mark_timer_lost(state, leg, cause) do
    entry = state.early[leg]
    cancel_session(entry[:session])

    entry =
      entry
      |> Map.delete(:session)
      |> Map.put(:lost, true)
      |> record_timer_failure(cause)

    state = put_in(state.early[leg], entry)

    Enum.reduce(state.pending, state, fn
      {ref, %{kind: :update, leg: ^leg, early_generation: gen} = pending}, acc
      when gen == {state.invite_ref, state.invite_cseq} ->
        retire_early_update(acc, ref, pending)

      _, acc ->
        acc
    end)
  end

  @spec retire_early_update(t(), reference(), map()) :: t()
  defp retire_early_update(state, ref, %{early_refresh: _}), do: drop_pending(state, ref)

  defp retire_early_update(state, ref, pending) do
    error = Error.new(:refresh_failed, :session)
    emit(drop_pending(state, ref), {:change, pending.leg, pending.exchange, {:failed, error}})
  end

  @spec retire_timer_leg(t(), binary()) :: t()
  defp retire_timer_leg(state, leg),
    do: retire_timer_leg(state, leg, timer_cause(state.early[leg]))

  @spec retire_timer_leg(t(), binary(), bye_cause()) :: t()
  defp retire_timer_leg(state, leg, cause) do
    entry = state.early[leg]
    cancel_session(entry[:session])

    if match?({:known, _}, entry[:route]) do
      {:known, dialog} = entry.route
      :ok = Endpoint.forget_dialog(state.endpoint, dialog)
    end

    mark_timer_lost(state, leg, cause)
  end

  @spec early_tick(t(), binary(), Sipper.SessionTimer.tick()) :: t()
  defp early_tick(state, leg, event) do
    entry = state.early[leg]
    session = entry.session
    now = session.clock.()

    cond do
      now >= Sipper.SessionTimer.due_at(session, :session_expiry) -> retire_timer_leg(state, leg)
      now < Sipper.SessionTimer.due_at(session, event) -> arm_early(state, leg, event, 0)
      session.role != :local -> state
      early_admission(state, leg, entry) != :ok -> arm_early(state, leg, event, 100)
      true -> send_early_refresh(state, leg, session)
    end
  end

  @spec send_early_refresh(t(), binary(), session()) :: t()
  defp send_early_refresh(state, leg, session) do
    {:known, dialog} = state.early[leg].route
    limit = min(invite_write_deadline(state) || session.expires_at, session.expires_at)

    operation =
      Map.merge(session.retry_context, %{
        early_refresh: session.generation,
        write_deadline: limit,
        timer_retries: session.retry_count,
        auth_attempts: session.auth_attempts,
        rejected: session.rejected
      })

    case send_update(state, :none, carry_sequence(state, dialog), operation) do
      {:reply, {:ok, _}, next} ->
        next

      {:reply, {:error, %{kind: kind}}, next} when kind in [:busy, :expired_exchange] ->
        arm_early(next, leg, :refresh, 100)

      {:reply, _, next} ->
        retire_timer_leg(next, leg)
    end
  end

  @spec start_session(t(), Message.t()) :: t()
  defp start_session(state, response) do
    state = clear_early_timers(state)
    entry = state.early[Message.to_tag(response)]

    {grant, received} =
      entry[:ack_grant] ||
        {Sipper.SessionTimer.grant(state.session_timer, state.invite, response),
         entry[:final_received]}

    install_session(state, grant, received)
  end

  @spec install_session(t(), :off | {pos_integer(), session_role()}, integer() | nil) :: t()
  defp install_session(%{dialog: %{remote_tag: leg}} = state, grant, received) do
    if state.early[leg][:through_ack],
      do: state,
      else: publish_session(state, grant, received)
  end

  @spec publish_session(t(), :off | {pos_integer(), session_role()}, integer() | nil) :: t()
  defp publish_session(%{session: %{expires_at: deadline, role: role}} = state, _, received)
       when is_integer(received) and received >= deadline,
       do: expire_session(state, role)

  defp publish_session(%{session: nil} = state, :off, _), do: state

  defp publish_session(state, :off, _) do
    cancel_session(state.session)
    emit(%{state | session: nil}, {:session, :disabled})
  end

  defp publish_session(state, {interval, role}, received) do
    cancel_session(state.session)

    session = new_session(interval, role, received)

    next =
      %{state | session: session}
      |> emit({:session, role, interval, session.expires_at})
      |> arm_session(:session_expiry)

    if role == :local, do: arm_session(next, :refresh), else: next
  end

  @spec new_session(pos_integer(), session_role(), integer()) :: session()
  defp new_session(interval, role, received) do
    %{
      interval: interval,
      role: role,
      expires_at: received + interval * 1000,
      generation: make_ref(),
      clock: &session_now/0,
      retry_count: 0,
      glare_retried: false,
      retry_context: %{},
      auth_attempts: 0,
      rejected: MapSet.new(),
      fallback: false,
      timers: %{}
    }
  end

  @spec session_now() :: integer()
  defp session_now, do: System.monotonic_time(:millisecond)

  @spec cancel_session(session() | nil) :: :ok
  defp cancel_session(nil), do: :ok

  defp cancel_session(session),
    do: Enum.each(session.timers, fn {_, timer} -> Process.cancel_timer(timer) end)

  @spec arm_session(t(), Sipper.SessionTimer.tick(), non_neg_integer()) :: t()
  defp arm_session(state, event, minimum \\ 0) do
    session = state.session
    if timer = session.timers[event], do: Process.cancel_timer(timer)
    delay = max(minimum, Sipper.SessionTimer.due_at(session, event) - session.clock.())
    timer = Process.send_after(self(), {event, session.generation}, min(4_294_967_295, delay))
    put_in(state.session.timers[event], timer)
  end

  @spec session_tick(t(), Sipper.SessionTimer.tick()) :: t()
  defp session_tick(%{session: session} = state, event) do
    now = session.clock.()

    cond do
      now >= Sipper.SessionTimer.due_at(session, :session_expiry) ->
        expire_session(state, session.role)

      event == :refresh and session.role != :local ->
        state

      now < Sipper.SessionTimer.due_at(session, event) ->
        arm_session(state, event)

      Enum.any?(state.pending, fn {_, p} -> p[:refresh] == session.generation end) ->
        state

      busy?(state) or glare_wait?(state.deadlines.glare_until) ->
        arm_session(state, :refresh, 100)

      true ->
        start_refresh(state)
    end
  end

  @spec expire_session(t(), session_role()) :: t()
  defp expire_session(state, :local), do: refresh_failed(state)

  defp expire_session(state, :remote) do
    {:noreply, next} = send_bye(state, :session_expired)
    next
  end

  @spec start_refresh(t()) :: t()
  defp start_refresh(state) do
    operation = %{
      refresh: state.session.generation,
      write_deadline: state.session.expires_at,
      timer_retries: state.session.retry_count,
      auth_attempts: state.session.auth_attempts,
      rejected: state.session.rejected
    }

    operation = Map.merge(operation, state.session.retry_context)

    if state.peer_support.update and state.opts[:update] == true and not state.session.fallback do
      send_update(state, :none, state.dialog, operation) |> refresh_submission()
    else
      fallback_refresh(state, :unavailable, operation)
    end
  end

  @spec fallback_refresh(t(), :unavailable | integer(), map()) :: t()
  defp fallback_refresh(state, reason, operation) do
    reuse = state.session_timer[:reuse_local_offer] == true and is_tuple(state.committed)

    case Sipper.SessionTimer.method(reason, reuse) do
      :reinvite ->
        state = put_in(state.session.fallback, true)
        submit_change(state, state.committed, operation) |> refresh_submission()

      :fail ->
        refresh_failed(state)
    end
  end

  @spec refresh_submission({:reply, result(), t()}) :: t()
  defp refresh_submission({:reply, {:ok, _}, next}), do: next

  defp refresh_submission({:reply, {:error, error}, next}) do
    refresh_submission_error(next, error)
  end

  @spec body(Message.t()) :: {binary(), binary()} | nil
  defp body(response) do
    case Message.body(response) do
      nil -> nil
      "" -> nil
      bytes -> {Message.get(response, "Content-Type") || "application/sdp", bytes}
    end
  end

  @spec exchange(t(), binary()) :: reference()
  defp exchange(state, leg) do
    Map.get(state.early, leg, %{exchange: make_ref()}).exchange
  end

  @spec early_dialog(t(), Message.t(), Message.t()) :: Dialog.t()
  defp early_dialog(state, invite, response) do
    known = get_in(state.early, [Message.to_tag(response), :route]) || :new
    dialog = Dialog.from_response(invite, response)

    current =
      if state.opts[:tls_route] && !SecureRoute.single_contact?(response),
        do: %{dialog | remote_target: nil},
        else: dialog

    OfferAnswer.early_route(known, current)
  end

  # Actor commands go straight to this worker. The account may still be
  # waiting to forward the owner's DOWN when a reply or timer arrives.
  @spec check_answerers(t()) :: t()
  # During failover the setup wait owns termination. Only private
  # decisions remain and there is no active transaction to CANCEL.
  defp check_answerers(%{phase: :calling, invite_ref: nil} = state), do: state

  defp check_answerers(%{phase: :answering} = state) do
    cond do
      not Process.alive?(state.owner) -> abandon_answers(state, :owner_down)
      not Process.alive?(state.opts[:responder]) -> abandon_answers(state, :media_failed)
      true -> state
    end
  end

  defp check_answerers(%{phase: :calling, answers: answers} = state) when map_size(answers) > 0 do
    cond do
      not Process.alive?(state.owner) -> begin_cancel(state, :owner_down)
      not Process.alive?(state.opts[:responder]) -> begin_cancel(state, :media_failed)
      true -> state
    end
  end

  defp check_answerers(state), do: state

  # A 2xx is already in hand. Retain one visible BYE disposition and
  # keep every other dialog private, including replies still in flight.
  @spec abandon_answers(t(), bye_cause()) :: t()
  defp abandon_answers(state, cause) do
    {key, answer} =
      state.answers
      |> Enum.filter(fn {_, entry} ->
        OfferAnswer.visible_cleanup?(Map.has_key?(entry, :prack), entry.mode)
      end)
      |> Enum.min_by(fn {_, entry} -> entry.arrival end)

    state = state |> cancel_deadlines() |> emit_ending(cause) |> drop_pending(answer.ref)

    state = %{
      state
      | phase: :ending,
        cancel_cause: cause,
        answers: Map.delete(state.answers, key)
    }

    state = release_losers(state)
    answer = %{answer | mode: {:cancelled, cause}}
    state = put_in(state.answers[key], answer)

    if Map.has_key?(answer, :fallback), do: timeout_answer(state, answer), else: state
  end

  @spec process_loss(:account | :owner | :responder, t()) ::
          {:noreply, t()} | {:stop, :normal, t()}
  defp process_loss(source, state) do
    state = if source == :responder, do: check_answerers(state), else: state

    case CallCancellation.loss(source, state.phase) do
      :stop -> stop_without_endpoint(state)
      :keep -> {:noreply, state}
      :decline when source == :responder -> {:noreply, check_answerers(state)}
      :decline -> {:noreply, abandon_answers(state, :owner_down)}
      :bye -> send_bye(state, :owner_down)
      :cancel -> {:noreply, begin_cancel(state, :owner_down)}
    end
  catch
    # Owner and account can disappear together during cleanup.
    :exit, _reason -> stop_without_endpoint(state)
  end

  # RFC 6026 §8.4. The endpoint owns both replay and unsent answers.
  @doc false
  @spec ack_lost?(invite_window(), boolean()) :: boolean()
  def ack_lost?(:open, _), do: true
  def ack_lost?(_, pending), do: pending

  @doc false
  @spec answer_method(boolean()) :: :ack | :prack
  def answer_method(true), do: :prack
  def answer_method(false), do: :ack

  @spec stop_without_endpoint(t()) :: {:stop, :normal, t()}
  defp stop_without_endpoint(state) do
    methods =
      Enum.map(state.answers, fn {_, entry} -> answer_method(Map.has_key?(entry, :prack)) end)

    if ack_lost?(state.invite_window, :ack in methods) do
      report_private_failure(state, Error.new(:ack_failed, :ack))
    end

    if :prack in methods or Enum.any?(state.pending, fn {_, op} -> op.kind == :prack end) do
      report_private_failure(state, Error.new(:prack_failed, :prack))
    end

    if Enum.any?(state.pending, fn {_, op} -> op.kind == :fork_bye end) do
      report_private_failure(state, Error.new(:transport, :bye))
    end

    stage =
      cond do
        state.dialog != nil -> :bye
        state.phase == :ending -> :cancel
        true -> :invite
      end

    error = Error.new(:ua_down, stage)
    {:stop, :normal, finish(state, {:failed, error}, {:unconfirmed, error})}
  end

  @spec normalize_answer(term()) :: {:ok, {binary(), binary()}} | :error
  defp normalize_answer({content_type, bytes})
       when is_binary(content_type) and is_binary(bytes) and bytes != "" do
    if CallContentType.valid?(content_type), do: {:ok, {content_type, bytes}}, else: :error
  end

  defp normalize_answer({:decline, {content_type, bytes}})
       when is_binary(content_type) and is_binary(bytes) and bytes != "" do
    if CallContentType.valid?(content_type), do: {:ok, {content_type, bytes}}, else: :error
  end

  defp normalize_answer({:decline, bytes}) when is_binary(bytes) and bytes != "",
    do: {:ok, {"application/sdp", bytes}}

  defp normalize_answer(bytes) when is_binary(bytes) and bytes != "",
    do: {:ok, {"application/sdp", bytes}}

  defp normalize_answer(_body), do: :error

  @spec publish_dialog(t()) :: :ok
  defp publish_dialog(state) do
    if state.opts[:transfer] == true and is_pid(state.account) do
      send(
        state.account,
        {:refer_dialog, state.call.ref, state.stop_ref, state.dialog, state.opts[:contact],
         state.endpoint, state.opts[:formation_guard]}
      )
    end

    :ok
  end

  @spec emit(t(), term()) :: t()
  defp emit(state, event) do
    if match?({:connected, _}, event), do: publish_dialog(state)

    if is_pid(state.account) and is_reference(state.stop_ref) do
      send(state.account, {:flow_event, state.call.ref, state.stop_ref, event})
    else
      send(state.account || state.owner, {:sipper_call, state.call, event})
    end

    state
  end

  @spec notify_call_id(t(), Message.t()) :: t()
  defp notify_call_id(%{account: nil} = state, _response), do: state

  defp notify_call_id(state, response) do
    send(state.account, {:flow_call_id, state.call.ref, Message.call_id(response)})
    state
  end

  @spec emit_transfer(t(), term()) :: t()
  defp emit_transfer(state, event), do: emit(state, {:transfer, event})

  @spec selection_cause(t()) :: bye_cause()
  defp selection_cause(state) do
    case blocked_error(state) do
      nil -> first_timer_failure(state) || {:failed, selection_error(state)}
      error -> {:failed, error}
    end
  end

  @spec first_timer_failure(t()) :: bye_cause() | nil
  defp first_timer_failure(state) do
    failures = for {_, %{timer_cause: failure}} <- state.early, do: failure

    case Enum.min(failures, fn -> nil end) do
      nil -> nil
      {_, cause} -> cause
    end
  end

  @spec selection_error(t()) :: Error.t()
  defp selection_error(state) do
    case exhaustion(state, :missing_answer) do
      :interval_refused -> Error.new(:interval_refused, :session)
      :missing_answer -> Error.new(:missing_answer, :invite)
    end
  end

  @spec exhaustion(t(), atom()) :: atom()
  defp exhaustion(state, reason) do
    refused =
      state.phase == :calling and
        Enum.any?(state.early, fn {_, entry} -> entry[:refused_timer] == true end)

    Sipper.SessionTimer.exhaustion(refused, reason)
  end

  @spec blocked_error(t()) :: Error.t() | nil
  defp blocked_error(state),
    do: Enum.find_value(state.early, fn {_, entry} -> entry[:blocked_ack] end)

  @spec no_winner_cleanup(t()) :: cleanup()
  defp no_winner_cleanup(state) do
    Enum.reduce(state.early, nil, fn
      {_, %{cleanup: outcome} = leg}, acc ->
        OfferAnswer.combine_cleanup(
          acc,
          OfferAnswer.combine_cleanup(leg[:answer_failure], outcome)
        )

      _, acc ->
        acc
    end) || {:unconfirmed, Error.new(:drain_incomplete, :bye)}
  end

  @spec begin_cancel(t(), CallCancellation.cause()) :: t()
  defp begin_cancel(%{invite_window: :open, phase: :calling} = state, cause) do
    finish(release_losers(state), cause, no_winner_cleanup(state), state.invite_ref)
  end

  defp begin_cancel(state, cause) do
    state = state |> cancel_deadlines() |> emit_ending(cause)
    state = release_losers(%{state | phase: :ending, cancel_cause: cause})
    continue_cancel(state)
  end

  # RFC 3261 §9.1. Timer B still bounds Calling. Once CANCEL is sent,
  # bound waiting for the INVITE final even if CANCEL itself gets a 200.
  @spec continue_cancel(t()) :: t()
  defp continue_cancel(state) do
    case Endpoint.prepare_cancel(state.endpoint, state.invite_ref) do
      :final ->
        state

      {:ok, phase, t1} ->
        phase = if state.cancel_timer, do: :cancelling, else: phase

        case CallCancellation.step(phase, :stop, state.cancel_cause) do
          {:wait, _cause} ->
            state

          {:cancel, _cause} ->
            send_cancel(state, t1)
        end
    end
  end

  @spec send_cancel(t(), pos_integer()) :: t()
  defp send_cancel(state, t1) do
    case Endpoint.managed_cancel(state.endpoint, state.invite_ref) do
      {:error, :final_response_received} -> state
      _result -> %{state | cancel_timer: :erlang.start_timer(64 * t1, self(), :cancel_bound)}
    end
  end

  @spec cancelled_response(t(), reference(), Message.t(), invite_ack() | :not_applicable) :: t()
  defp cancelled_response(state, _ref, %{status: status} = response, _ack) when status < 200 do
    leg = Message.to_tag(response)

    state =
      case reliability(state, response, leg) do
        {:gap, _} -> state
        :incompatible -> state
        :discard -> state
        :preview -> remember_route(state, leg, response)
        n -> state |> remember_route(leg, response) |> reliable_progress(response, leg, n)
      end

    continue_cancel(state)
  end

  defp cancelled_response(state, ref, response, ack) do
    event =
      cond do
        response.status < 300 -> :success
        response.status == 487 -> :terminated
        true -> :refused
      end

    phase = if state.cancel_timer, do: :cancelling, else: :calling
    state = retire_cancel_timer(state)

    case CallCancellation.step(phase, event, state.cancel_cause) do
      {:ack_bye, cause} ->
        cancelled_success(drop_pending(state, ref), response, ack, cause)

      {cleanup, cause} ->
        finish(state, cause, cleanup, ref)
    end
  end

  @spec cancelled_success(t(), Message.t(), invite_ack() | :not_applicable, bye_cause()) :: t()
  defp cancelled_success(state, response, {:deferred, received}, cause) do
    case body(response) do
      nil ->
        missing_offer_ack(state, response, {:cancelled, cause})

      offer ->
        register_late_answer(
          state,
          state.invite_ref,
          response,
          received,
          offer,
          {:cancelled, cause}
        )
    end
  end

  defp cancelled_success(state, _response, {:ok, dialog}, cause) do
    {:noreply, state} = send_bye(%{state | dialog: carry_sequence(state, dialog)}, cause)
    state
  end

  defp cancelled_success(state, response, _failure, cause) do
    state = finish(state, cause, {:unconfirmed, Error.new(:ack_failed, :ack)})
    put_in(state.ending[:failed_leg], Message.to_tag(response))
  end

  @spec retire_cancel_timer(t()) :: t()
  defp retire_cancel_timer(state) do
    if state.cancel_timer, do: Process.cancel_timer(state.cancel_timer)
    %{state | cancel_timer: nil}
  end

  @spec cancel_deadlines(t()) :: t()
  defp cancel_deadlines(state) do
    state = clear_early_timers(state)
    if state.deadlines.setup_timer, do: Process.cancel_timer(state.deadlines.setup_timer)
    if state.deadlines.ring_timer, do: Process.cancel_timer(state.deadlines.ring_timer)
    %{state | deadlines: %{state.deadlines | limit: nil, setup_timer: nil, ring_timer: nil}}
  end

  # RFC 3261 §13.2.2.4. New forks remain possible through the initial
  # INVITE's Timer M. Each losing leg has an independent BYE transaction.
  @doc false
  @spec answer_role(pid(), pid() | nil, pid() | nil, pid(), boolean()) ::
          :primary | :fallback | :reject
  def answer_role(caller, responder, fallback, owner, decline?) do
    cond do
      caller == fallback ->
        if decline?, do: :fallback, else: :reject

      caller == responder ->
        :primary

      responder == nil ->
        if caller == owner, do: :primary, else: :reject

      true ->
        :reject
    end
  end

  @doc false
  @spec reserve_action(boolean(), boolean()) :: :reserve | :reject | :too_large
  def reserve_action(true, _), do: :reject
  def reserve_action(false, false), do: :too_large
  def reserve_action(false, true), do: :reserve

  @doc false
  @spec answer_eligible?(integer(), integer(), pos_integer()) :: boolean()
  def answer_eligible?(now, deadline, t1), do: now < deadline - t1

  @spec primary_open?(t(), answer_entry()) :: boolean()
  defp primary_open?(state, answer),
    do:
      Call.may_send?(state.stop_ref, :accept) and
        answer_eligible?(System.monotonic_time(:millisecond), answer.deadline, state.opts[:t1])

  @doc false
  @spec earlier(integer(), integer()) :: integer()
  def earlier(a, b), do: if(a < b, do: a, else: b)

  # RFC 3261 §13.2.2.4. This local estimate cannot know the peer's T1.
  @spec answer_deadline(t(), integer(), answer_mode()) :: integer()
  defp answer_deadline(state, received, mode) do
    limit = earlier(31_500, 63 * state.opts[:t1])
    bound = received + earlier(limit, Keyword.get(state.opts, :answer_timeout, @answer_timeout))

    case {mode, state.deadlines.limit} do
      {:candidate, {deadline, _}} -> earlier(bound, deadline)
      _ -> bound
    end
  end

  @doc false
  @spec retirement_action(phase(), invite_window(), boolean()) :: :keep | :retire
  def retirement_action(:ended, :closed, false), do: :retire
  def retirement_action(_, _, _), do: :keep

  @spec arm_retirement(t()) :: t()
  defp arm_retirement(state) do
    pending_private? =
      Enum.any?(state.pending, fn {_, op} ->
        op.kind in [:fork_bye, :prack]
      end)

    outstanding? =
      pending_private? or map_size(state.answers) > 0 or
        map_size(state.deadlines.server_windows) > 0 or
        MapSet.size(state.deadlines.client_windows) > 0

    if retirement_action(state.phase, state.invite_window, outstanding?) == :retire,
      do: send(self(), :retire)

    state
  end

  @spec close_flow(t()) :: t()
  defp close_flow(%{phase: :confirmed} = state) do
    {:noreply, state} = send_bye(state, :closing)
    state
  catch
    :exit, _reason -> finish(state, :closing, {:unconfirmed, Error.new(:ua_down, :bye)})
  end

  defp close_flow(%{phase: :answering} = state), do: abandon_answers(state, :closing)

  defp close_flow(state), do: begin_cancel(state, :closing)

  # A successful BYE or a crossed remote BYE cannot repair a missing answer.
  @doc false
  @spec cleanup_result(ack_result(), cleanup()) :: cleanup()
  def cleanup_result({:error, error}, _disposition), do: {:unconfirmed, error}
  def cleanup_result(:ok, disposition), do: disposition

  @spec finish(t(), bye_cause() | :remote | :session_expired, cleanup(), reference() | nil) :: t()
  defp finish(state, cause, cleanup, ref \\ nil)

  defp finish(%{phase: :ended} = state, _cause, _cleanup, _ref), do: state

  defp finish(state, cause, cleanup, ref) do
    cancel_session(state.session)
    state = state |> refuse_incoming(487) |> cancel_deadlines() |> retire_cancel_timer()
    # Private answers can arrive after the visible end, even after M
    # if their request was delivered before expiry.
    {private, retired} = Enum.split_with(state.answers, fn {_, entry} -> entry.mode == :loser end)

    Enum.each(retired, fn {_exchange, answer} ->
      if answer.timer, do: Process.cancel_timer(answer.timer)
    end)

    cause = state.cancel_cause || cause
    state = emit_ending(state, cause)

    cleanup =
      if state.dialog,
        do: cleanup,
        else: attempt_cleanup(state.discovery.previous_cleanup, cleanup)

    state = emit(state, {:ended, cause, cleanup_result(state.ending.ack_result, cleanup)})
    state = %{state | phase: :ended, answers: Map.new(private)}
    state = arm_retirement(state)
    if ref, do: drop_pending(state, ref), else: state
  end

  @spec release_previews(t(), binary() | nil) :: t()
  defp release_previews(state, winner) do
    early =
      Map.new(state.early, fn {tag, entry} ->
        {tag, if(tag == winner, do: entry, else: Map.delete(entry, :description))}
      end)

    %{state | early: early}
  end

  @spec emit_ending(t(), bye_cause() | :remote | :session_expired, ack_result()) :: t()
  defp emit_ending(state, cause, ack_result \\ :ok)

  defp emit_ending(%{ending: nil} = state, cause, ack_result) do
    state = release_previews(state, nil)
    %{emit(state, {:ending, cause}) | ending: %{ack_result: ack_result}}
  end

  defp emit_ending(state, _cause, ack_result) do
    update_in(state.ending.ack_result, &retain_ack(&1, ack_result))
  end

  @doc false
  @spec retain_ack(ack_result(), ack_result()) :: ack_result()
  def retain_ack(:ok, result), do: result
  def retain_ack({:error, _} = failure, _), do: failure

  @spec drop_pending(t(), reference()) :: t()
  defp drop_pending(state, ref), do: %{state | pending: Map.delete(state.pending, ref)}

  @spec update_pending(t(), reference(), map()) :: t()
  defp update_pending(state, ref, pending),
    do: %{state | pending: Map.put(state.pending, ref, pending)}

  @spec timer_kind(atom()) :: Error.kind()
  defp timer_kind(:timer_b), do: :timer_b
  defp timer_kind(_reason), do: :timer_f

  @impl true
  @spec handle_cast(term(), t()) :: {:stop, :unexpected_cast, t()}
  def handle_cast(_, state), do: {:stop, :unexpected_cast, state}
end
